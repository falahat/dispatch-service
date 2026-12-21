//! The CAS enforcement proxy: it verifies Biscuit + PoP on every blob request,
//! enforces per-blob size caps and per-identity quotas, and STREAMS bytes to the
//! backend store (bazel-remote) without buffering whole blobs. The backend sees
//! only pre-authenticated loopback traffic and holds no auth crypto.

use crate::canonical::CasPath;
use crate::cred::{authority_rights, verify, AuthedRequest};
use crate::error::AuthError;
use crate::lease_book::LeaseBook;
use crate::nonce::NonceStore;
use crate::printable::printable;
use crate::quota::Quota;
use crate::revocation::RevocationStore;
use crate::shutdown::{self, Stop};
use crate::Op;
use biscuit_auth::PublicKey;
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Empty, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Weak};
use tokio::net::TcpListener;

type BoxedBody = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

/// Hard ceiling on Action Cache PUT bodies (1 MiB). ActionResult JSON entries are small
/// metadata records; effective cap is `min(cfg.max_blob_bytes, MAX_AC_BYTES)`.
const MAX_AC_BYTES: u64 = 1_048_576;

/// How the backend store names blobs and Action Cache entries. The PEP's own surface is
/// `/blobs/sha256/<hex>`, `/ac/clean/<hex>`, and `/ac/dirty/<id>/<hex>`; the backend path
/// may differ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BackendStyle {
    /// Forward `/blobs/sha256/<hex>`, `/ac/clean/<hex>`, and `/ac/dirty/<id>/<hex>`
    /// verbatim (MinIO-style / the test stub).
    Passthrough,
    /// Rewrite blobs to `/cas/<hex>` and domain-separated AC keys to
    /// `/ac/<sha256("clean:" + hex)>` or `/ac/<sha256("dirty:" + id + ":" + hex)>`
    /// (bazel-remote's HTTP surface).
    Bazel,
}

impl BackendStyle {
    pub fn parse(s: &str) -> Self {
        match s {
            "bazel" => BackendStyle::Bazel,
            _ => BackendStyle::Passthrough,
        }
    }
    pub(crate) fn path(&self, hexaddr: &str) -> String {
        match self {
            BackendStyle::Passthrough => format!("/blobs/sha256/{hexaddr}"),
            BackendStyle::Bazel => format!("/cas/{hexaddr}"),
        }
    }
    pub(crate) fn route_path(&self, route: &CasPath) -> String {
        match route {
            CasPath::Blob { hex } => self.path(hex),
            CasPath::AcClean { hex } => match self {
                BackendStyle::Passthrough => format!("/ac/clean/{hex}"),
                BackendStyle::Bazel => {
                    let digest = hex::encode(Sha256::digest(format!("clean:{hex}").as_bytes()));
                    format!("/ac/{digest}")
                }
            },
            CasPath::AcDirty { id, hex } => match self {
                BackendStyle::Passthrough => format!("/ac/dirty/{id}/{hex}"),
                BackendStyle::Bazel => {
                    let digest =
                        hex::encode(Sha256::digest(format!("dirty:{id}:{hex}").as_bytes()));
                    format!("/ac/{digest}")
                }
            },
        }
    }
}

/// Configuration for the CAS proxy.
#[derive(Clone)]
pub struct CasConfig {
    pub backend: String,     // e.g. http://127.0.0.1:9092
    pub max_blob_bytes: u64, // per-PUT cap
    pub style: BackendStyle, // backend blob-path convention
}

/// Per-key async lock table serializing concurrent `PUT /ac/clean/<hex>` requests
/// across the `HEAD` existence probe through backend `PUT` completion, preventing
/// TOCTOU overwrites against backends like bazel-remote that allow AC overwrites.
#[derive(Clone, Default)]
struct CleanAcLocks {
    map: Arc<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
}

struct CleanAcGuard {
    map: Arc<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
    key: String,
    permit: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for CleanAcGuard {
    fn drop(&mut self) {
        // Release the permit BEFORE pruning the Weak map entry so `strong_count()`
        // drops to 0 when no other waiter is queued on this key.
        self.permit.take();
        prune_clean_ac_lock(&self.map, &self.key);
    }
}

fn prune_clean_ac_lock(
    map: &std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    key: &str,
) {
    let mut guard = map.lock().unwrap();
    if guard.get(key).is_some_and(|w| w.strong_count() == 0) {
        guard.remove(key);
    }
}

impl CleanAcLocks {
    async fn lock(&self, key: &str) -> CleanAcGuard {
        let mutex = {
            let mut map = self.map.lock().unwrap();
            if let Some(existing) = map.get(key).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(key.to_string(), Arc::downgrade(&fresh));
                fresh
            }
        };
        // If this task is cancelled while waiting for `lock_owned`, prune any now-dead
        // Weak entry once the `lock_owned` future (holding `mutex`) has dropped.
        struct WaiterPrune {
            map: Arc<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
            key: String,
            armed: bool,
        }
        impl Drop for WaiterPrune {
            fn drop(&mut self) {
                if self.armed {
                    prune_clean_ac_lock(&self.map, &self.key);
                }
            }
        }
        let mut prune = WaiterPrune {
            map: self.map.clone(),
            key: key.to_string(),
            armed: true,
        };
        let permit = mutex.lock_owned().await;
        prune.armed = false;
        CleanAcGuard {
            map: self.map.clone(),
            key: key.to_string(),
            permit: Some(permit),
        }
    }
}

/// The CAS proxy (cheaply cloneable — shared state is behind Arc).
#[derive(Clone)]
pub struct CasProxy {
    root_pub: PublicKey,
    nonces: NonceStore,
    revocations: RevocationStore,
    cfg: CasConfig,
    quota: Quota,
    client: Client<HttpConnector, BoxedBody>,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    leases: Option<LeaseBook>, // narrows runner credentials to their live leases
    clean_ac_locks: CleanAcLocks,
    stop: Stop,
}

impl CasProxy {
    pub fn new(
        root_pub: PublicKey,
        nonces: NonceStore,
        revocations: RevocationStore,
        cfg: CasConfig,
        quota: Quota,
        now: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        let client = Client::builder(TokioExecutor::new()).build_http::<BoxedBody>();
        Self {
            root_pub,
            nonces,
            revocations,
            cfg,
            quota,
            client,
            now,
            leases: None,
            clean_ac_locks: CleanAcLocks::default(),
            stop: Stop::default(),
        }
    }

    /// Narrow every runner credential (one granting `right("lease")`) to the live leases the
    /// frame proxy records in `book`: GET only its leased jobs' blobs, HEAD and PUT only while
    /// it holds a lease. A credential whose rights cannot be read is narrowed too.
    pub fn with_leases(mut self, book: LeaseBook) -> Self {
        self.leases = Some(book);
        self
    }

    /// Stop serving when `stop` is requested: accept nothing more and finish the requests
    /// in flight. Without it the proxy serves until the process ends.
    pub fn with_stop(mut self, stop: Stop) -> Self {
        self.stop = stop;
        self
    }

    /// Serve until a stop is requested and the requests in flight have finished.
    pub async fn serve(self, listener: TcpListener) {
        let stop = self.stop.clone();
        shutdown::accept_until(listener, stop, "cas", move |stream, _, stop| {
            let proxy = self.clone();
            async move {
                let svc = service_fn(move |req| {
                    let p = proxy.clone();
                    async move { Ok::<_, Infallible>(p.handle(req).await) }
                });
                if let Err(e) = shutdown::serve_http1(stream, svc, stop).await {
                    log::debug!("cas: connection: {e}");
                }
            }
        })
        .await;
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<BoxedBody> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();

        // Only the blob and Action Cache surfaces exist; no LIST/DELETE.
        let route = match CasPath::parse(&path) {
            Some(r) => r,
            None => return text(StatusCode::NOT_FOUND, "not_found"),
        };
        match method {
            Method::GET | Method::HEAD | Method::PUT => {}
            _ => return text(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
        }

        // Build the authenticated request from headers.
        let areq = match extract_auth(&req, &method, &path, route.hex()) {
            Ok(a) => a,
            Err(e) => return deny(&method, &path, e),
        };
        let now = (self.now)();
        // CAS/AC is single-use: every request consumes its nonce.
        let identity = match verify(
            &self.root_pub,
            &self.nonces,
            &self.revocations,
            now,
            &areq,
            true,
        ) {
            Ok(id) => id,
            Err(e) => return deny(&method, &path, e),
        };

        match &route {
            CasPath::AcClean { .. } | CasPath::AcDirty { .. } => {
                // Defense-in-depth fail-closed guard (also enforced in Datalog): runners
                // (`right("lease")`) NEVER access `/ac/*`, even when `self.leases` is None,
                // and credentials whose authority rights cannot be read are denied too.
                let runner = authority_rights(&areq.biscuit_b64, &self.root_pub)
                    .is_none_or(|rights| rights.iter().any(|right| right == "lease"));
                if runner {
                    log::warn!(
                        "cas: {} {} denied: runner credential forbidden on /ac/ ({})",
                        method,
                        printable(&path),
                        identity.id
                    );
                    return text(StatusCode::FORBIDDEN, "forbidden");
                }
            }
            CasPath::Blob { hex } => {
                // Per-lease narrowing of runner credentials.
                if let Some(book) = &self.leases {
                    let runner = authority_rights(&areq.biscuit_b64, &self.root_pub)
                        .is_none_or(|rights| rights.iter().any(|right| right == "lease"));
                    let allowed = !runner
                        || if method == Method::GET {
                            book.may_read(&identity.id, hex, now)
                        } else {
                            book.holds_lease(&identity.id, now)
                        };
                    if !allowed {
                        log::warn!(
                            "cas: {} {} denied: not in a live lease of {}",
                            method,
                            printable(&path),
                            identity.id
                        );
                        return text(StatusCode::FORBIDDEN, "not_in_lease");
                    }
                }
            }
        }

        // Per-PUT size cap (Content-Length is required by the CAS contract;
        // Transfer-Encoding is rejected to eliminate framing ambiguity).
        // Action Cache entries are additionally capped at MAX_AC_BYTES (1 MiB).
        let max_bytes = if route.is_ac() {
            self.cfg.max_blob_bytes.min(MAX_AC_BYTES)
        } else {
            self.cfg.max_blob_bytes
        };
        if method == Method::PUT {
            if req.headers().contains_key(hyper::header::TRANSFER_ENCODING) {
                log::warn!(
                    "cas: 400 transfer-encoding rejected on PUT by {}",
                    identity.id
                );
                return text(StatusCode::BAD_REQUEST, "transfer_encoding_not_allowed");
            }
            match req
                .headers()
                .get(hyper::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
            {
                Some(n) if n > max_bytes => {
                    log::warn!("cas: 413 oversize put {} bytes by {}", n, identity.id);
                    return text(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
                }
                Some(n) => {
                    if !self.quota.allow(&identity.id, n, now) {
                        log::warn!("cas: 429 quota exceeded by {}", identity.id);
                        return text(StatusCode::TOO_MANY_REQUESTS, "quota_exceeded");
                    }
                }
                None => return text(StatusCode::BAD_REQUEST, "content_length_required"),
            }
        } else if !self.quota.allow(&identity.id, 0, now) {
            log::warn!("cas: 429 request quota exceeded by {}", identity.id);
            return text(StatusCode::TOO_MANY_REQUESTS, "quota_exceeded");
        }

        // Forward to the backend, streaming the body through (no buffering).
        // The backend path may differ from the PEP's own surface.
        let backend_uri = format!(
            "{}{}",
            self.cfg.backend.trim_end_matches('/'),
            self.cfg.style.route_path(&route)
        );

        // Clean Action Cache entries are write-once: serialize concurrent PUTs for the
        // same key across the HEAD probe through backend PUT completion so two racing
        // writers cannot both observe 404 and overwrite each other.
        let _clean_guard = if method == Method::PUT {
            if let CasPath::AcClean { hex } = &route {
                let guard = self.clean_ac_locks.lock(hex).await;
                if let Some(rejection) = self
                    .check_clean_ac_absent(&backend_uri, &path, &identity.id)
                    .await
                {
                    return rejection;
                }
                Some(guard)
            } else {
                None
            }
        } else {
            None
        };

        let (parts, body) = req.into_parts();
        let boxed: BoxedBody = if parts.method == Method::PUT {
            let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
            Limited::new(body, limit).boxed()
        } else {
            body.map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
                .boxed()
        };
        let mut fwd = Request::builder().method(parts.method).uri(backend_uri);
        if let Some(cl) = parts.headers.get(hyper::header::CONTENT_LENGTH) {
            fwd = fwd.header(hyper::header::CONTENT_LENGTH, cl);
        }
        let fwd = match fwd.body(boxed) {
            Ok(r) => r,
            Err(e) => {
                log::warn!("cas: building the backend request: {e}");
                return text(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };
        match self.client.request(fwd).await {
            Ok(resp) => {
                let (parts, body) = resp.into_parts();
                let boxed: BoxedBody = body
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
                    .boxed();
                Response::from_parts(parts, boxed)
            }
            Err(e) => {
                log::warn!("cas: backend error: {e}");
                text(StatusCode::BAD_GATEWAY, "backend_unreachable")
            }
        }
    }

    /// Probe the backend with HEAD before forwarding `PUT /ac/clean/<hex>`.
    /// Returns `None` iff the backend answered `404` (absent, safe to write);
    /// `200` returns `409 already_exists`; any other status or transport error
    /// fails closed with `502 backend_unreachable`.
    async fn check_clean_ac_absent(
        &self,
        backend_uri: &str,
        path: &str,
        identity_id: &str,
    ) -> Option<Response<BoxedBody>> {
        let empty: BoxedBody = Empty::new().map_err(|e: Infallible| match e {}).boxed();
        let head = match Request::builder()
            .method(Method::HEAD)
            .uri(backend_uri)
            .body(empty)
        {
            Ok(r) => r,
            Err(e) => {
                log::warn!("cas: building backend HEAD request: {e}");
                return Some(text(StatusCode::INTERNAL_SERVER_ERROR, "internal error"));
            }
        };
        match self.client.request(head).await {
            Ok(resp) if resp.status() == StatusCode::NOT_FOUND => None,
            Ok(resp) if resp.status() == StatusCode::OK => {
                log::warn!(
                    "cas: 409 already_exists on {} by {}",
                    printable(path),
                    identity_id
                );
                Some(text(StatusCode::CONFLICT, "already_exists"))
            }
            Ok(resp) => {
                log::warn!(
                    "cas: backend HEAD {} returned unexpected status {}",
                    printable(path),
                    resp.status()
                );
                Some(text(StatusCode::BAD_GATEWAY, "backend_unreachable"))
            }
            Err(e) => {
                log::warn!("cas: backend HEAD error: {e}");
                Some(text(StatusCode::BAD_GATEWAY, "backend_unreachable"))
            }
        }
    }
}

fn header<'a>(req: &'a Request<Incoming>, name: &str) -> Option<&'a str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

fn extract_auth(
    req: &Request<Incoming>,
    method: &Method,
    path: &str,
    hexaddr: &str,
) -> Result<AuthedRequest, AuthError> {
    let biscuit = header(req, "x-dispatch-biscuit")
        .ok_or_else(|| AuthError::Malformed("missing biscuit".into()))?;
    let pubkey = header(req, "x-dispatch-pubkey")
        .ok_or_else(|| AuthError::Malformed("missing pubkey".into()))?;
    let nonce = header(req, "x-dispatch-nonce")
        .ok_or_else(|| AuthError::Malformed("missing nonce".into()))?;
    let ts = header(req, "x-dispatch-ts")
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| AuthError::Malformed("missing ts".into()))?;
    let sig =
        header(req, "x-dispatch-pop").ok_or_else(|| AuthError::Malformed("missing pop".into()))?;
    Ok(AuthedRequest {
        op: Op::Cas {
            method: method.to_string(),
            path: path.to_string(),
        },
        biscuit_b64: biscuit.to_string(),
        pubkey_hex: pubkey.to_string(),
        nonce_b64: nonce.to_string(),
        ts_ms: ts,
        pop_sig_b64: sig.to_string(),
        required_lanes: vec![],
        address_hex: Some(hexaddr.to_string()),
    })
}

/// Map an auth denial to an HTTP status, logging it as a first-class outcome.
fn deny(method: &Method, path: &str, e: AuthError) -> Response<BoxedBody> {
    let status = match e {
        AuthError::Malformed(_) | AuthError::Freshness | AuthError::Replay => {
            StatusCode::UNAUTHORIZED
        }
        AuthError::PopFailed
        | AuthError::BiscuitSignature
        | AuthError::MissingPubkey
        | AuthError::MissingIdentity => StatusCode::UNAUTHORIZED,
        AuthError::Denied(_) | AuthError::Revoked => StatusCode::FORBIDDEN,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    log::warn!(
        "cas: {} {} denied: {}",
        method,
        printable(path),
        printable(&e.to_string())
    );
    text(status, &e.client_message())
}

fn text(status: StatusCode, msg: &str) -> Response<BoxedBody> {
    let body: BoxedBody = Full::new(Bytes::from(msg.to_string()))
        .map_err(|e: Infallible| match e {})
        .boxed();
    Response::builder().status(status).body(body).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn said(resp: Response<BoxedBody>) -> (StatusCode, String) {
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn a_fault_of_the_pep_answers_500_internal_error() {
        for fault in [
            AuthError::Store("redb: disk full at /data/nonces.redb".into()),
            AuthError::Io("broken pipe".into()),
            AuthError::Internal,
        ] {
            let answer = said(deny(&Method::GET, "/x", fault)).await;
            assert_eq!(
                answer,
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_string()
                )
            );
        }
    }

    #[tokio::test]
    async fn a_refusal_still_says_why() {
        let answer = said(deny(&Method::GET, "/x", AuthError::Replay)).await;
        assert_eq!(
            answer,
            (StatusCode::UNAUTHORIZED, "replayed nonce".to_string())
        );
    }

    #[tokio::test]
    async fn clean_ac_locks_prune_entries_on_drop_and_waiter_cancellation() {
        let locks = CleanAcLocks::default();
        let g1 = locks.lock("k1").await;
        assert_eq!(locks.map.lock().unwrap().len(), 1);

        // Start a waiter on the same key and cancel it before g1 drops.
        let locks_c = locks.clone();
        let waiter = tokio::spawn(async move {
            let _g2 = locks_c.lock("k1").await;
        });
        tokio::task::yield_now().await;
        waiter.abort();
        let _ = waiter.await;

        drop(g1);
        assert_eq!(
            locks.map.lock().unwrap().len(),
            0,
            "completed and cancelled locks must leave no leaked map entries"
        );
    }
}
