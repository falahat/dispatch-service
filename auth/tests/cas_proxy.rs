//! Adversarial + happy-path integration tests for the CAS enforcement proxy.
//!
//! `CasProxy` fronts a blob store (bazel-remote / a stub) and enforces Biscuit + the
//! bespoke `cas/v0` PoP on every blob request before streaming it through. Unlike the
//! browser-facing HTTP surface (DPoP), the runner surfaces keep the canonical-string
//! PoP: `cas/v0 <METHOD> <path> <nonce> <ts>` — the blob address in the path IS the
//! content commitment, so the signature binds method + path + nonce + ts (no body hash).
//!
//! Each test stands up a real loopback blob-store stub and a real `CasProxy` on ephemeral
//! ports, then drives it with a raw hyper client. These are hand-authored attack tests,
//! one per boundary the CAS surface adds on top of the shared `verify()` engine (which
//! `src/tests.rs` covers at the unit level): the `x-dispatch-*` extraction, the blob-path
//! parser, the cas_get/cas_put/cas_deny right mapping, the Content-Length-required + size
//! cap + quota, and that no client auth material leaks to the backend.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use biscuit_auth::KeyPair;
use dispatch_auth::cas_proxy::{BackendStyle, CasConfig, CasProxy};
use dispatch_auth::cred::{mint, MintParams};
use dispatch_auth::lease_book::LeaseBook;
use dispatch_auth::nonce::NonceStore;
use dispatch_auth::quota::Quota;
use dispatch_auth::revocation::RevocationStore;
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

const NOW: i64 = 1_700_000_000_000;

/// A valid 64-char lowercase-hex blob address (the CAS surface's only path shape).
const ADDR: &str = "abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abcd";
/// A DIFFERENT valid address, for the tampered-path test.
const ADDR2: &str = "def456def456def456def456def456def456def456def456def456def456def4";

fn blob_path(addr: &str) -> String {
    format!("/blobs/sha256/{addr}")
}

// ---------- PoP signing (bespoke cas/v0 canonical) ----------

fn holder() -> (SigningKey, String) {
    let mut seed = [0u8; 32];
    for b in seed.iter_mut() {
        *b = rand::random::<u8>();
    }
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    (sk, pk_hex)
}

fn nonce_b64() -> String {
    let mut b = [0u8; 32];
    for x in b.iter_mut() {
        *x = rand::random::<u8>();
    }
    STANDARD.encode(b)
}

/// Sign the CAS canonical `cas/v0 <METHOD> <path> <nonce> <ts>` (no body hash — the address
/// in the path is the content commitment).
fn sign_cas(sk: &SigningKey, method: &str, path: &str, nonce: &str, ts: i64) -> String {
    let canonical = format!("cas/v0 {method} {path} {nonce} {ts}");
    STANDARD.encode(sk.sign(canonical.as_bytes()).to_bytes())
}

/// The five `x-dispatch-*` auth headers for a CAS request.
fn auth_headers(
    biscuit: &str,
    pubkey: &str,
    nonce: &str,
    ts: i64,
    pop: &str,
) -> Vec<(&'static str, String)> {
    vec![
        ("x-dispatch-biscuit", biscuit.to_string()),
        ("x-dispatch-pubkey", pubkey.to_string()),
        ("x-dispatch-nonce", nonce.to_string()),
        ("x-dispatch-ts", ts.to_string()),
        ("x-dispatch-pop", pop.to_string()),
    ]
}

// ---------- blob-store stub backend ----------

#[derive(serde::Deserialize)]
struct Echo {
    method: String,
    uri: String,
    body: String,
    headers: HashMap<String, String>,
}

/// A loopback blob-store stub: reflects the method, path, body, and the headers it saw (so a
/// test can prove the request reached it AND that the PEP stripped the client auth material).
async fn start_store() -> String {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match ln.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service_fn(store_handle))
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

async fn store_handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().to_string();
    let uri = req.uri().to_string();
    let mut headers = HashMap::new();
    for (n, v) in req.headers().iter() {
        headers.insert(n.as_str().to_string(), v.to_str().unwrap_or("").to_string());
    }
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let echo = serde_json::json!({
        "method": method,
        "uri": uri,
        "body": String::from_utf8_lossy(&body),
        "headers": headers,
    });
    Ok(Response::new(Full::new(Bytes::from(
        serde_json::to_vec(&echo).unwrap(),
    ))))
}

// ---------- PEP harness ----------

struct Pep {
    addr: String,
    root: KeyPair,
    revocation_path: std::path::PathBuf,
    task: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Drop for Pep {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_pep(backend: &str, max_blob_bytes: u64, max_req: u32, max_bytes: u64) -> Pep {
    start_pep_with(backend, max_blob_bytes, max_req, max_bytes, None).await
}

/// A PEP that narrows runner credentials to the live leases `book` records.
async fn start_narrowing_pep(backend: &str, book: LeaseBook) -> Pep {
    start_pep_with(backend, 1 << 30, 1000, 1 << 40, Some(book)).await
}

async fn start_pep_with(
    backend: &str,
    max_blob_bytes: u64,
    max_req: u32,
    max_bytes: u64,
    leases: Option<LeaseBook>,
) -> Pep {
    let dir = tempfile::tempdir().unwrap();
    let ns = NonceStore::open(dir.path().join("n.redb"), dispatch_auth::DEFAULT_WINDOW_MS).unwrap();
    let revocation_path = dir.path().join("revocations.json");
    let revocations = RevocationStore::open(&revocation_path).unwrap();
    let root = KeyPair::new();
    let now: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| NOW);
    let proxy = CasProxy::new(
        root.public(),
        ns,
        revocations,
        CasConfig {
            backend: backend.to_string(),
            max_blob_bytes,
            style: BackendStyle::Passthrough,
        },
        Quota::new(max_req, max_bytes),
        now,
    );
    let proxy = match leases {
        Some(book) => proxy.with_leases(book),
        None => proxy,
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let task = tokio::spawn(proxy.serve(ln));
    Pep {
        addr: format!("http://{addr}"),
        root,
        revocation_path,
        task,
        _dir: dir,
    }
}

impl Pep {
    fn mint(&self, pk_hex: &str, rights: &[&str]) -> String {
        mint(
            &self.root,
            &MintParams {
                pubkey_hex: pk_hex.to_string(),
                rights: rights.iter().map(|s| s.to_string()).collect(),
                lanes: vec![],
            },
        )
        .unwrap()
    }
}

struct Resp {
    status: u16,
    body: String,
}

impl Resp {
    fn echo(&self) -> Echo {
        serde_json::from_str(&self.body).expect("echo json")
    }
}

/// Send one request, optionally with an explicit Content-Length override (for the CAS
/// `content_length_required` + cap tests, which read the client's declared length).
async fn send(
    base: &str,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
    content_length: Option<&str>,
) -> Resp {
    let authority = base.strip_prefix("http://").unwrap();
    let stream = TcpStream::connect(authority).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", authority);
    for (k, v) in headers {
        builder = builder.header(*k, v);
    }
    if let Some(cl) = content_length {
        builder = builder.header("content-length", cl);
    }
    let req = builder.body(Full::new(Bytes::from(body.to_vec()))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

/// A signed GET for `addr` with a fresh nonce at `NOW`.
fn signed_get(
    sk: &SigningKey,
    pk: &str,
    cred: &str,
    addr: &str,
) -> (String, Vec<(&'static str, String)>) {
    let path = blob_path(addr);
    let nonce = nonce_b64();
    let pop = sign_cas(sk, "GET", &path, &nonce, NOW);
    (path, auth_headers(cred, pk, &nonce, NOW, &pop))
}

// ---------- happy paths ----------

#[tokio::test]
async fn cas_get_happy_path_forwards_and_strips_auth() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 200, "body: {}", r.body);
    let echo = r.echo();
    assert_eq!(echo.method, "GET");
    assert!(echo.uri.ends_with(&blob_path(ADDR)), "uri: {}", echo.uri);
    // The blob store must NEVER see the client's auth material.
    for k in echo.headers.keys() {
        assert!(
            !k.starts_with("x-dispatch-"),
            "auth header leaked to backend: {k}"
        );
    }
}

#[tokio::test]
async fn cas_put_happy_path_forwards_body() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_put"]);
    let path = blob_path(ADDR);
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "PUT", &path, &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "PUT", &path, &hdrs, b"blob-bytes", Some("10")).await;
    assert_eq!(r.status, 200, "body: {}", r.body);
    assert_eq!(r.echo().body, "blob-bytes");
}

#[tokio::test]
async fn cas_head_happy_path() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]); // HEAD maps to cas_get
    let path = blob_path(ADDR);
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "HEAD", &path, &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "HEAD", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 200, "body: {}", r.body);
}

// ---------- adversarial: authentication ----------

#[tokio::test]
async fn forged_biscuit_from_other_root_is_401() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let evil = KeyPair::new();
    let cred = mint(
        &evil,
        &MintParams {
            pubkey_hex: pk.clone(),
            rights: vec!["cas_get".into()],
            lanes: vec![],
        },
    )
    .unwrap();
    let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 401, "body: {}", r.body);
}

#[tokio::test]
async fn garbage_biscuit_is_401() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let (path, hdrs) = signed_get(&sk, &pk, "not-a-biscuit", ADDR);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 401, "body: {}", r.body);
}

#[tokio::test]
async fn missing_auth_headers_is_401() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let r = send(&pep.addr, "GET", &blob_path(ADDR), &[], b"", None).await;
    assert_eq!(r.status, 401, "body: {}", r.body);
}

#[tokio::test]
async fn replayed_nonce_is_401_on_second_use() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR);
    let r1 = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r1.status, 200, "first: {}", r1.body);
    let r2 = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r2.status, 401, "replay must be denied: {}", r2.body);
}

#[tokio::test]
async fn stale_ts_is_401() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let path = blob_path(ADDR);
    let stale = NOW - 10 * 60 * 1000;
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "GET", &path, &nonce, stale);
    let hdrs = auth_headers(&cred, &pk, &nonce, stale, &pop);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 401, "stale ts must be denied: {}", r.body);
}

#[tokio::test]
async fn tampered_path_breaks_pop_401() {
    // Sign for ADDR but request ADDR2 — the rebuilt canonical won't match, so PoP fails.
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "GET", &blob_path(ADDR), &nonce, NOW); // signs ADDR
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "GET", &blob_path(ADDR2), &hdrs, b"", None).await; // requests ADDR2
    assert_eq!(r.status, 401, "tampered path must fail PoP: {}", r.body);
}

#[tokio::test]
async fn tampered_method_breaks_pop_401() {
    // Sign for GET but send PUT (same path) — the method is in the canonical, so PoP fails.
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get", "cas_put"]);
    let path = blob_path(ADDR);
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "GET", &path, &nonce, NOW); // signs GET
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "PUT", &path, &hdrs, b"x", Some("1")).await; // sends PUT
    assert_eq!(r.status, 401, "method swap must fail PoP: {}", r.body);
}

// ---------- adversarial: capability (cas_get vs cas_put) ----------

#[tokio::test]
async fn get_right_cannot_put_403() {
    // A cas_get-only credential must be denied a PUT (which requires cas_put).
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let path = blob_path(ADDR);
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "PUT", &path, &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "PUT", &path, &hdrs, b"x", Some("1")).await;
    assert_eq!(r.status, 403, "cas_get must not PUT: {}", r.body);
    assert_eq!(
        r.body,
        r#"authorization denied: right "cas_put" not granted"#
    );
}

#[tokio::test]
async fn put_right_cannot_get_403() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_put"]); // put only
    let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 403, "cas_put must not GET: {}", r.body);
    assert_eq!(
        r.body,
        r#"authorization denied: right "cas_get" not granted"#
    );
}

#[tokio::test]
async fn revoked_credential_is_403() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let id = hex::encode(
        &biscuit_auth::Biscuit::from_base64(&cred, pep.root.public())
            .unwrap()
            .revocation_identifiers()[0],
    );
    let doc = serde_json::json!({ "revoked": [{ "id": id, "note": "t", "revoked_at": NOW }] });
    std::fs::write(&pep.revocation_path, serde_json::to_vec(&doc).unwrap()).unwrap();
    let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 403, "revoked credential must be 403: {}", r.body);
}

// ---------- adversarial: path shape + method ----------

#[tokio::test]
async fn non_blob_path_is_404() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    // A path that is not /blobs/sha256/<64 lowercase hex> is a 404 (no LIST/DELETE surface).
    for bad in [
        "/blobs/sha256/tooshort",
        "/blobs/sha256/ABC123",
        "/other",
        "/blobs/sha256/",
    ] {
        let nonce = nonce_b64();
        let pop = sign_cas(&sk, "GET", bad, &nonce, NOW);
        let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
        let r = send(&pep.addr, "GET", bad, &hdrs, b"", None).await;
        assert_eq!(r.status, 404, "{bad} must 404: {}", r.body);
    }
}

#[tokio::test]
async fn uppercase_hex_address_is_404() {
    // The address must be lowercase hex — an uppercase one is not a valid CAS path.
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let upper = ADDR.to_uppercase();
    let path = blob_path(&upper);
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "GET", &path, &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 404, "uppercase hex must 404: {}", r.body);
}

#[tokio::test]
async fn disallowed_method_is_405() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let path = blob_path(ADDR);
    // DELETE is a valid blob path but not a permitted method (only GET/HEAD/PUT).
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "DELETE", &path, &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "DELETE", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 405, "DELETE must 405: {}", r.body);
}

// ---------- adversarial: size + rate ----------

#[tokio::test]
async fn put_without_content_length_is_400() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 1000, 1 << 40).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_put"]);
    let path = blob_path(ADDR);
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "PUT", &path, &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    // hyper adds a Content-Length for a sized Full body, so force a chunked (length-less) PUT.
    let r = send_chunked(&pep.addr, "PUT", &path, &hdrs, b"x").await;
    assert_eq!(
        r.status, 400,
        "PUT without Content-Length must 400: {}",
        r.body
    );
}

#[tokio::test]
async fn put_oversize_is_413() {
    let store = start_store().await;
    let pep = start_pep(&store, 8, 1000, 1 << 40).await; // 8-byte blob cap
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_put"]);
    let path = blob_path(ADDR);
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "PUT", &path, &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "PUT", &path, &hdrs, &[b'z'; 20], Some("20")).await;
    assert_eq!(r.status, 413, "oversize PUT must 413: {}", r.body);
}

#[tokio::test]
async fn request_quota_exhaustion_is_429() {
    let store = start_store().await;
    let pep = start_pep(&store, 1 << 30, 2, 1 << 40).await; // 2 req/min
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get"]);
    let mut last = 0u16;
    for _ in 0..3 {
        let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR);
        last = send(&pep.addr, "GET", &path, &hdrs, b"", None).await.status;
    }
    assert_eq!(last, 429, "quota should be exhausted by the 3rd request");
}

// ---------- helper: chunked (length-less) PUT ----------

/// Send a PUT with an HTTP/1.1 CHUNKED body (no Content-Length), so the CAS
/// `content_length_required` path is exercised.
async fn send_chunked(
    base: &str,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Resp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let authority = base.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(authority).await.unwrap();
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nTransfer-Encoding: chunked\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream
        .write_all(format!("{:x}\r\n", body.len()).as_bytes())
        .await
        .unwrap();
    let _ = stream.write_all(body).await;
    let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut chunk = [0u8; 512];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
    .await;
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Resp {
        status,
        body: text.into_owned(),
    }
}

// ---------- adversarial: per-lease narrowing of runner credentials (D8) ----------
//
// A credential whose authority grants `right("lease")` is a runner's. With a lease book,
// the PEP lets it read only the blobs of the jobs it holds a live lease on, and store a
// blob only while it holds one; every other credential keeps the reach its rights give.
// Whether a credential is a runner's comes from a Datalog query over its authority
// block, which fails two ways: an error that makes every credential count as a runner's
// (applications are refused), or an empty answer that makes none count (runners read
// everything). Each way breaks one of the tests below.

/// The lease book the PEP reads, looking jobs up in `store`. The stub store answers every
/// lookup with an echo, not an invocation, so the book opens a granted job's invocation
/// address and nothing more.
fn lease_book(store: &str) -> LeaseBook {
    LeaseBook::new(CasConfig {
        backend: store.to_string(),
        max_blob_bytes: 1 << 20,
        style: BackendStyle::Passthrough,
    })
}

/// Record in `book` that `runner` was granted the job whose invocation is at `invocation`,
/// as the frame proxy does when it relays a grant.
async fn grant_lease(book: &LeaseBook, runner: &str, invocation: &str) {
    let lease = serde_json::json!({
        "v": "0.11", "type": "lease", "id": "r1",
        "body": { "lanes": ["embed"], "wait_s": 30 }
    });
    let granted = serde_json::json!({
        "v": "0.11", "type": "grant", "id": "r1",
        "body": {
            "lease": { "lease_id": "l1", "ttl_s": 300 },
            "job": { "job_id": "j1", "invocation_address": format!("sha256:{invocation}") }
        }
    });
    book.observe(
        runner,
        "lease",
        &serde_json::to_vec(&lease).unwrap(),
        &serde_json::to_vec(&granted).unwrap(),
        NOW,
    )
    .await;
    assert!(
        book.may_read(runner, invocation, NOW),
        "the grant was not recorded"
    );
}

/// A signed PUT of `body` to `addr` with a fresh nonce at `NOW`.
async fn signed_put(pep: &Pep, sk: &SigningKey, pk: &str, cred: &str, addr: &str) -> Resp {
    let path = blob_path(addr);
    let nonce = nonce_b64();
    let pop = sign_cas(sk, "PUT", &path, &nonce, NOW);
    let hdrs = auth_headers(cred, pk, &nonce, NOW, &pop);
    send(&pep.addr, "PUT", &path, &hdrs, b"x", Some("1")).await
}

#[tokio::test]
async fn a_runner_reads_the_blobs_of_its_lease_and_no_others() {
    let store = start_store().await;
    let book = lease_book(&store);
    let pep = start_narrowing_pep(&store, book.clone()).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["lease", "cas_get", "cas_put"]);
    grant_lease(&book, &pk, ADDR).await;

    let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 200, "its own job's blob: {}", r.body);

    let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR2);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 403, "another job's blob: {}", r.body);
    assert_eq!(r.body, "not_in_lease");
}

#[tokio::test]
async fn a_runner_stores_a_blob_only_while_it_holds_a_lease() {
    let store = start_store().await;
    let book = lease_book(&store);
    let pep = start_narrowing_pep(&store, book.clone()).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["lease", "cas_get", "cas_put"]);

    let r = signed_put(&pep, &sk, &pk, &cred, ADDR2).await;
    assert_eq!(r.status, 403, "a PUT with no lease held: {}", r.body);
    assert_eq!(r.body, "not_in_lease");

    grant_lease(&book, &pk, ADDR).await;
    let r = signed_put(&pep, &sk, &pk, &cred, ADDR2).await;
    assert_eq!(r.status, 200, "a PUT while it holds a lease: {}", r.body);
}

#[tokio::test]
async fn an_application_credential_is_not_narrowed() {
    // No `lease` right, no lease held: it reads and stores any blob its rights allow.
    let store = start_store().await;
    let book = lease_book(&store);
    let pep = start_narrowing_pep(&store, book).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_get", "cas_put"]);

    let (path, hdrs) = signed_get(&sk, &pk, &cred, ADDR2);
    let r = send(&pep.addr, "GET", &path, &hdrs, b"", None).await;
    assert_eq!(r.status, 200, "an application's GET: {}", r.body);

    let r = signed_put(&pep, &sk, &pk, &cred, ADDR2).await;
    assert_eq!(r.status, 200, "an application's PUT: {}", r.body);
}

// ---------- Action Cache (/ac/clean/* and /ac/dirty/<id>/*) ----------

#[derive(Clone)]
struct RecordedReq {
    method: String,
    uri: String,
    headers: HashMap<String, String>,
}

/// A stateful loopback CAS/AC store for Action Cache tests: stores PUT bodies in memory,
/// answers HEAD/GET with 200 or 404 accurately (needed to test clean write-once 409), and
/// records every request that reached the backend.
struct StatefulStore {
    addr: String,
    objects: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
    seen: Arc<std::sync::Mutex<Vec<RecordedReq>>>,
    head_override: Arc<std::sync::Mutex<Option<hyper::StatusCode>>>,
    put_delay: Arc<std::sync::Mutex<Option<std::time::Duration>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StatefulStore {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StatefulStore {
    async fn start() -> Self {
        let objects: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let seen: Arc<std::sync::Mutex<Vec<RecordedReq>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let head_override: Arc<std::sync::Mutex<Option<hyper::StatusCode>>> =
            Arc::new(std::sync::Mutex::new(None));
        let put_delay: Arc<std::sync::Mutex<Option<std::time::Duration>>> =
            Arc::new(std::sync::Mutex::new(None));

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let objects_c = objects.clone();
        let seen_c = seen.clone();
        let head_override_c = head_override.clone();
        let put_delay_c = put_delay.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = match ln.accept().await {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let io = TokioIo::new(stream);
                let objects = objects_c.clone();
                let seen = seen_c.clone();
                let head_override = head_override_c.clone();
                let put_delay = put_delay_c.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let objects = objects.clone();
                        let seen = seen.clone();
                        let head_override = head_override.clone();
                        let put_delay = put_delay.clone();
                        async move {
                            let method = req.method().clone();
                            let uri = req.uri().path().to_string();
                            let mut headers = HashMap::new();
                            for (n, v) in req.headers().iter() {
                                headers.insert(
                                    n.as_str().to_string(),
                                    v.to_str().unwrap_or("").to_string(),
                                );
                            }
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            seen.lock().unwrap().push(RecordedReq {
                                method: method.to_string(),
                                uri: uri.clone(),
                                headers,
                            });
                            let resp = match method {
                                hyper::Method::HEAD => {
                                    if let Some(code) = *head_override.lock().unwrap() {
                                        Response::builder()
                                            .status(code)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()
                                    } else if let Some(data) = objects.lock().unwrap().get(&uri) {
                                        Response::builder()
                                            .status(hyper::StatusCode::OK)
                                            .header("content-length", data.len().to_string())
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()
                                    } else {
                                        Response::builder()
                                            .status(hyper::StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()
                                    }
                                }
                                hyper::Method::GET => {
                                    if let Some(data) = objects.lock().unwrap().get(&uri) {
                                        Response::builder()
                                            .status(hyper::StatusCode::OK)
                                            .body(Full::new(Bytes::from(data.clone())))
                                            .unwrap()
                                    } else {
                                        Response::builder()
                                            .status(hyper::StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::from("not_found")))
                                            .unwrap()
                                    }
                                }
                                hyper::Method::PUT => {
                                    let delay = *put_delay.lock().unwrap();
                                    if let Some(d) = delay {
                                        tokio::time::sleep(d).await;
                                    }
                                    objects.lock().unwrap().insert(uri, body.to_vec());
                                    Response::builder()
                                        .status(hyper::StatusCode::CREATED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap()
                                }
                                _ => Response::builder()
                                    .status(hyper::StatusCode::METHOD_NOT_ALLOWED)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            };
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
        Self {
            addr: format!("http://{addr}"),
            objects,
            seen,
            head_override,
            put_delay,
            task,
        }
    }

    fn seen(&self) -> Vec<RecordedReq> {
        self.seen.lock().unwrap().clone()
    }

    fn set_head_override(&self, code: Option<hyper::StatusCode>) {
        *self.head_override.lock().unwrap() = code;
    }

    fn set_put_delay(&self, delay: Option<std::time::Duration>) {
        *self.put_delay.lock().unwrap() = delay;
    }

    fn stored(&self, uri: &str) -> Option<Vec<u8>> {
        self.objects.lock().unwrap().get(uri).cloned()
    }
}

async fn start_pep_styled(
    backend: &str,
    max_blob_bytes: u64,
    style: BackendStyle,
    leases: Option<LeaseBook>,
) -> Pep {
    let dir = tempfile::tempdir().unwrap();
    let ns = NonceStore::open(dir.path().join("n.redb"), dispatch_auth::DEFAULT_WINDOW_MS).unwrap();
    let revocation_path = dir.path().join("revocations.json");
    let revocations = RevocationStore::open(&revocation_path).unwrap();
    let root = KeyPair::new();
    let now: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| NOW);
    let proxy = CasProxy::new(
        root.public(),
        ns,
        revocations,
        CasConfig {
            backend: backend.to_string(),
            max_blob_bytes,
            style,
        },
        Quota::new(1000, 1 << 40),
        now,
    );
    let proxy = match leases {
        Some(book) => proxy.with_leases(book),
        None => proxy,
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let task = tokio::spawn(proxy.serve(ln));
    Pep {
        addr: format!("http://{addr}"),
        root,
        revocation_path,
        task,
        _dir: dir,
    }
}

fn ac_clean_path(addr: &str) -> String {
    format!("/ac/clean/{addr}")
}

fn ac_dirty_path(id: &str, addr: &str) -> String {
    format!("/ac/dirty/{id}/{addr}")
}

async fn signed_req(
    pep: &Pep,
    sk: &SigningKey,
    pk: &str,
    cred: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Resp {
    let nonce = nonce_b64();
    let pop = sign_cas(sk, method, path, &nonce, NOW);
    let hdrs = auth_headers(cred, pk, &nonce, NOW, &pop);
    let cl = (method == "PUT").then(|| body.len().to_string());
    send(&pep.addr, method, path, &hdrs, body, cl.as_deref()).await
}

fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(input.as_bytes()))
}

// ---------- AC happy paths ----------

#[tokio::test]
async fn ac_clean_put_head_get_happy_path_and_strips_auth() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let writer = pep.mint(&pk, &["ac_put_clean"]);
    let reader = pep.mint(&pk, &["ac_get"]);
    let path = ac_clean_path(ADDR);
    let payload = br#"{"kind":"action_result/v0","outputs":{}}"#;

    let r_put = signed_req(&pep, &sk, &pk, &writer, "PUT", &path, payload).await;
    assert_eq!(r_put.status, 201, "clean AC PUT: {}", r_put.body);

    let r_head = signed_req(&pep, &sk, &pk, &reader, "HEAD", &path, b"").await;
    assert_eq!(r_head.status, 200, "clean AC HEAD: {}", r_head.body);

    let r_get = signed_req(&pep, &sk, &pk, &reader, "GET", &path, b"").await;
    assert_eq!(r_get.status, 200, "clean AC GET: {}", r_get.body);
    assert_eq!(r_get.body.as_bytes(), payload);

    // Backend saw HEAD (write-once probe), PUT, HEAD, GET — and ZERO x-dispatch-* headers.
    let seen = store.seen();
    let methods: Vec<&str> = seen.iter().map(|r| r.method.as_str()).collect();
    assert_eq!(methods, vec!["HEAD", "PUT", "HEAD", "GET"]);
    for req in &seen {
        assert_eq!(req.uri, path);
        for k in req.headers.keys() {
            assert!(
                !k.starts_with("x-dispatch-"),
                "auth header leaked to backend: {k}"
            );
        }
    }
}

#[tokio::test]
async fn ac_dirty_own_namespace_put_overwrite_head_get_happy_path() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk_a, pk_a) = holder();
    let (sk_b, pk_b) = holder();
    let cred_a = pep.mint(&pk_a, &["ac_get", "ac_put_dirty"]);
    let cred_b_read = pep.mint(&pk_b, &["ac_get"]);
    let path = ac_dirty_path(&pk_a, ADDR);

    // Dirty entries are overwritable (no write-once 409).
    let r1 = signed_req(&pep, &sk_a, &pk_a, &cred_a, "PUT", &path, b"v1").await;
    assert_eq!(r1.status, 201, "first dirty PUT: {}", r1.body);
    let r2 = signed_req(&pep, &sk_a, &pk_a, &cred_a, "PUT", &path, b"v2").await;
    assert_eq!(r2.status, 201, "overwrite dirty PUT: {}", r2.body);

    let r_head = signed_req(&pep, &sk_a, &pk_a, &cred_a, "HEAD", &path, b"").await;
    assert_eq!(r_head.status, 200);
    let r_get = signed_req(&pep, &sk_b, &pk_b, &cred_b_read, "GET", &path, b"").await;
    assert_eq!(r_get.status, 200);
    assert_eq!(r_get.body, "v2");
}

#[tokio::test]
async fn ac_put_clean_right_may_write_own_and_other_dirty_namespaces() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk_a, pk_a) = holder();
    let (_sk_b, pk_b) = holder();
    // Holds ONLY ac_put_clean (not ac_put_dirty).
    let cred_clean = pep.mint(&pk_a, &["ac_put_clean"]);

    let own = ac_dirty_path(&pk_a, ADDR);
    let other = ac_dirty_path(&pk_b, ADDR);
    let r1 = signed_req(&pep, &sk_a, &pk_a, &cred_clean, "PUT", &own, b"own").await;
    assert_eq!(r1.status, 201, "ac_put_clean on own dirty: {}", r1.body);
    let r2 = signed_req(&pep, &sk_a, &pk_a, &cred_clean, "PUT", &other, b"other").await;
    assert_eq!(r2.status, 201, "ac_put_clean on other dirty: {}", r2.body);

    // Dirty boundaries: 1-char and 128-char lowercase hex identity segments are accepted.
    let min_id = ac_dirty_path("a", ADDR);
    let max_id = ac_dirty_path(&"f".repeat(128), ADDR);
    let r3 = signed_req(&pep, &sk_a, &pk_a, &cred_clean, "PUT", &min_id, b"1").await;
    assert_eq!(r3.status, 201, "1-hex dirty id: {}", r3.body);
    let r4 = signed_req(&pep, &sk_a, &pk_a, &cred_clean, "PUT", &max_id, b"128").await;
    assert_eq!(r4.status, 201, "128-hex dirty id: {}", r4.body);
}

// ---------- adversarial: runners NEVER access /ac/* (invariant 1) ----------

#[tokio::test]
async fn runner_credential_is_unconditionally_denied_403_on_all_ac_requests_even_without_leases() {
    let store = StatefulStore::start().await;
    // Note: self.leases is None — runner denial on /ac/* MUST NOT depend on LeaseBook.
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    // Over-privileged runner credential carrying BOTH `lease` AND every `ac_*` right.
    let runner_with_ac = pep.mint(
        &pk,
        &[
            "lease",
            "cas_get",
            "cas_put",
            "ac_get",
            "ac_put_clean",
            "ac_put_dirty",
        ],
    );
    let runner_plain = pep.mint(&pk, &["lease", "cas_get", "cas_put"]);

    for (label, cred) in [
        ("runner+ac_*", &runner_with_ac),
        ("runner-plain", &runner_plain),
    ] {
        for path in [ac_clean_path(ADDR), ac_dirty_path(&pk, ADDR)] {
            for method in ["GET", "HEAD", "PUT"] {
                let body: &[u8] = if method == "PUT" { b"{}" } else { b"" };
                let r = signed_req(&pep, &sk, &pk, cred, method, &path, body).await;
                assert_eq!(
                    r.status, 403,
                    "{label} {method} {path} must be 403, got {} ({})",
                    r.status, r.body
                );
            }
        }
    }
    assert!(
        store.seen().is_empty(),
        "runner /ac/* traffic must never reach backend, saw {} reqs",
        store.seen().len()
    );
}

#[tokio::test]
async fn runner_with_live_lease_still_denied_403_on_all_ac_requests() {
    let store = StatefulStore::start().await;
    let book = lease_book(&store.addr);
    let pep = start_pep_styled(
        &store.addr,
        1 << 30,
        BackendStyle::Passthrough,
        Some(book.clone()),
    )
    .await;
    let (sk, pk) = holder();
    let runner = pep.mint(
        &pk,
        &[
            "lease",
            "cas_get",
            "cas_put",
            "ac_get",
            "ac_put_clean",
            "ac_put_dirty",
        ],
    );
    grant_lease(&book, &pk, ADDR).await;

    // Sanity: the live lease lets the runner PUT/GET its leased blob.
    let r_blob = signed_req(&pep, &sk, &pk, &runner, "PUT", &blob_path(ADDR), b"blob").await;
    assert_eq!(r_blob.status, 201, "leased blob PUT should pass");
    let before = store.seen().len();

    // Even with a live lease covering ADDR, every /ac/* request is denied 403.
    for path in [ac_clean_path(ADDR), ac_dirty_path(&pk, ADDR)] {
        for method in ["GET", "HEAD", "PUT"] {
            let body: &[u8] = if method == "PUT" { b"{}" } else { b"" };
            let r = signed_req(&pep, &sk, &pk, &runner, method, &path, body).await;
            assert_eq!(
                r.status, 403,
                "leased runner {method} {path} must be 403: {}",
                r.body
            );
        }
    }
    assert_eq!(
        store.seen().len(),
        before,
        "leased runner /ac/* requests must never reach backend"
    );
}

// ---------- adversarial: clean AC write-once (invariant 2) ----------

#[tokio::test]
async fn ac_clean_put_is_write_once_returns_409_and_never_overwrites() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_get", "ac_put_clean"]);
    let path = ac_clean_path(ADDR);

    let r1 = signed_req(&pep, &sk, &pk, &cred, "PUT", &path, b"clean-v1").await;
    assert_eq!(r1.status, 201, "first clean PUT: {}", r1.body);

    let r2 = signed_req(&pep, &sk, &pk, &cred, "PUT", &path, b"poison-v2").await;
    assert_eq!(r2.status, 409, "second clean PUT must be 409: {}", r2.body);
    assert_eq!(r2.body, "already_exists");

    // Backend received HEAD(404) + PUT(v1) + HEAD(200) — NEVER a second PUT!
    let puts: Vec<_> = store
        .seen()
        .into_iter()
        .filter(|r| r.method == "PUT")
        .collect();
    assert_eq!(puts.len(), 1, "second PUT must not be forwarded to backend");
    assert_eq!(store.stored(&path).as_deref(), Some(b"clean-v1".as_slice()));
}

#[tokio::test]
async fn ac_clean_put_fails_closed_502_on_unexpected_backend_head_status() {
    let store = StatefulStore::start().await;
    store.set_head_override(Some(hyper::StatusCode::INTERNAL_SERVER_ERROR));
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_put_clean"]);
    let path = ac_clean_path(ADDR);

    let r = signed_req(&pep, &sk, &pk, &cred, "PUT", &path, b"clean-v1").await;
    assert_eq!(r.status, 502, "unexpected HEAD 500 must fail closed 502");
    assert_eq!(r.body, "backend_unreachable");
    assert!(
        store.seen().iter().all(|req| req.method != "PUT"),
        "PUT must not be forwarded when HEAD fails"
    );
}

#[tokio::test]
async fn ac_clean_put_fails_closed_502_when_backend_unreachable() {
    // Bind and immediately drop a listener so the port refuses connections.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = format!("http://{}", dead.local_addr().unwrap());
    drop(dead);

    let pep = start_pep_styled(&dead_addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_put_clean"]);
    let path = ac_clean_path(ADDR);

    let r = signed_req(&pep, &sk, &pk, &cred, "PUT", &path, b"clean-v1").await;
    assert_eq!(r.status, 502, "unreachable backend must fail closed 502");
    assert_eq!(r.body, "backend_unreachable");
}

// ---------- adversarial: dirty cross-identity & capability isolation (invariant 3) ----------

#[tokio::test]
async fn ac_dirty_cross_identity_put_denied_403() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk_a, pk_a) = holder();
    let (_sk_b, pk_b) = holder();
    let cred_a = pep.mint(&pk_a, &["ac_get", "ac_put_dirty"]);

    // Caller A tries to write into caller B's dirty namespace without ac_put_clean.
    let path = ac_dirty_path(&pk_b, ADDR);
    let r = signed_req(&pep, &sk_a, &pk_a, &cred_a, "PUT", &path, b"poison").await;
    assert_eq!(
        r.status, 403,
        "cross-identity dirty PUT must be 403: {}",
        r.body
    );
    assert!(
        store.seen().is_empty(),
        "denied dirty PUT must never reach backend"
    );
}

#[tokio::test]
async fn ac_put_dirty_cannot_write_clean_403() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_get", "ac_put_dirty"]);

    let r = signed_req(&pep, &sk, &pk, &cred, "PUT", &ac_clean_path(ADDR), b"x").await;
    assert_eq!(
        r.status, 403,
        "ac_put_dirty must not PUT /ac/clean: {}",
        r.body
    );
    assert!(
        store.seen().is_empty(),
        "denied clean PUT must never probe backend"
    );
}

#[tokio::test]
async fn ac_capability_isolation_and_escalate_by_attenuation_denied_403() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let (_sk_other, pk_other) = holder();

    let cas_only = pep.mint(&pk, &["cas_get", "cas_put"]);
    let ac_all = pep.mint(&pk, &["ac_get", "ac_put_clean", "ac_put_dirty"]);
    let ac_read_only = pep.mint(&pk, &["ac_get"]);
    let ac_write_only = pep.mint(&pk, &["ac_put_clean", "ac_put_dirty"]);

    // CAS rights cannot touch /ac/*.
    for path in [ac_clean_path(ADDR), ac_dirty_path(&pk, ADDR)] {
        for method in ["GET", "HEAD", "PUT"] {
            let body: &[u8] = if method == "PUT" { b"x" } else { b"" };
            let r = signed_req(&pep, &sk, &pk, &cas_only, method, &path, body).await;
            assert_eq!(r.status, 403, "cas_* must not {method} {path}: {}", r.body);
        }
    }

    // AC rights cannot touch /blobs/sha256/*.
    for method in ["GET", "HEAD", "PUT"] {
        let body: &[u8] = if method == "PUT" { b"x" } else { b"" };
        let r = signed_req(&pep, &sk, &pk, &ac_all, method, &blob_path(ADDR), body).await;
        assert_eq!(r.status, 403, "ac_* must not {method} blob: {}", r.body);
    }

    // ac_get cannot PUT /ac/*; ac_put_* cannot GET/HEAD /ac/*.
    for path in [ac_clean_path(ADDR), ac_dirty_path(&pk, ADDR)] {
        let r = signed_req(&pep, &sk, &pk, &ac_read_only, "PUT", &path, b"x").await;
        assert_eq!(r.status, 403, "ac_get must not PUT {path}");
        for method in ["GET", "HEAD"] {
            let r = signed_req(&pep, &sk, &pk, &ac_write_only, method, &path, b"").await;
            assert_eq!(r.status, 403, "ac_put_* must not {method} {path}");
        }
    }

    // Escalate-by-attenuation: append an untrusted block attempting to grant right("ac_put_clean").
    let dirty_base = pep.mint(&pk, &["ac_get", "ac_put_dirty"]);
    let parsed = biscuit_auth::Biscuit::from_base64(&dirty_base, pep.root.public()).unwrap();
    let mut forged_block = biscuit_auth::builder::BlockBuilder::new();
    forged_block
        .add_fact(biscuit_auth::builder::fact(
            "right",
            &[biscuit_auth::builder::string("ac_put_clean")],
        ))
        .unwrap();
    let escalated = parsed.append(forged_block).unwrap().to_base64().unwrap();

    let r_clean = signed_req(
        &pep,
        &sk,
        &pk,
        &escalated,
        "PUT",
        &ac_clean_path(ADDR),
        b"x",
    )
    .await;
    assert_eq!(
        r_clean.status, 403,
        "attenuation must not grant ac_put_clean on /ac/clean: {}",
        r_clean.body
    );
    let r_other = signed_req(
        &pep,
        &sk,
        &pk,
        &escalated,
        "PUT",
        &ac_dirty_path(&pk_other, ADDR),
        b"x",
    )
    .await;
    assert_eq!(
        r_other.status, 403,
        "attenuation must not grant ac_put_clean on other dirty id: {}",
        r_other.body
    );
    assert!(
        store.seen().is_empty(),
        "none of the denied requests may reach the backend"
    );
}

// ---------- adversarial: /ac/* PUT size cap & Content-Length (invariant 4) ----------

/// Send a raw HTTP/1.1 PUT with caller-controlled framing headers and optional wire body,
/// returning `(status, body)`. Ignores write errors on `raw_body` so early `400`/`413`
/// rejections with immediate socket close are read cleanly on Windows and Unix alike.
async fn send_raw_put(base: &str, path: &str, headers: &[(&str, String)], raw_body: &[u8]) -> Resp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let authority = base.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(authority).await.unwrap();
    let mut req = format!("PUT {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !raw_body.is_empty() {
        let _ = stream.write_all(raw_body).await;
    }
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut chunk = [0u8; 512];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    })
    .await;
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Resp { status, body }
}

/// Send a PUT declaring `content_length` without waiting for a huge body write to finish
/// before reading an early `413` response.
async fn send_declared_put(
    base: &str,
    path: &str,
    headers: &[(&str, String)],
    content_length: u64,
) -> Resp {
    let mut all = headers.to_vec();
    all.push(("content-length", content_length.to_string()));
    send_raw_put(base, path, &all, b"").await
}

#[tokio::test]
async fn ac_put_enforces_1mib_cap_even_when_max_blob_bytes_is_larger() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_put_clean", "ac_put_dirty"]);

    for path in [ac_clean_path(ADDR), ac_dirty_path(&pk, ADDR)] {
        let nonce = nonce_b64();
        let pop = sign_cas(&sk, "PUT", &path, &nonce, NOW);
        let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
        let r = send_declared_put(&pep.addr, &path, &hdrs, 1_048_577).await;
        assert_eq!(r.status, 413, "{path} > 1 MiB must be 413: {}", r.body);
        assert_eq!(r.body, "too_large");
    }
    assert!(
        store.seen().is_empty(),
        "oversize /ac/ PUT must be rejected before probing backend"
    );

    // Exact 1 MiB boundary succeeds and streams through intact.
    let exact = vec![b'b'; 1_048_576];
    let clean_path = ac_clean_path(ADDR);
    let r_ok = signed_req(&pep, &sk, &pk, &cred, "PUT", &clean_path, &exact).await;
    assert_eq!(r_ok.status, 201, "exact 1 MiB AC PUT must succeed");
    assert_eq!(store.stored(&clean_path).map(|v| v.len()), Some(1_048_576));
}

#[tokio::test]
async fn ac_put_respects_smaller_max_blob_bytes_cap() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 16, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_put_clean", "ac_put_dirty"]);

    for path in [ac_clean_path(ADDR), ac_dirty_path(&pk, ADDR)] {
        let r = signed_req(&pep, &sk, &pk, &cred, "PUT", &path, &[b'x'; 17]).await;
        assert_eq!(
            r.status, 413,
            "{path} > max_blob_bytes(16) must be 413: {}",
            r.body
        );
    }
    assert!(store.seen().is_empty());
}

#[tokio::test]
async fn ac_put_without_content_length_is_400() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_put", "ac_put_clean", "ac_put_dirty"]);

    // Raw HTTP/1.1 PUT with NEITHER Content-Length NOR Transfer-Encoding hits the
    // dedicated `content_length_required` branch (not the Transfer-Encoding guard).
    for path in [
        blob_path(ADDR),
        ac_clean_path(ADDR),
        ac_dirty_path(&pk, ADDR),
    ] {
        let nonce = nonce_b64();
        let pop = sign_cas(&sk, "PUT", &path, &nonce, NOW);
        let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
        let r = send_raw_put(&pep.addr, &path, &hdrs, b"").await;
        assert_eq!(
            r.status, 400,
            "PUT {path} with neither Content-Length nor Transfer-Encoding must be 400: {}",
            r.body
        );
        assert_eq!(
            r.body, "content_length_required",
            "expected content_length_required for {path}"
        );
    }
    assert!(store.seen().is_empty());
}

// ---------- adversarial: Bazel backend domain separation (invariant 5) ----------

#[tokio::test]
async fn bazel_backend_domain_separates_clean_dirty_and_identities() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Bazel, None).await;
    let (sk1, pk1) = holder();
    let (sk2, pk2) = holder();
    let cred1 = pep.mint(
        &pk1,
        &[
            "cas_get",
            "cas_put",
            "ac_get",
            "ac_put_clean",
            "ac_put_dirty",
        ],
    );
    let cred2 = pep.mint(&pk2, &["ac_get", "ac_put_dirty"]);

    let want_clean = format!("/ac/{}", sha256_hex(&format!("clean:{ADDR}")));
    let want_dirty1 = format!("/ac/{}", sha256_hex(&format!("dirty:{pk1}:{ADDR}")));
    let want_dirty2 = format!("/ac/{}", sha256_hex(&format!("dirty:{pk2}:{ADDR}")));
    let want_blob = format!("/cas/{ADDR}");
    assert_ne!(want_clean, want_dirty1);
    assert_ne!(want_clean, want_dirty2);
    assert_ne!(want_dirty1, want_dirty2);

    // Same 64-hex key written to clean, dirty(pk1), dirty(pk2), and blob — zero collision.
    let r = signed_req(
        &pep,
        &sk1,
        &pk1,
        &cred1,
        "PUT",
        &ac_clean_path(ADDR),
        b"clean",
    )
    .await;
    assert_eq!(r.status, 201);
    let r = signed_req(
        &pep,
        &sk1,
        &pk1,
        &cred1,
        "PUT",
        &ac_dirty_path(&pk1, ADDR),
        b"dirty1",
    )
    .await;
    assert_eq!(r.status, 201);
    let r = signed_req(
        &pep,
        &sk2,
        &pk2,
        &cred2,
        "PUT",
        &ac_dirty_path(&pk2, ADDR),
        b"dirty2",
    )
    .await;
    assert_eq!(r.status, 201);
    let r = signed_req(&pep, &sk1, &pk1, &cred1, "PUT", &blob_path(ADDR), b"blob").await;
    assert_eq!(r.status, 201);

    assert_eq!(
        store.stored(&want_clean).as_deref(),
        Some(b"clean".as_slice())
    );
    assert_eq!(
        store.stored(&want_dirty1).as_deref(),
        Some(b"dirty1".as_slice())
    );
    assert_eq!(
        store.stored(&want_dirty2).as_deref(),
        Some(b"dirty2".as_slice())
    );
    assert_eq!(
        store.stored(&want_blob).as_deref(),
        Some(b"blob".as_slice())
    );

    // Clean write-once under Bazel style probes the hashed clean path and rejects with 409.
    let r_dup = signed_req(
        &pep,
        &sk1,
        &pk1,
        &cred1,
        "PUT",
        &ac_clean_path(ADDR),
        b"overwrite",
    )
    .await;
    assert_eq!(r_dup.status, 409);
    assert_eq!(r_dup.body, "already_exists");

    // Reads return each namespace's own distinct payload.
    assert_eq!(
        signed_req(&pep, &sk1, &pk1, &cred1, "GET", &ac_clean_path(ADDR), b"")
            .await
            .body,
        "clean"
    );
    assert_eq!(
        signed_req(
            &pep,
            &sk1,
            &pk1,
            &cred1,
            "GET",
            &ac_dirty_path(&pk1, ADDR),
            b""
        )
        .await
        .body,
        "dirty1"
    );
    assert_eq!(
        signed_req(
            &pep,
            &sk2,
            &pk2,
            &cred2,
            "GET",
            &ac_dirty_path(&pk2, ADDR),
            b""
        )
        .await
        .body,
        "dirty2"
    );
}

// ---------- adversarial: malformed paths (404), disallowed methods (405), PoP binding ----------

#[tokio::test]
async fn ac_malformed_paths_are_404() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_get", "ac_put_clean", "ac_put_dirty"]);

    let upper_addr = ADDR.to_uppercase();
    let short_addr = &ADDR[..63];
    let long_addr = format!("{ADDR}a");
    let too_long_id = "a".repeat(129);
    let upper_id = pk.to_uppercase();

    let bad_paths = [
        "/ac".to_string(),
        "/ac/".to_string(),
        "/ac/clean".to_string(),
        "/ac/clean/".to_string(),
        format!("/ac/clean/{upper_addr}"),
        format!("/ac/clean/{short_addr}"),
        format!("/ac/clean/{long_addr}"),
        format!("/ac/clean/{ADDR}/extra"),
        "/ac/dirty".to_string(),
        "/ac/dirty/".to_string(),
        format!("/ac/dirty/{ADDR}"),
        format!("/ac/dirty//{ADDR}"),
        format!("/ac/dirty/{too_long_id}/{ADDR}"),
        format!("/ac/dirty/{upper_id}/{ADDR}"),
        format!("/ac/dirty/{pk}/{upper_addr}"),
        format!("/ac/dirty/{pk}/{short_addr}"),
        format!("/ac/dirty/../clean/{ADDR}"),
        format!("/ac/dirty/%2e%2e/{ADDR}"),
        format!("/ac/dirty/{pk}/../{ADDR}"),
        format!("/ac/dirty/{pk}/{ADDR}/extra"),
        format!("/ac/other/{ADDR}"),
    ];
    for bad in &bad_paths {
        let r = signed_req(&pep, &sk, &pk, &cred, "GET", bad, b"").await;
        assert_eq!(r.status, 404, "{bad} must 404: {}", r.body);
    }
    assert!(store.seen().is_empty());
}

#[tokio::test]
async fn ac_disallowed_methods_are_405() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_get", "ac_put_clean", "ac_put_dirty"]);

    for path in [ac_clean_path(ADDR), ac_dirty_path(&pk, ADDR)] {
        for method in ["DELETE", "POST", "PATCH"] {
            let r = signed_req(&pep, &sk, &pk, &cred, method, &path, b"").await;
            assert_eq!(r.status, 405, "{method} {path} must 405: {}", r.body);
        }
    }
    assert!(store.seen().is_empty());
}

#[tokio::test]
async fn ac_tampered_path_or_method_breaks_pop_401() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["ac_get", "ac_put_clean", "ac_put_dirty"]);

    // Sign for dirty PUT, replay against clean PUT -> PoP fails 401.
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "PUT", &ac_dirty_path(&pk, ADDR), &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(
        &pep.addr,
        "PUT",
        &ac_clean_path(ADDR),
        &hdrs,
        b"x",
        Some("1"),
    )
    .await;
    assert_eq!(r.status, 401, "dirty->clean path swap must 401: {}", r.body);

    // Sign for GET, send HEAD -> PoP fails 401.
    let nonce = nonce_b64();
    let pop = sign_cas(&sk, "GET", &ac_clean_path(ADDR), &nonce, NOW);
    let hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
    let r = send(&pep.addr, "HEAD", &ac_clean_path(ADDR), &hdrs, b"", None).await;
    assert_eq!(r.status, 401, "GET->HEAD method swap must 401: {}", r.body);
    assert!(store.seen().is_empty());
}

// ---------- adversarial: concurrent PUT /ac/clean/<hex> TOCTOU serialization ----------

#[tokio::test]
async fn ac_clean_concurrent_puts_serialize_so_one_wins_and_other_gets_409() {
    let store = StatefulStore::start().await;
    // Slow backend PUT so an unserialized concurrent PUT would also see HEAD -> 404.
    store.set_put_delay(Some(std::time::Duration::from_millis(150)));
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Bazel, None).await;
    let (sk1, pk1) = holder();
    let (sk2, pk2) = holder();
    let cred1 = pep.mint(&pk1, &["ac_put_clean"]);
    let cred2 = pep.mint(&pk2, &["ac_put_clean"]);
    let path = ac_clean_path(ADDR);

    let (r1, r2) = tokio::join!(
        signed_req(&pep, &sk1, &pk1, &cred1, "PUT", &path, b"winner-1"),
        signed_req(&pep, &sk2, &pk2, &cred2, "PUT", &path, b"winner-2"),
    );

    let backend_path = format!("/ac/{}", sha256_hex(&format!("clean:{ADDR}")));
    let puts: Vec<_> = store
        .seen()
        .into_iter()
        .filter(|r| r.method == "PUT")
        .collect();
    assert_eq!(
        puts.len(),
        1,
        "backend must receive exactly 1 PUT across concurrent writers, saw {} (r1={}, r2={})",
        puts.len(),
        r1.status,
        r2.status
    );

    match (r1.status, r2.status) {
        (200 | 201, 409) => {
            assert_eq!(r2.body, "already_exists");
            assert_eq!(
                store.stored(&backend_path).as_deref(),
                Some(b"winner-1".as_slice())
            );
        }
        (409, 200 | 201) => {
            assert_eq!(r1.body, "already_exists");
            assert_eq!(
                store.stored(&backend_path).as_deref(),
                Some(b"winner-2".as_slice())
            );
        }
        other => panic!(
            "expected one 200/201 and one 409 already_exists, got {other:?} (r1={:?}, r2={:?})",
            r1.body, r2.body
        ),
    }
}

#[tokio::test]
async fn put_with_transfer_encoding_is_rejected_400() {
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_put", "ac_put_clean", "ac_put_dirty"]);

    for path in [
        blob_path(ADDR),
        ac_clean_path(ADDR),
        ac_dirty_path(&pk, ADDR),
    ] {
        let nonce = nonce_b64();
        let pop = sign_cas(&sk, "PUT", &path, &nonce, NOW);
        let mut hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
        hdrs.push(("transfer-encoding", "chunked".to_string()));
        let r = send_raw_put(&pep.addr, &path, &hdrs, b"5\r\nhello\r\n0\r\n\r\n").await;
        assert_eq!(
            r.status, 400,
            "Transfer-Encoding on PUT {path} must be 400: {}",
            r.body
        );
        assert_eq!(
            r.body, "transfer_encoding_not_allowed",
            "expected transfer_encoding_not_allowed for {path}"
        );
    }
    assert!(
        store.seen().is_empty(),
        "rejected Transfer-Encoding PUT must never reach backend"
    );
}

#[tokio::test]
async fn put_with_transfer_encoding_and_content_length_smuggling_is_400() {
    // Classic CL.TE smuggling attempt: both Transfer-Encoding: chunked and Content-Length
    // on the same PUT must fail closed with 400 and never reach the backend.
    let store = StatefulStore::start().await;
    let pep = start_pep_styled(&store.addr, 1 << 30, BackendStyle::Passthrough, None).await;
    let (sk, pk) = holder();
    let cred = pep.mint(&pk, &["cas_put", "ac_put_clean", "ac_put_dirty"]);

    for path in [
        blob_path(ADDR),
        ac_clean_path(ADDR),
        ac_dirty_path(&pk, ADDR),
    ] {
        let nonce = nonce_b64();
        let pop = sign_cas(&sk, "PUT", &path, &nonce, NOW);
        let mut hdrs = auth_headers(&cred, &pk, &nonce, NOW, &pop);
        hdrs.push(("transfer-encoding", "chunked".to_string()));
        hdrs.push(("content-length", "5".to_string()));
        let r = send_raw_put(&pep.addr, &path, &hdrs, b"5\r\nhello\r\n0\r\n\r\n").await;
        assert_eq!(
            r.status, 400,
            "CL+TE smuggling PUT {path} must be 400: {}",
            r.body
        );
    }
    assert!(
        store.seen().is_empty(),
        "smuggled PUT must never reach backend"
    );
}
