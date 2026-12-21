//! Canonical request strings — the exact bytes a runner proof-of-possession signs.
//! One source of truth for both the runner (Go) and the PEP (Rust): the PEP
//! rebuilds the canonical string from structured request fields rather than
//! trusting a client-supplied string.
//!
//! Only the RUNNER surfaces use a canonical string. The browser-facing HTTP
//! surface authenticates with an RFC 9449 DPoP proof JWT instead (see
//! [`crate::dpop`]); it has no `Op` because its proof is self-describing and
//! library-verified, not a bespoke canonical.

/// A parsed path on the CAS/AC HTTP surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasPath {
    /// `/blobs/sha256/<64-lowercase-hex>`
    Blob { hex: String },
    /// `/ac/clean/<64-lowercase-hex>`
    AcClean { hex: String },
    /// `/ac/dirty/<id_hex>/<64-lowercase-hex>` (`id_hex` matches `^[0-9a-f]{1,128}$`)
    AcDirty { id: String, hex: String },
}

impl CasPath {
    /// Parse a request path on the CAS/AC surface, or `None` if malformed.
    pub fn parse(path: &str) -> Option<Self> {
        if let Some(hex) = path.strip_prefix("/blobs/sha256/") {
            return is_sha256_hex(hex).then(|| CasPath::Blob {
                hex: hex.to_string(),
            });
        }
        if let Some(hex) = path.strip_prefix("/ac/clean/") {
            return is_sha256_hex(hex).then(|| CasPath::AcClean {
                hex: hex.to_string(),
            });
        }
        if let Some(rest) = path.strip_prefix("/ac/dirty/") {
            let (id, hex) = rest.split_once('/')?;
            if is_identity_hex(id) && is_sha256_hex(hex) {
                return Some(CasPath::AcDirty {
                    id: id.to_string(),
                    hex: hex.to_string(),
                });
            }
        }
        None
    }

    /// Whether this path targets the Action Cache (`/ac/*`).
    pub fn is_ac(&self) -> bool {
        matches!(self, CasPath::AcClean { .. } | CasPath::AcDirty { .. })
    }

    /// The 64-char lowercase hex digest segment of the path.
    pub fn hex(&self) -> &str {
        match self {
            CasPath::Blob { hex } | CasPath::AcClean { hex } | CasPath::AcDirty { hex, .. } => hex,
        }
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && is_lower_hex(s)
}

fn is_identity_hex(s: &str) -> bool {
    (1..=128).contains(&s.len()) && is_lower_hex(s)
}

/// The operation an authenticated runner request performs, with everything
/// needed to rebuild its canonical string and to name the required capability.
#[derive(Debug, Clone)]
pub enum Op {
    /// A CAS or Action Cache request. Canonical: `cas/v0 <METHOD> <path> <nonce> <ts>`.
    /// The address in the path IS the content commitment for blob PUTs, so the
    /// signature binds the bytes without hashing twice.
    Cas { method: String, path: String },
    /// A dispatcher runner-surface request. Canonical:
    /// `dispatch/v0 <verb> <sha256hex(inner_frame_bytes)> <nonce> <ts>`.
    Dispatch {
        verb: String,
        frame_sha256_hex: String,
    },
}

impl Op {
    /// Rebuild the canonical string that the PoP signature must cover.
    pub fn canonical(&self, nonce_b64: &str, ts_ms: i64) -> String {
        match self {
            Op::Cas { method, path } => {
                format!("cas/v0 {} {} {} {}", method, path, nonce_b64, ts_ms)
            }
            Op::Dispatch {
                verb,
                frame_sha256_hex,
            } => {
                format!(
                    "dispatch/v0 {} {} {} {}",
                    verb, frame_sha256_hex, nonce_b64, ts_ms
                )
            }
        }
    }

    /// Whether this operation targets the Action Cache (`/ac/*`) surface.
    pub fn is_ac(&self) -> bool {
        match self {
            Op::Cas { path, .. } => path == "/ac" || path.starts_with("/ac/"),
            Op::Dispatch { .. } => false,
        }
    }

    /// The primary right (capability) this operation requires.
    pub fn required_right(&self) -> &str {
        match self {
            Op::Cas { method, path } => {
                if path == "/ac" || path.starts_with("/ac/") {
                    match CasPath::parse(path) {
                        Some(CasPath::AcClean { .. }) => match method.as_str() {
                            "GET" | "HEAD" => "ac_get",
                            "PUT" => "ac_put_clean",
                            _ => "cas_deny",
                        },
                        Some(CasPath::AcDirty { .. }) => match method.as_str() {
                            "GET" | "HEAD" => "ac_get",
                            "PUT" => "ac_put_dirty",
                            _ => "cas_deny",
                        },
                        _ => "cas_deny",
                    }
                } else {
                    match method.as_str() {
                        "GET" | "HEAD" => "cas_get",
                        "PUT" => "cas_put",
                        _ => "cas_deny",
                    }
                }
            }
            Op::Dispatch { verb, .. } => verb.as_str(),
        }
    }

    /// Rights that satisfy this operation for a caller whose verified identity is
    /// `identity_id`.
    ///
    /// Almost every operation requires a single right (`required_right()`). For
    /// `PUT /ac/dirty/<id>/<hex>`, the caller may satisfy authorization with
    /// `ac_put_dirty` iff `<id> == identity_id`, OR with `ac_put_clean` for any `<id>`.
    pub(crate) fn accepted_rights(&self, identity_id: &str) -> Vec<&str> {
        if let Op::Cas { method, path } = self {
            if method == "PUT" {
                if let Some(CasPath::AcDirty { id, .. }) = CasPath::parse(path) {
                    return if id == identity_id {
                        vec!["ac_put_dirty", "ac_put_clean"]
                    } else {
                        vec!["ac_put_clean"]
                    };
                }
            }
        }
        vec![self.required_right()]
    }
}
