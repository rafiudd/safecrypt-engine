use std::fmt;

/// Errors surfaced by [`crate::client::RcloneClient`].
#[derive(Debug, thiserror::Error)]
pub enum RcloneError {
    /// An `RcloneClient` already exists in this process. `librclone` is a
    /// global C library — only one initialized instance is supported.
    #[error("an RcloneClient is already initialized in this process")]
    AlreadyInitialized,

    /// The RPC call reached `librclone` but it returned a non-2xx status.
    #[error("rclone RPC {method} failed (status {status}): {body}")]
    Rpc {
        method: String,
        status: i32,
        body: RpcErrorBody,
    },

    /// `librclone` returned output that isn't valid JSON.
    #[error("rclone RPC {method} returned invalid JSON: {source}")]
    InvalidResponse {
        method: String,
        #[source]
        source: serde_json::Error,
    },

    /// A local (non-RPC) failure — staging-directory I/O, key derivation,
    /// encrypt/decrypt. Folded into this enum so callers keep a single
    /// `Result<_, RcloneError>` error path instead of a second error type.
    #[error("{0}")]
    Local(String),
}

/// The body of a failed RPC response — either a parsed JSON error object or,
/// if `librclone` didn't return valid JSON, the raw string.
#[derive(Debug, Clone)]
pub enum RpcErrorBody {
    Json(serde_json::Value),
    Raw(String),
}

impl fmt::Display for RpcErrorBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpcErrorBody::Json(v) => write!(f, "{v}"),
            RpcErrorBody::Raw(s) => write!(f, "{s}"),
        }
    }
}