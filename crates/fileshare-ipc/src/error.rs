//! Error types and JSON-RPC error mapping for `fileshare-ipc`.

use fileshare_core::Error as CoreError;
use thiserror::Error;

pub type Result<T, E = IpcError> = std::result::Result<T, E>;

/// Standard and FileShare-specific JSON-RPC 2.0 error codes.
pub mod codes {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;

    pub const NOT_FOUND: i64 = -32001;
    pub const AUTH: i64 = -32002;
    pub const PROTOCOL: i64 = -32003;
    pub const UNSUPPORTED: i64 = -32004;
    pub const TIMEOUT: i64 = -32005;
    pub const MALFORMED: i64 = -32006;
    pub const INTEGRITY: i64 = -32007;
    pub const CANCELLED: i64 = -32008;
    pub const OTHER: i64 = -32009;
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("ipc daemon already running at {0}")]
    AlreadyRunning(String),

    #[error("Lost the connection to the FileShare service. Is it still running?")]
    Closed,

    #[error("The FileShare service didn't answer in time.")]
    Timeout,

    #[error("{0}")]
    Protocol(String),

    #[error("invalid params: {0}")]
    InvalidParams(String),

    #[error("Not found: {0}")]
    NotFound(String),

    // What the user reads is the message; the code is for programs.
    #[error("{message}")]
    Rpc { code: i64, message: String },

    #[error("{0}")]
    Core(#[from] CoreError),
}

impl IpcError {
    pub fn is_not_running(&self) -> bool {
        match self {
            IpcError::Io(e) => matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionReset
            ),
            _ => false,
        }
    }

    pub fn to_rpc_code_and_message(&self) -> (i64, String) {
        match self {
            IpcError::Rpc { code, message } => (*code, message.clone()),
            IpcError::InvalidParams(m) => (codes::INVALID_PARAMS, m.clone()),
            IpcError::NotFound(m) => (codes::NOT_FOUND, m.clone()),
            IpcError::Protocol(m) => (codes::PROTOCOL, m.clone()),
            IpcError::Timeout => (codes::TIMEOUT, self.to_string()),
            IpcError::Closed => (codes::OTHER, self.to_string()),
            IpcError::Json(e) => (codes::PARSE_ERROR, e.to_string()),
            IpcError::Io(e) => (codes::OTHER, e.to_string()),
            IpcError::AlreadyRunning(m) => (codes::OTHER, format!("already running: {m}")),
            // The code says what kind it is.
            IpcError::Core(c @ (CoreError::Malformed(m) | CoreError::NotFound(m))) => {
                (core_error_code(c), m.clone())
            }
            IpcError::Core(c) => (core_error_code(c), c.to_string()),
        }
    }
}

fn core_error_code(e: &CoreError) -> i64 {
    match e {
        CoreError::NotFound(_) => codes::NOT_FOUND,
        CoreError::Unreadable(_, e) if e.kind() == std::io::ErrorKind::NotFound => codes::NOT_FOUND,
        CoreError::Auth(_) => codes::AUTH,
        CoreError::Protocol(_) | CoreError::Handshake(_) => codes::PROTOCOL,
        CoreError::Unsupported(_) => codes::UNSUPPORTED,
        CoreError::Timeout => codes::TIMEOUT,
        CoreError::Malformed(_) => codes::MALFORMED,
        CoreError::Integrity(_) => codes::INTEGRITY,
        CoreError::Cancelled(_) => codes::CANCELLED,
        CoreError::Io(_)
        | CoreError::Unreadable(..)
        | CoreError::Away(_)
        | CoreError::Closed
        | CoreError::Refused(_)
        | CoreError::Other(_) => codes::OTHER,
    }
}
