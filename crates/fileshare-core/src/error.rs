use std::io;
use std::path::PathBuf;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("File error: {0}")]
    Io(#[from] io::Error),
    /// Something that was to be sent.
    #[error("{}", crate::manifest::unreadable_at(.0, .1))]
    Unreadable(PathBuf, io::Error),
    /// The same, as all of what's there is away.
    #[error("{} isn't there right now (a removed drive?)", .0.display())]
    Away(PathBuf),
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("handshake failed: {0}")]
    Handshake(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("transfer cancelled: {0}")]
    Cancelled(String),
    #[error("Timed out")]
    Timeout,
    #[error("The connection closed")]
    Closed,
    /// Someone on the way doesn't let it pass, for a reason that people can do
    /// something about.
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Other(String),
}

impl Error {
    pub fn malformed(m: impl Into<String>) -> Self {
        Self::Malformed(m.into())
    }
    pub fn protocol(m: impl Into<String>) -> Self {
        Self::Protocol(m.into())
    }
    /// Whether retrying on a fresh connection can plausibly succeed.
    pub fn is_transient(&self) -> bool {
        !matches!(
            self,
            Error::Auth(_) | Error::Cancelled(_) | Error::Unsupported(_)
        )
    }
}

impl From<postcard::Error> for Error {
    fn from(e: postcard::Error) -> Self {
        Error::Malformed(e.to_string())
    }
}
