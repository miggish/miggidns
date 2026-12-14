//! What can go wrong when calling the control plane.

/// An error of a [`Client`](crate::Client) call.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The control plane answered with an error status.
    #[error("{message} ({status})")]
    Api {
        /// The HTTP status.
        status: u16,
        /// A machine-readable code; the control plane sends none, so it is
        /// always `None` here.
        code: Option<String>,
        /// The control plane's message, or the body's text or the status
        /// text when the answer was not an error body.
        message: String,
    },
    /// No answer: connecting, TLS or the connection failed. The text has
    /// the whole chain of causes.
    #[error("{0}")]
    Transport(String),
    /// Connecting or the whole request took too long.
    #[error("the request timed out")]
    Timeout,
    /// An answer that is not what the route returns.
    #[error("unexpected answer from the API: {0}")]
    Decode(String),
    /// A bad base URL, CA, token or path segment, found before any request.
    #[error("{0}")]
    Config(String),
}

impl Error {
    /// The HTTP status of an [`Error::Api`]; `None` for every other error.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The error code of an [`Error::Api`]; the control plane sends none, so
    /// this is always `None` (kept for the same surface as other service
    /// clients).
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => code.as_deref(),
            _ => None,
        }
    }
}
