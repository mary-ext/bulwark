//! upstream errors.

use std::sync::Arc;

use http::StatusCode;

/// errors that can occur talking to an upstream resolver.
#[derive(Debug, thiserror::Error, Clone)]
pub enum UpstreamError {
	/// no response arrived in time.
	#[error("timed out")]
	Timeout,
	/// a socket operation failed or the connection closed.
	#[error("i/o error: {0}")]
	Io(String),
	/// a message was malformed or did not match its query.
	#[error("dns protocol error: {0}")]
	Proto(String),
	/// the upstream answered with an error response code.
	#[error("upstream returned {0}")]
	Rcode(String),
	/// TLS setup or the handshake failed.
	#[error("tls error: {0}")]
	Tls(String),
	/// a QUIC connection or stream failed.
	#[error("quic error: {0}")]
	Quic(String),
	/// an HTTP request failed or its response was unacceptable.
	#[error("http error: {0}")]
	Http(String),
	/// an HTTP request was answered with a status other than success.
	#[error("http error: status {0}")]
	Status(StatusCode),
	/// the upstream's hostname did not resolve.
	#[error("bootstrap failed to resolve {0}")]
	Bootstrap(String),
	/// the pool is empty.
	#[error("no upstreams configured")]
	NoUpstreams,
	/// every attempted upstream failed; carries the last failure.
	#[error("all upstreams failed; last error: {0}")]
	AllFailed(Box<UpstreamError>),
	/// an upstream spec could not be parsed.
	#[error("invalid upstream spec: {0}")]
	InvalidSpec(String),
}

impl From<std::io::Error> for UpstreamError {
	fn from(e: std::io::Error) -> Self {
		Self::Io(e.to_string())
	}
}

/// result of an upstream operation.
pub type Result<T> = std::result::Result<T, UpstreamError>;

/// shared (cloneable) error used by the single-flight machinery, where one
/// computed result is handed to many awaiting callers.
pub type SharedResult<T> = std::result::Result<T, Arc<UpstreamError>>;
