//! transport interface.

use std::time::Duration;

use futures::future::BoxFuture;

use crate::error::Result;

/// shared idle timeout for persistent upstream connections.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// a way to reach one upstream.
pub trait Transport: Send + Sync {
	/// sends an encoded query and returns the encoded response to it. transaction ids are up to the
	/// transport: the query's is ignored and the response's is arbitrary.
	fn query<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>>;

	/// abandons current connections, so that the next query makes a new one. for when an upstream
	/// falls silent, which a connection cannot tell apart from having been forgotten by it.
	fn reset(&self);
}
