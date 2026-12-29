//! persistent connections shared by concurrent queries.

use std::collections::HashMap;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bulwark_wire::response::answers;
use futures::future::BoxFuture;
use futures::FutureExt;
use parking_lot::Mutex;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::bootstrap::SharedBootstrap;
use crate::error::{Result, UpstreamError};
use crate::spec::{Host, UpstreamSpec};
use crate::transport::Transport;

// #region reuse

/// a connection that can carry several queries at once.
pub(crate) trait Connection: Send + Sync {
	/// sends a query and waits for its response.
	fn exchange(&self, query: &[u8]) -> impl Future<Output = Result<Vec<u8>>> + Send;

	/// whether the connection can no longer be used.
	fn is_closed(&self) -> bool;
}

/// opens connections to one address of an upstream.
pub(crate) trait Dial: Send + Sync {
	/// the kind of connection opened.
	type Conn: Connection;

	/// opens a connection.
	fn dial(&self, addr: SocketAddr) -> impl Future<Output = Result<Self::Conn>> + Send;
}

/// time allowed for connecting to an address while there are others to try.
const ADDRESS_PATIENCE: Duration = Duration::from_secs(1);

/// tries each of an upstream's addresses, reporting the last one's error if all fail.
async fn dial_any<D: Dial>(
	spec: &UpstreamSpec,
	dialer: &D,
	bootstrap: &SharedBootstrap,
) -> Result<D::Conn> {
	let ips = match &spec.host {
		Host::Ip(ip) => vec![*ip],
		Host::Name(name) => bootstrap.resolve(name).await?,
	};
	let (last, others) = ips
		.split_last()
		.ok_or_else(|| UpstreamError::Bootstrap(spec.host.to_string()))?;
	for ip in others {
		let dialing = dialer.dial(SocketAddr::new(*ip, spec.port));
		match tokio::time::timeout(ADDRESS_PATIENCE, dialing).await {
			Ok(Ok(conn)) => return Ok(conn),
			Ok(Err(e)) => tracing::debug!(upstream = %spec, %ip, error = %e, "connecting failed"),
			Err(_) => tracing::debug!(upstream = %spec, %ip, "connecting timed out"),
		}
	}
	dialer.dial(SocketAddr::new(*last, spec.port)).await
}

/// returns a copy of the query with a transaction id of zero, for transports that pair queries with
/// responses by themselves.
pub(crate) fn with_zero_id(query: &[u8]) -> Vec<u8> {
	let mut query = query.to_vec();
	query[..2].fill(0);
	query
}

/// fails unless a response answers the query.
pub(crate) fn check_answer(query: &[u8], response: &[u8]) -> Result<()> {
	if answers(query, response) {
		return Ok(());
	}
	Err(UpstreamError::Proto("response does not match query".into()))
}

/// the local address for sockets that talk to `remote`.
pub(crate) fn local_for(remote: SocketAddr) -> SocketAddr {
	match remote {
		SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
		SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
	}
}

/// transport that connects anew for each query, for servers that may close after one.
pub(crate) struct PerQuery<D: Dial> {
	spec: UpstreamSpec,
	dialer: D,
	bootstrap: SharedBootstrap,
}

impl<D: Dial> PerQuery<D> {
	pub(crate) fn new(spec: UpstreamSpec, dialer: D, bootstrap: SharedBootstrap) -> Self {
		Self {
			spec,
			dialer,
			bootstrap,
		}
	}
}

impl<D: Dial> Transport for PerQuery<D> {
	fn query<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
		async move {
			let conn = dial_any(&self.spec, &self.dialer, &self.bootstrap).await?;
			conn.exchange(query).await
		}
		.boxed()
	}

	fn reset(&self) {}
}

/// transport that connects on demand and reuses the connection until it closes.
pub(crate) struct Persistent<D: Dial> {
	spec: UpstreamSpec,
	dialer: D,
	conn: tokio::sync::Mutex<Option<Arc<D::Conn>>>,
	bootstrap: SharedBootstrap,
}

impl<D: Dial> Persistent<D> {
	pub(crate) fn new(spec: UpstreamSpec, dialer: D, bootstrap: SharedBootstrap) -> Self {
		Self {
			spec,
			dialer,
			conn: tokio::sync::Mutex::new(None),
			bootstrap,
		}
	}

	/// returns the open connection, if there is one.
	async fn open_connection(&self) -> Option<Arc<D::Conn>> {
		let conn = self.conn.lock().await;
		conn.as_ref().filter(|c| !c.is_closed()).cloned()
	}

	/// returns an open connection other than `failed`, dialing if necessary.
	async fn connect(&self, failed: Option<&Arc<D::Conn>>) -> Result<Arc<D::Conn>> {
		let mut slot = self.conn.lock().await;
		if let Some(conn) = slot.as_ref() {
			let is_failed = failed.is_some_and(|f| Arc::ptr_eq(f, conn));
			if !is_failed && !conn.is_closed() {
				return Ok(conn.clone());
			}
		}
		*slot = None;
		let conn = Arc::new(dial_any(&self.spec, &self.dialer, &self.bootstrap).await?);
		*slot = Some(conn.clone());
		Ok(conn)
	}

	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		// servers close idle connections whenever they like, so failing on a reused one says little.
		let mut stale = None;
		if let Some(conn) = self.open_connection().await {
			match conn.exchange(query).await {
				Ok(response) => return Ok(response),
				// the connection works, as the server has responded.
				Err(e @ UpstreamError::Status(_)) => return Err(e),
				Err(e) => {
					tracing::debug!(upstream = %self.spec, error = %e, "retrying on a new connection");
					stale = Some(conn);
				}
			}
		}
		let conn = self.connect(stale.as_ref()).await?;
		conn.exchange(query).await
	}
}

impl<D: Dial> Transport for Persistent<D> {
	fn query<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
		self.exchange(query).boxed()
	}

	fn reset(&self) {
		// while locked, a new connection is already being made.
		if let Ok(mut slot) = self.conn.try_lock() {
			*slot = None;
		}
	}
}

// #endregion

// #region multiplexing

/// queries waiting for responses that may arrive in any order.
#[derive(Default)]
pub(crate) struct Waiters {
	state: Mutex<WaitersState>,
}

/// a query that was sent.
struct Sent {
	query: Vec<u8>,
	/// where to send the response, until there is one.
	response: Option<oneshot::Sender<Vec<u8>>>,
}

#[derive(Default)]
struct WaitersState {
	/// queries by transaction id.
	by_id: HashMap<u16, Sent>,
	closed: bool,
}

/// a registered query, forgotten when dropped.
pub(crate) struct Waiter<'a> {
	id: u16,
	response: oneshot::Receiver<Vec<u8>>,
	waiters: &'a Waiters,
}

impl Waiters {
	/// registers a query, returning a copy to send with an unpredictable transaction id.
	pub(crate) fn register(&self, query: &[u8]) -> Result<(Vec<u8>, Waiter<'_>)> {
		let (tx, response) = oneshot::channel();
		let mut state = self.state.lock();
		// half of all ids are plenty, and keep the search for a free one short.
		if state.closed || state.by_id.len() > usize::from(u16::MAX / 2) {
			return Err(closed());
		}
		let id = loop {
			let id: u16 = rand::random();
			if !state.by_id.contains_key(&id) {
				break id;
			}
		};
		let mut query = query.to_vec();
		query[..2].copy_from_slice(&id.to_be_bytes());
		let sent = Sent {
			query: query.clone(),
			response: Some(tx),
		};
		state.by_id.insert(id, sent);
		drop(state);
		let waiter = Waiter {
			id,
			response,
			waiters: self,
		};
		Ok((query, waiter))
	}

	/// hands a response to the query it answers. anything else is dropped without disturbing the
	/// query, since it may have been forged.
	pub(crate) fn deliver(&self, response: Vec<u8>) {
		let Some(&id) = response.first_chunk() else {
			return;
		};
		let id = u16::from_be_bytes(id);
		let mut state = self.state.lock();
		let sent = state.by_id.get_mut(&id);
		// the entry stays until its waiter is dropped, so that the id is not reused before.
		let waiting = sent
			.filter(|sent| answers(&sent.query, &response))
			.and_then(|sent| sent.response.take());
		if let Some(tx) = waiting {
			let _ = tx.send(response);
		}
	}

	/// refuses new queries and fails the waiting ones.
	pub(crate) fn close(&self) {
		let mut state = self.state.lock();
		state.closed = true;
		state.by_id.clear();
	}

	/// closes unless queries are waiting. returns whether it did.
	pub(crate) fn close_if_idle(&self) -> bool {
		let mut state = self.state.lock();
		state.closed |= state.by_id.is_empty();
		state.closed
	}

	pub(crate) fn is_closed(&self) -> bool {
		self.state.lock().closed
	}
}

impl Waiter<'_> {
	/// waits for the response.
	pub(crate) async fn response(mut self) -> Result<Vec<u8>> {
		(&mut self.response).await.map_err(|_| closed())
	}
}

impl Drop for Waiter<'_> {
	fn drop(&mut self) {
		self.waiters.state.lock().by_id.remove(&self.id);
	}
}

fn closed() -> UpstreamError {
	UpstreamError::Io("connection closed".into())
}

/// a task that ends with its owner.
pub(crate) struct OwnedTask(pub(crate) JoinHandle<()>);

impl Drop for OwnedTask {
	fn drop(&mut self) {
		self.0.abort();
	}
}

// #endregion

#[cfg(test)]
mod tests {
	use bulwark_wire::consts::{RCODE_NOERROR, TYPE_A};
	use bulwark_wire::query::QueryKey;
	use bulwark_wire::response::Synthesized;

	use super::*;

	fn key(name: &str) -> QueryKey {
		QueryKey::for_name(name, TYPE_A).unwrap()
	}

	/// an answer to `name` with the transaction id of `query`.
	fn answer(query: &[u8], name: &str) -> Vec<u8> {
		let mut response = Synthesized::new(&key(name), RCODE_NOERROR)
			.finish()
			.bytes()
			.to_vec();
		response[..2].copy_from_slice(&query[..2]);
		response
	}

	#[tokio::test]
	async fn forged_responses_do_not_disturb_the_query() {
		let waiters = Waiters::default();
		let (query, waiter) = waiters.register(&key("good.test").to_query()).unwrap();

		waiters.deliver(answer(&query, "evil.test"));
		waiters.deliver(vec![query[0], query[1]]);
		let genuine = answer(&query, "good.test");
		waiters.deliver(genuine.clone());

		assert_eq!(waiter.response().await.unwrap(), genuine);
	}

	#[tokio::test]
	async fn closing_fails_waiting_queries() {
		let waiters = Waiters::default();
		let (_, waiter) = waiters.register(&key("a.test").to_query()).unwrap();
		assert!(!waiters.close_if_idle(), "a query is waiting");
		waiters.close();
		assert!(waiter.response().await.is_err());
		assert!(waiters.register(&key("a.test").to_query()).is_err());
	}

	#[test]
	fn abandoned_queries_are_forgotten() {
		let waiters = Waiters::default();
		drop(waiters.register(&key("a.test").to_query()).unwrap());
		assert!(waiters.close_if_idle());
	}
}
