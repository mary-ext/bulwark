//! Plain-DNS bootstrap resolution for encrypted upstreams.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulwark_wire::consts::{RCODE_NOERROR, TYPE_A, TYPE_AAAA};
use bulwark_wire::message::Message;
use bulwark_wire::query::QueryKey;
use parking_lot::Mutex;

use crate::connection::{Connection, Dial};
use crate::error::{Result, UpstreamError};
use crate::udp::UdpDialer;

const CACHE_TTL: Duration = Duration::from_secs(300);

/// how long to wait after a failed refresh of an expired entry.
const RETRY_DELAY: Duration = Duration::from_secs(30);

/// time allowed for each server. short enough to try another within one upstream query.
const SERVER_TIMEOUT: Duration = Duration::from_millis(1500);

struct Entry {
	ips: Vec<IpAddr>,
	/// when to look the name up again. the addresses stay in use until that succeeds.
	refresh_at: Instant,
}

/// resolves hostnames through bootstrap servers with a short cache.
pub struct Bootstrap {
	servers: Vec<SocketAddr>,
	cache: Mutex<HashMap<String, Entry>>,
}

impl Bootstrap {
	/// creates a resolver over the given servers (e.g. `1.1.1.1:53`), falling back to Cloudflare
	/// and Google if the list is empty.
	pub fn new(mut servers: Vec<SocketAddr>) -> Self {
		if servers.is_empty() {
			servers = vec![
				SocketAddr::from(([1, 1, 1, 1], 53)),
				SocketAddr::from(([8, 8, 8, 8], 53)),
			];
		}
		Self {
			servers,
			cache: Mutex::new(HashMap::new()),
		}
	}

	/// resolve `host` to one or more IP addresses; literals are returned
	/// as-is.
	///
	/// # Errors
	///
	/// returns [`UpstreamError::Bootstrap`] if no server returns an address.
	pub async fn resolve(self: &Arc<Self>, host: &str) -> Result<Vec<IpAddr>> {
		if let Ok(ip) = host.parse::<IpAddr>() {
			return Ok(vec![ip]);
		}

		if let Some(ips) = self.cached(host) {
			return Ok(ips);
		}
		self.look_up(host).await
	}

	/// asks the servers for a host's addresses and caches them.
	async fn look_up(&self, host: &str) -> Result<Vec<IpAddr>> {
		let (v4, v6) = tokio::join!(self.ask_any(host, TYPE_A), self.ask_any(host, TYPE_AAAA));
		let ips = [v4, v6].concat();
		if ips.is_empty() {
			return Err(UpstreamError::Bootstrap(host.to_string()));
		}
		self.cache.lock().insert(
			host.to_string(),
			Entry {
				ips: ips.clone(),
				refresh_at: Instant::now() + CACHE_TTL,
			},
		);
		Ok(ips)
	}

	/// returns the known addresses of a host, refreshing them in the background once they expire.
	fn cached(self: &Arc<Self>, host: &str) -> Option<Vec<IpAddr>> {
		let mut cache = self.cache.lock();
		let entry = cache.get_mut(host)?;
		let now = Instant::now();
		if entry.refresh_at <= now {
			entry.refresh_at = now + RETRY_DELAY;
			let (this, host) = (self.clone(), host.to_string());
			tokio::spawn(async move { this.look_up(&host).await });
		}
		Some(entry.ips.clone())
	}

	/// returns the addresses from the first server that answers.
	async fn ask_any(&self, host: &str, rtype: u16) -> Vec<IpAddr> {
		let Some(key) = QueryKey::for_name(host, rtype) else {
			return Vec::new();
		};
		let query = key.to_query();
		for server in &self.servers {
			match tokio::time::timeout(SERVER_TIMEOUT, ask(*server, &query)).await {
				Ok(Ok(response)) => {
					if let Some(ips) = addresses(&response) {
						return ips;
					}
				}
				Ok(Err(e)) => tracing::debug!(%server, host, error = %e, "bootstrap query failed"),
				Err(_) => tracing::debug!(%server, host, "bootstrap query timed out"),
			}
		}
		Vec::new()
	}
}

async fn ask(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
	UdpDialer.dial(server).await?.exchange(query).await
}

/// reads the addresses in a successful response, which may have none.
fn addresses(response: &[u8]) -> Option<Vec<IpAddr>> {
	let message = Message::parse(response).filter(|m| m.rcode() == RCODE_NOERROR)?;
	Some(message.answers().flat_map(|r| r.addresses()).collect())
}

/// shared bootstrap handle.
pub type SharedBootstrap = Arc<Bootstrap>;

#[cfg(test)]
mod tests {
	use std::net::Ipv4Addr;
	use std::sync::atomic::{AtomicU8, Ordering};

	use bulwark_wire::response::Synthesized;
	use tokio::net::UdpSocket;

	use super::*;

	/// answers A queries with 192.0.2.`last`, and others without records.
	async fn spawn_server(last: Arc<AtomicU8>) -> SocketAddr {
		let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let addr = socket.local_addr().unwrap();
		tokio::spawn(async move {
			let mut buf = [0; 512];
			while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
				let query = Message::parse(&buf[..len]).unwrap();
				let key = QueryKey::new(query.question(), Default::default());
				let mut response = Synthesized::new(&key, RCODE_NOERROR);
				if key.rtype() == TYPE_A {
					let ip = [192, 0, 2, last.load(Ordering::SeqCst)];
					response = response.answer(TYPE_A, 60, &ip);
				}
				let mut response = response.finish().bytes().to_vec();
				response[..2].copy_from_slice(&buf[..2]);
				socket.send_to(&response, peer).await.unwrap();
			}
		});
		addr
	}

	#[tokio::test]
	async fn accepts_missing_records_and_refreshes_in_the_background() {
		let last = Arc::new(AtomicU8::new(1));
		let server = spawn_server(last.clone()).await;
		let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let bootstrap = Arc::new(Bootstrap::new(vec![server, silent.local_addr().unwrap()]));
		let ip = |last| vec![IpAddr::from(Ipv4Addr::new(192, 0, 2, last))];

		let start = Instant::now();
		assert_eq!(bootstrap.resolve("a.test").await.unwrap(), ip(1));
		assert!(start.elapsed() < SERVER_TIMEOUT, "asks no second server");

		last.store(2, Ordering::SeqCst);
		bootstrap.cache.lock().get_mut("a.test").unwrap().refresh_at = Instant::now();
		assert_eq!(bootstrap.resolve("a.test").await.unwrap(), ip(1));
		while bootstrap.resolve("a.test").await.unwrap() != ip(2) {
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	}
}
