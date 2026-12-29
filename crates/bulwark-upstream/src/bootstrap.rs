//! Plain-DNS bootstrap resolution for encrypted upstreams.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulwark_wire::consts::{TYPE_A, TYPE_AAAA};
use bulwark_wire::message::Message;
use bulwark_wire::query::QueryKey;
use parking_lot::Mutex;

use crate::connection::{Connection, Dial};
use crate::error::{Result, UpstreamError};
use crate::udp::UdpDialer;

const CACHE_TTL: Duration = Duration::from_secs(300);

/// time allowed for each server. short enough to try another within one upstream query.
const SERVER_TIMEOUT: Duration = Duration::from_millis(1500);

struct Entry {
	ips: Vec<IpAddr>,
	at: Instant,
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
	pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
		if let Ok(ip) = host.parse::<IpAddr>() {
			return Ok(vec![ip]);
		}

		if let Some(ips) = self.cached(host) {
			return Ok(ips);
		}

		let (v4, v6) = tokio::join!(self.lookup(host, TYPE_A), self.lookup(host, TYPE_AAAA));
		let ips = [v4, v6].concat();
		if ips.is_empty() {
			return Err(UpstreamError::Bootstrap(host.to_string()));
		}
		self.cache.lock().insert(
			host.to_string(),
			Entry {
				ips: ips.clone(),
				at: Instant::now(),
			},
		);
		Ok(ips)
	}

	fn cached(&self, host: &str) -> Option<Vec<IpAddr>> {
		let cache = self.cache.lock();
		let e = cache.get(host)?;
		if e.at.elapsed() < CACHE_TTL {
			Some(e.ips.clone())
		} else {
			None
		}
	}

	/// returns the addresses from the first server that has any.
	async fn lookup(&self, host: &str, rtype: u16) -> Vec<IpAddr> {
		let Some(key) = QueryKey::for_name(host, rtype) else {
			return Vec::new();
		};
		let query = key.to_query();
		for server in &self.servers {
			match tokio::time::timeout(SERVER_TIMEOUT, ask(*server, &query)).await {
				Ok(Ok(response)) => {
					let ips = addresses(&response);
					if !ips.is_empty() {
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

fn addresses(response: &[u8]) -> Vec<IpAddr> {
	let Some(message) = Message::parse(response) else {
		return Vec::new();
	};
	message.answers().flat_map(|r| r.addresses()).collect()
}

/// shared bootstrap handle.
pub type SharedBootstrap = Arc<Bootstrap>;
