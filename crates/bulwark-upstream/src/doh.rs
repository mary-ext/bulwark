//! DNS-over-HTTPS with Alt-Svc HTTP/3 discovery.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use futures::FutureExt;
use hickory_proto::op::Message;
use parking_lot::Mutex;

use crate::bootstrap::SharedBootstrap;
use crate::error::{Result, UpstreamError};
use crate::spec::UpstreamSpec;
use crate::transport::{decode, encode, matches_query, Transport, UPSTREAM_IDLE_TIMEOUT};

const DNS_MESSAGE: &str = "application/dns-message";

/// maximum buffered DoH response size.
const MAX_DOH_BODY: usize = 64 * 1024;

/// lifetime of bootstrap-pinned addresses.
const DOH_PIN_TTL: Duration = Duration::from_secs(300);

/// default Alt-Svc lifetime when the advertisement omits `ma=` (RFC 7838 §3.1).
const DEFAULT_ALT_SVC_MA: Duration = Duration::from_secs(86_400);

/// what an `Alt-Svc` response header tells us about HTTP/3 availability.
#[derive(Debug, PartialEq, Eq)]
enum AltSvcH3 {
	/// an `h3` (or `h3-NN`) alternative is offered, valid for this duration.
	Found(Duration),
	/// `Alt-Svc: clear` — drop any cached alternative.
	Clear,
	/// no HTTP/3 information; leave the cache untouched.
	Absent,
}

/// HTTP/3 strategy for a DoH upstream.
enum H3Mode {
	/// pinned to HTTP/3 (`force_http3`): no Alt-Svc discovery, no fallback.
	Forced,
	/// negotiated: when an advertised HTTP/3 alternative stops being trusted.
	/// `None` means we have no current advertisement and should use h1/h2.
	Auto { until: Mutex<Option<Instant>> },
}

/// DNS-over-HTTPS transport, upgrading to HTTP/3 when the server advertises it.
pub struct DohTransport {
	spec: UpstreamSpec,
	bootstrap: SharedBootstrap,
	url: String,
	/// bootstrap-pinned upstream addresses.
	ips: Mutex<Option<(Instant, Vec<IpAddr>)>>,
	/// HTTP/1.1 and HTTP/2 client.
	client_h12: Mutex<Option<(Instant, reqwest::Client)>>,
	/// lazy HTTP/3-only client.
	client_h3: Mutex<Option<(Instant, reqwest::Client)>>,
	h3: H3Mode,
	desc: String,
}

impl DohTransport {
	/// creates a transport that connects on first use.
	pub fn new(spec: UpstreamSpec, bootstrap: SharedBootstrap) -> Self {
		let url = format!("https://{}:{}{}", spec.server_name(), spec.port, spec.path);
		let h3 = if spec.force_http3 {
			H3Mode::Forced
		} else {
			H3Mode::Auto {
				until: Mutex::new(None),
			}
		};
		Self {
			desc: url.clone(),
			url,
			spec,
			bootstrap,
			ips: Mutex::new(None),
			client_h12: Mutex::new(None),
			client_h3: Mutex::new(None),
			h3,
		}
	}

	/// returns cached bootstrap addresses or refreshes them.
	async fn ips(&self) -> Result<Vec<IpAddr>> {
		if let Some((at, ips)) = self.ips.lock().as_ref() {
			if at.elapsed() < DOH_PIN_TTL {
				return Ok(ips.clone());
			}
		}
		let host = self.spec.host.to_string();
		let ips = self.bootstrap.resolve(&host).await?;
		*self.ips.lock() = Some((Instant::now(), ips.clone()));
		Ok(ips)
	}

	/// client settings shared by every HTTP version.
	fn client_builder(&self, ips: &[IpAddr]) -> reqwest::ClientBuilder {
		let host = self.spec.host.to_string();
		// preserve all bootstrap addresses for cross-family fallback.
		let addrs: Vec<SocketAddr> = ips
			.iter()
			.map(|ip| SocketAddr::new(*ip, self.spec.port))
			.collect();
		let builder = reqwest::Client::builder()
			.https_only(true)
			.pool_idle_timeout(UPSTREAM_IDLE_TIMEOUT)
			.user_agent("bulwark")
			.resolve_to_addrs(&host, &addrs);
		#[cfg(feature = "test-trust-roots")]
		let mut builder = builder;
		#[cfg(feature = "test-trust-roots")]
		for der in crate::tlsconf::test_roots::extra_roots() {
			if let Ok(cert) = reqwest::Certificate::from_der(&der) {
				builder = builder.add_root_certificate(cert);
			}
		}
		builder
	}

	async fn h12(&self) -> Result<reqwest::Client> {
		if let Some((at, c)) = self.client_h12.lock().as_ref() {
			if at.elapsed() < DOH_PIN_TTL {
				return Ok(c.clone());
			}
		}
		let ips = self.ips().await?;
		let client = self
			.client_builder(&ips)
			.http2_keep_alive_interval(Duration::from_secs(30))
			.build()
			.map_err(http)?;
		*self.client_h12.lock() = Some((Instant::now(), client.clone()));
		Ok(client)
	}

	async fn h3(&self) -> Result<reqwest::Client> {
		if let Some((at, c)) = self.client_h3.lock().as_ref() {
			if at.elapsed() < DOH_PIN_TTL {
				return Ok(c.clone());
			}
		}
		let ips = self.ips().await?;
		let client = self
			.client_builder(&ips)
			.http3_prior_knowledge()
			.build()
			.map_err(http)?;
		*self.client_h3.lock() = Some((Instant::now(), client.clone()));
		Ok(client)
	}

	/// whether an advertised HTTP/3 alternative is still fresh.
	fn h3_fresh(&self) -> bool {
		match &self.h3 {
			H3Mode::Auto { until } => matches!(*until.lock(), Some(t) if t > Instant::now()),
			H3Mode::Forced => false,
		}
	}

	/// updates the learned HTTP/3 alternative.
	fn learn_alt_svc(&self, decision: AltSvcH3) {
		let H3Mode::Auto { until } = &self.h3 else {
			return;
		};
		match decision {
			AltSvcH3::Found(ma) => *until.lock() = Some(Instant::now() + ma),
			AltSvcH3::Clear => *until.lock() = None,
			AltSvcH3::Absent => {}
		}
	}

	async fn query_inner(&self, query: &Message) -> Result<Message> {
		let mut body = encode(query)?;
		body[..2].copy_from_slice(&[0, 0]);

		if matches!(self.h3, H3Mode::Forced) {
			let client = self.h3().await?;
			return self.exchange_h3(&client, &body, query).await;
		}

		if self.h3_fresh() {
			let client = self.h3().await?;
			match self.exchange_h3(&client, &body, query).await {
				Ok(msg) => return Ok(msg),
				Err(e) => {
					self.learn_alt_svc(AltSvcH3::Clear);
					tracing::debug!(upstream = %self.desc, error = %e, "DoH HTTP/3 failed, falling back to h1/h2");
				}
			}
		}

		let client = self.h12().await?;
		self.exchange_h12(&client, &body, query).await
	}

	/// exchanges one query over HTTP/3.
	async fn exchange_h3(
		&self,
		client: &reqwest::Client,
		body: &[u8],
		query: &Message,
	) -> Result<Message> {
		let request = self.request(client, body).version(reqwest::Version::HTTP_3);
		let resp = send(request).await?;
		read_response(resp, query).await
	}

	/// exchanges one query over HTTP/1.1 or HTTP/2, learning any advertised HTTP/3 alternative.
	async fn exchange_h12(
		&self,
		client: &reqwest::Client,
		body: &[u8],
		query: &Message,
	) -> Result<Message> {
		let resp = send(self.request(client, body)).await?;
		if let Some(value) = resp
			.headers()
			.get(reqwest::header::ALT_SVC)
			.and_then(|v| v.to_str().ok())
		{
			self.learn_alt_svc(parse_alt_svc_h3(value));
		}
		read_response(resp, query).await
	}

	fn request(&self, client: &reqwest::Client, body: &[u8]) -> reqwest::RequestBuilder {
		client
			.post(&self.url)
			.header(reqwest::header::CONTENT_TYPE, DNS_MESSAGE)
			.header(reqwest::header::ACCEPT, DNS_MESSAGE)
			.body(body.to_vec())
	}
}

fn http(e: reqwest::Error) -> UpstreamError {
	UpstreamError::Http(e.to_string())
}

/// sends a request and rejects non-success statuses.
async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
	let resp = request.send().await.map_err(http)?;
	if !resp.status().is_success() {
		return Err(UpstreamError::Http(format!("status {}", resp.status())));
	}
	Ok(resp)
}

/// reads a size-capped DoH body and restores the query's transaction id.
async fn read_response(mut resp: reqwest::Response, query: &Message) -> Result<Message> {
	// enforce the cap for declared and chunked bodies.
	if resp
		.content_length()
		.is_some_and(|n| n > MAX_DOH_BODY as u64)
	{
		return Err(UpstreamError::Http("DoH response too large".into()));
	}
	let mut body = Vec::new();
	while let Some(chunk) = resp.chunk().await.map_err(http)? {
		if body.len() + chunk.len() > MAX_DOH_BODY {
			return Err(UpstreamError::Http("DoH response exceeded size cap".into()));
		}
		body.extend_from_slice(&chunk);
	}
	let mut msg = decode(&body)?;
	msg.metadata.id = query.metadata.id;
	if !matches_query(query, &msg) {
		return Err(UpstreamError::Http(
			"DoH response does not match query".into(),
		));
	}
	Ok(msg)
}

/// parses an HTTP/3 alternative from an Alt-Svc header.
fn parse_alt_svc_h3(value: &str) -> AltSvcH3 {
	let value = value.trim();
	if value.eq_ignore_ascii_case("clear") {
		return AltSvcH3::Clear;
	}
	for entry in value.split(',') {
		let mut params = entry.split(';').map(str::trim);
		let Some(proto) = params.next() else { continue };
		let id = proto.split('=').next().unwrap_or("").trim();
		if id == "h3" || id.starts_with("h3-") {
			let ma = params
				.find_map(|p| p.strip_prefix("ma="))
				.and_then(|s| s.trim().parse::<u64>().ok())
				.map(Duration::from_secs)
				.unwrap_or(DEFAULT_ALT_SVC_MA);
			return AltSvcH3::Found(ma);
		}
	}
	AltSvcH3::Absent
}

impl Transport for DohTransport {
	fn query<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
		self.query_inner(query).boxed()
	}

	fn describe(&self) -> &str {
		&self.desc
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn alt_svc_advertises_h3() {
		assert_eq!(
			parse_alt_svc_h3("h3=\":443\"; ma=2592000"),
			AltSvcH3::Found(Duration::from_secs(2_592_000))
		);
	}

	#[test]
	fn alt_svc_h3_among_others() {
		assert_eq!(
			parse_alt_svc_h3("h2=\":443\"; ma=3600, h3-29=\":443\"; ma=600"),
			AltSvcH3::Found(Duration::from_secs(600))
		);
	}

	#[test]
	fn alt_svc_h3_default_ma() {
		assert_eq!(
			parse_alt_svc_h3("h3=\":443\""),
			AltSvcH3::Found(DEFAULT_ALT_SVC_MA)
		);
	}

	#[test]
	fn alt_svc_clear() {
		assert_eq!(parse_alt_svc_h3("clear"), AltSvcH3::Clear);
	}

	#[test]
	fn alt_svc_no_h3() {
		assert_eq!(parse_alt_svc_h3("h2=\":443\"; ma=3600"), AltSvcH3::Absent);
	}
}
