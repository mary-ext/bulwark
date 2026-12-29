//! DNS-over-HTTPS with Alt-Svc HTTP/3 discovery.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bulwark_wire::response::answers;
use futures::future::BoxFuture;
use futures::FutureExt;
use parking_lot::Mutex;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::bootstrap::SharedBootstrap;
use crate::error::{Result, UpstreamError};
use crate::spec::UpstreamSpec;
use crate::transport::{Transport, IDLE_TIMEOUT};

const DNS_MESSAGE: &str = "application/dns-message";

/// maximum buffered DoH response size.
const MAX_DOH_BODY: usize = 64 * 1024;

/// default Alt-Svc lifetime when the advertisement omits `ma=` (RFC 7838 §3.1).
const DEFAULT_ALT_SVC_MA: Duration = Duration::from_secs(86_400);

/// time allowed for a negotiated HTTP/3 attempt. shorter than the smallest configurable query
/// timeout (one second), so a stalled attempt still leaves time to fall back within the query.
const H3_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(800);

/// how long advertisements are ignored once HTTP/3 fails where h1/h2 works. every h1/h2 response
/// repeats the advertisement, so without this each fallback would lead straight to another failure.
const H3_BROKEN_COOLDOWN: Duration = Duration::from_secs(86_400);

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
	/// negotiated: used while advertised and not known to be broken, falling back to h1/h2.
	Auto {
		/// when the current advertisement expires, if there is one.
		advertised_until: Mutex<Option<Instant>>,
		/// when to consider advertisements again after a failure.
		broken_until: Mutex<Option<Instant>>,
	},
}

/// resolves upstream hostnames through bootstrap servers whenever a client connects.
struct BootstrapResolver(SharedBootstrap);

impl Resolve for BootstrapResolver {
	fn resolve(&self, name: Name) -> Resolving {
		let bootstrap = self.0.clone();
		async move {
			let ips = bootstrap.resolve(name.as_str()).await?;
			// the port comes from the URL.
			let addrs = ips.into_iter().map(|ip| SocketAddr::new(ip, 0));
			Ok(Box::new(addrs) as Addrs)
		}
		.boxed()
	}
}

/// DNS-over-HTTPS transport, upgrading to HTTP/3 when the server advertises it.
pub struct DohTransport {
	url: String,
	/// HTTP/1.1 and HTTP/2 client.
	client_h12: Mutex<Option<reqwest::Client>>,
	/// HTTP/3-only client.
	client_h3: Mutex<Option<reqwest::Client>>,
	h3: H3Mode,
	resolver: Arc<BootstrapResolver>,
}

/// returns the client in `slot`, building it if there is none.
fn get_or_build(
	slot: &Mutex<Option<reqwest::Client>>,
	builder: impl FnOnce() -> reqwest::ClientBuilder,
) -> Result<reqwest::Client> {
	let mut slot = slot.lock();
	if let Some(client) = slot.as_ref() {
		return Ok(client.clone());
	}
	let client = builder().build().map_err(http)?;
	*slot = Some(client.clone());
	Ok(client)
}

impl DohTransport {
	/// creates a transport that connects on first use.
	pub fn new(spec: &UpstreamSpec, bootstrap: SharedBootstrap) -> Self {
		let h3 = if spec.force_http3 {
			H3Mode::Forced
		} else {
			H3Mode::Auto {
				advertised_until: Mutex::new(None),
				broken_until: Mutex::new(None),
			}
		};
		Self {
			url: format!("https://{}{}", spec.authority(), spec.path),
			client_h12: Mutex::new(None),
			client_h3: Mutex::new(None),
			h3,
			resolver: Arc::new(BootstrapResolver(bootstrap)),
		}
	}

	/// client settings shared by every HTTP version.
	fn client_builder(&self) -> reqwest::ClientBuilder {
		let builder = reqwest::Client::builder()
			.https_only(true)
			.pool_idle_timeout(IDLE_TIMEOUT)
			.user_agent("bulwark")
			.dns_resolver(self.resolver.clone());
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

	fn h12(&self) -> Result<reqwest::Client> {
		get_or_build(&self.client_h12, || {
			self.client_builder()
				.http2_keep_alive_interval(Duration::from_secs(30))
		})
	}

	fn h3(&self) -> Result<reqwest::Client> {
		get_or_build(&self.client_h3, || {
			self.client_builder()
				.http3_prior_knowledge()
				// a grease frame can trail the request, and servers that have already answered by
				// then abort the stream, which reqwest reports as a failed request.
				.http3_send_grease(false)
		})
	}

	/// whether a negotiated HTTP/3 alternative is advertised and not known to be broken.
	fn h3_usable(&self) -> bool {
		let H3Mode::Auto {
			advertised_until,
			broken_until,
		} = &self.h3
		else {
			return false;
		};
		let now = Instant::now();
		let advertised = advertised_until.lock().is_some_and(|t| t > now);
		let broken = broken_until.lock().is_some_and(|t| t > now);
		advertised && !broken
	}

	/// updates the learned HTTP/3 alternative.
	fn learn_alt_svc(&self, decision: AltSvcH3) {
		let H3Mode::Auto {
			advertised_until, ..
		} = &self.h3
		else {
			return;
		};
		match decision {
			AltSvcH3::Found(ma) => *advertised_until.lock() = Some(Instant::now() + ma),
			AltSvcH3::Clear => *advertised_until.lock() = None,
			AltSvcH3::Absent => {}
		}
	}

	/// stops negotiating HTTP/3 for [`H3_BROKEN_COOLDOWN`].
	fn mark_h3_broken(&self) {
		if let H3Mode::Auto { broken_until, .. } = &self.h3 {
			*broken_until.lock() = Some(Instant::now() + H3_BROKEN_COOLDOWN);
		}
	}

	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		// a constant transaction id lets HTTP caches recognize repeated queries (RFC 8484 §4.1).
		let mut query = query.to_vec();
		query[..2].fill(0);

		if matches!(self.h3, H3Mode::Forced) {
			return self.exchange_h3(&query).await;
		}

		let mut h3_failed = false;
		if self.h3_usable() {
			let attempt = self.exchange_h3(&query);
			let result = tokio::time::timeout(H3_ATTEMPT_TIMEOUT, attempt)
				.await
				.unwrap_or(Err(UpstreamError::Timeout));
			match result {
				Ok(response) => return Ok(response),
				Err(e) => {
					h3_failed = true;
					tracing::debug!(upstream = %self.url, error = %e, "DoH HTTP/3 failed, falling back to h1/h2");
				}
			}
		}

		let response = self.exchange_h12(&query).await?;
		// if h1/h2 had failed too, the network would be the likelier culprit.
		if h3_failed {
			self.mark_h3_broken();
		}
		Ok(response)
	}

	/// exchanges one query over HTTP/3.
	///
	/// uses GET because some servers (Quad9 among them) never answer a POST whose end of stream
	/// arrives in a later packet than its body, and the client can't control how those are split.
	async fn exchange_h3(&self, query: &[u8]) -> Result<Vec<u8>> {
		let request = self
			.h3()?
			.get(get_url(&self.url, query))
			.version(reqwest::Version::HTTP_3)
			.header(reqwest::header::ACCEPT, DNS_MESSAGE);
		let resp = send(request).await?;
		read_response(resp, query).await
	}

	/// exchanges one query over HTTP/1.1 or HTTP/2, learning any advertised HTTP/3 alternative.
	async fn exchange_h12(&self, query: &[u8]) -> Result<Vec<u8>> {
		let request = self
			.h12()?
			.post(&self.url)
			.header(reqwest::header::CONTENT_TYPE, DNS_MESSAGE)
			.header(reqwest::header::ACCEPT, DNS_MESSAGE)
			.body(query.to_vec());
		let resp = send(request).await?;
		if let Some(value) = resp
			.headers()
			.get(reqwest::header::ALT_SVC)
			.and_then(|v| v.to_str().ok())
		{
			self.learn_alt_svc(parse_alt_svc_h3(value));
		}
		read_response(resp, query).await
	}
}

/// builds the GET form of a DoH request (RFC 8484 §4.1).
fn get_url(url: &str, query: &[u8]) -> String {
	let separator = if url.contains('?') { '&' } else { '?' };
	format!("{url}{separator}dns={}", URL_SAFE_NO_PAD.encode(query))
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

/// reads a size-capped DoH body and checks that it answers the query.
async fn read_response(mut resp: reqwest::Response, query: &[u8]) -> Result<Vec<u8>> {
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
	if !answers(query, &body) {
		return Err(UpstreamError::Http(
			"DoH response does not match query".into(),
		));
	}
	Ok(body)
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
	fn query<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
		self.exchange(query).boxed()
	}

	fn reset(&self) {
		*self.client_h12.lock() = None;
		*self.client_h3.lock() = None;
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
	fn get_url_encodes_without_padding() {
		assert_eq!(
			get_url("https://a.example/dns-query", &[0xfb, 0xff]),
			"https://a.example/dns-query?dns=-_8"
		);
		assert_eq!(
			get_url("https://a.example/q?token=1", &[0]),
			"https://a.example/q?token=1&dns=AA"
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
