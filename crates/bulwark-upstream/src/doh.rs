//! DNS-over-HTTPS (RFC 8484), upgrading to HTTP/3 when the server advertises it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use futures::FutureExt;
use http::header::{ACCEPT, ALT_SVC, USER_AGENT};
use http::{request, HeaderMap, Request, Response, Uri};
use parking_lot::Mutex;

use crate::bootstrap::SharedBootstrap;
use crate::connection::Persistent;
use crate::doh_h12::H12Dialer;
use crate::doh_h3::H3Dialer;
use crate::error::{Result, UpstreamError};
use crate::spec::UpstreamSpec;
use crate::transport::Transport;

pub(crate) const DNS_MESSAGE: &str = "application/dns-message";

/// maximum buffered DoH response size.
pub(crate) const MAX_DOH_BODY: usize = 64 * 1024;

/// default Alt-Svc lifetime when the advertisement omits `ma=` (RFC 7838 §3.1).
const DEFAULT_ALT_SVC_MA: Duration = Duration::from_secs(86_400);

/// time allowed for a negotiated HTTP/3 attempt. shorter than the smallest configurable query
/// timeout (one second), so a stalled attempt still leaves time to fall back within the query.
const H3_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(800);

/// how long advertisements are ignored once HTTP/3 fails where h1/h2 works. every h1/h2 response
/// repeats the advertisement, so without this each fallback would lead straight to another failure.
const H3_BROKEN_COOLDOWN: Duration = Duration::from_secs(86_400);

// #region HTTP/3 discovery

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

/// whether a server can be reached over HTTP/3, as far as is known.
#[derive(Default)]
pub(crate) struct H3Availability {
	/// when the current advertisement expires, if there is one.
	advertised_until: Mutex<Option<Instant>>,
	/// when to consider advertisements again after a failure.
	broken_until: Mutex<Option<Instant>>,
}

impl H3Availability {
	/// whether HTTP/3 is advertised and not known to be broken.
	fn is_usable(&self) -> bool {
		let now = Instant::now();
		let advertised = self.advertised_until.lock().is_some_and(|t| t > now);
		let broken = self.broken_until.lock().is_some_and(|t| t > now);
		advertised && !broken
	}

	/// learns from the headers of an h1/h2 response.
	pub(crate) fn learn(&self, headers: &HeaderMap) {
		let Some(value) = headers.get(ALT_SVC).and_then(|v| v.to_str().ok()) else {
			return;
		};
		match parse_alt_svc_h3(value) {
			AltSvcH3::Found(ma) => *self.advertised_until.lock() = Some(Instant::now() + ma),
			AltSvcH3::Clear => *self.advertised_until.lock() = None,
			AltSvcH3::Absent => {}
		}
	}

	/// ignores advertisements for [`H3_BROKEN_COOLDOWN`].
	fn mark_broken(&self) {
		*self.broken_until.lock() = Some(Instant::now() + H3_BROKEN_COOLDOWN);
	}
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

// #endregion

// #region requests

/// the URL that an upstream takes queries at.
///
/// # Errors
///
/// returns [`UpstreamError::InvalidSpec`] if the host or path cannot be part of a URL.
pub(crate) fn query_url(spec: &UpstreamSpec) -> Result<Uri> {
	let authority = spec.authority();
	let authority = authority.strip_suffix(":443").unwrap_or(&authority);
	Uri::try_from(format!("https://{authority}{}", spec.path))
		.map_err(|e| UpstreamError::InvalidSpec(format!("{spec}: {e}")))
}

/// starts a request with the headers common to every HTTP version.
pub(crate) fn request() -> request::Builder {
	Request::builder()
		.header(ACCEPT, DNS_MESSAGE)
		.header(USER_AGENT, "bulwark")
}

/// fails unless the response has a success status.
pub(crate) fn check_status<B>(response: &Response<B>) -> Result<()> {
	match response.status() {
		status if status.is_success() => Ok(()),
		status => Err(UpstreamError::Status(status)),
	}
}

pub(crate) fn http(e: impl std::fmt::Display) -> UpstreamError {
	UpstreamError::Http(e.to_string())
}

// #endregion

/// DNS-over-HTTPS transport that negotiates the HTTP version.
pub struct DohTransport {
	spec: UpstreamSpec,
	h12: Persistent<H12Dialer>,
	h3: Persistent<H3Dialer>,
	h3_availability: Arc<H3Availability>,
}

impl DohTransport {
	/// creates a transport that connects on first use.
	///
	/// # Errors
	///
	/// returns an error if the spec does not make a valid URL or TLS server name.
	pub fn new(spec: &UpstreamSpec, bootstrap: SharedBootstrap) -> Result<Self> {
		let h3_availability = Arc::new(H3Availability::default());
		let h12 = H12Dialer::new(spec, h3_availability.clone())?;
		let h3 = H3Dialer::new(spec)?;
		Ok(Self {
			spec: spec.clone(),
			h12: Persistent::new(spec.clone(), h12, bootstrap.clone()),
			h3: Persistent::new(spec.clone(), h3, bootstrap),
			h3_availability,
		})
	}

	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		let mut h3_failed = false;
		if self.h3_availability.is_usable() {
			let result = tokio::time::timeout(H3_ATTEMPT_TIMEOUT, self.h3.query(query))
				.await
				.unwrap_or(Err(UpstreamError::Timeout));
			match result {
				Ok(response) => return Ok(response),
				Err(e) => {
					h3_failed = true;
					tracing::debug!(upstream = %self.spec, error = %e, "DoH HTTP/3 failed, falling back to h1/h2");
				}
			}
		}

		let response = self.h12.query(query).await?;
		// if h1/h2 had failed too, the network would be the likelier culprit.
		if h3_failed {
			self.h3_availability.mark_broken();
		}
		Ok(response)
	}
}

impl Transport for DohTransport {
	fn query<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
		self.exchange(query).boxed()
	}

	fn reset(&self) {
		self.h12.reset();
		self.h3.reset();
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
	fn query_url_omits_the_default_port() {
		let url = |s: &str| query_url(&UpstreamSpec::parse(s).unwrap()).unwrap();
		assert_eq!(url("https://A.example"), "https://a.example/dns-query");
		assert_eq!(url("https://[::1]:443/q?t=1"), "https://[::1]/q?t=1");
		assert_eq!(url("https://1.1.1.1:8443/q"), "https://1.1.1.1:8443/q");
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
