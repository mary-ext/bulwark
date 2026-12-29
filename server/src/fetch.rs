//! filter list downloads.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bulwark_upstream::tlsconf::https_config;
use bulwark_wire::punycode::to_ascii;
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, HOST, LOCATION, USER_AGENT};
use http::{Request, Response, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;

/// largest filter list accepted, which keeps a wrong URL from filling the memory.
const MAX_LIST_BYTES: usize = 128 * 1024 * 1024;

/// time allowed for a whole download, including redirects.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// time allowed for connecting to each address, which leaves time to try others.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_REDIRECTS: usize = 10;

/// characters that people may write in a URL although they must be encoded, as all non-ASCII ones are.
const NOT_IN_URLS: &AsciiSet = &CONTROLS
	.add(b' ')
	.add(b'"')
	.add(b'<')
	.add(b'>')
	.add(b'\\')
	.add(b'^')
	.add(b'`')
	.add(b'{')
	.add(b'|')
	.add(b'}');

/// downloads a filter list over HTTP or HTTPS, following redirects.
///
/// # Errors
///
/// returns an error for the user if the URL is invalid, or the server is unreachable, does not
/// respond with a success status, takes too long, or sends too much.
pub async fn fetch_list(url: &str) -> Result<Vec<u8>> {
	let url = parse_url(url.trim()).context("invalid URL")?;
	tokio::time::timeout(DOWNLOAD_TIMEOUT, download(url))
		.await
		.context("fetch timed out")?
}

async fn download(mut url: Uri) -> Result<Vec<u8>> {
	for _ in 0..=MAX_REDIRECTS {
		let response = get(&url)
			.await
			.with_context(|| format!("fetch failed for {url}"))?;
		let status = response.status();
		if status.is_success() {
			return read(response.into_body()).await;
		}
		match response.headers().get(LOCATION) {
			Some(location) if status.is_redirection() => {
				let location = str::from_utf8(location.as_bytes()).context("invalid redirect")?;
				url = join(&url, location).context("invalid redirect")?;
			}
			_ => bail!("fetch status {status}"),
		}
	}
	bail!("too many redirects")
}

/// resolves a redirect's location, which may be relative to the URL it came from.
fn join(base: &Uri, location: &str) -> Result<Uri> {
	let (location, _) = location.split_once('#').unwrap_or((location, ""));
	let scheme = base.scheme_str().context("no scheme in URL")?;
	let authority = base.authority().context("no host in URL")?;
	let is_absolute = location
		.split_once("://")
		.is_some_and(|(scheme, _)| scheme.bytes().all(|b| b.is_ascii_alphanumeric()));
	let url = if is_absolute {
		location.into()
	} else if location.starts_with("//") {
		format!("{scheme}:{location}")
	} else if location.starts_with('/') {
		format!("{scheme}://{authority}{location}")
	} else if location.starts_with('?') || location.is_empty() {
		format!("{scheme}://{authority}{}{location}", base.path())
	} else {
		let (path, query) = location.split_at(location.find('?').unwrap_or(location.len()));
		let mut segments: Vec<&str> = base.path().split('/').skip(1).collect();
		segments.pop();
		for segment in path.split('/') {
			match segment {
				"." => {}
				".." => {
					segments.pop();
				}
				_ => segments.push(segment),
			}
		}
		format!("{scheme}://{authority}/{}{query}", segments.join("/"))
	};
	parse_url(&url)
}

/// parses a URL as people write them, with international characters and spaces.
fn parse_url(url: &str) -> Result<Uri> {
	let (scheme, rest) = url.split_once("://").context("no scheme in URL")?;
	let (rest, _) = rest.split_once('#').unwrap_or((rest, ""));
	let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
	let (credentials, host) = authority.rsplit_once('@').unwrap_or(("", authority));
	let host = to_ascii(host).context("invalid host")?;
	let mut encoded = format!("{scheme}://");
	if !credentials.is_empty() {
		encoded.push_str(&utf8_percent_encode(credentials, NOT_IN_URLS).to_string());
		encoded.push('@');
	}
	encoded.push_str(&host);
	encoded.push_str(&utf8_percent_encode(path, NOT_IN_URLS).to_string());
	Ok(encoded.parse()?)
}

/// the header value that sends a URL's credentials (RFC 7617).
fn basic_auth(credentials: &str) -> String {
	let (user, password) = credentials.split_once(':').unwrap_or((credentials, ""));
	let decode = |text| percent_decode_str(text).collect::<Vec<u8>>();
	let pair = [decode(user), decode(password)].join(&b':');
	format!("Basic {}", STANDARD.encode(pair))
}

/// requests a URL, returning once the response's headers arrive.
async fn get(url: &Uri) -> Result<Response<Incoming>> {
	let host = url.host().context("no host in URL")?;
	let host = host.trim_matches(['[', ']']);
	let port = url.port_u16();
	match url.scheme_str().unwrap_or_default() {
		"http" => send(connect(host, port.unwrap_or(80)).await?, url).await,
		"https" => {
			let tcp = connect(host, port.unwrap_or(443)).await?;
			let connector = TlsConnector::from(https_config(&[b"http/1.1"])?);
			let name = ServerName::try_from(host.to_string())?;
			send(connector.connect(name, tcp).await?, url).await
		}
		scheme => bail!("unsupported scheme {scheme}"),
	}
}

/// connects to the first address of a host that accepts.
async fn connect(host: &str, port: u16) -> Result<TcpStream> {
	let mut result = Err(anyhow::anyhow!("no addresses for {host}"));
	for addr in lookup_host((host, port)).await? {
		result = match tokio::time::timeout(ADDRESS_TIMEOUT, TcpStream::connect(addr)).await {
			Ok(Ok(stream)) => return Ok(stream),
			Ok(Err(e)) => Err(e.into()),
			Err(e) => Err(e.into()),
		};
	}
	result
}

async fn send<S>(stream: S, url: &Uri) -> Result<Response<Incoming>>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	let authority = url.authority().context("no host in URL")?.as_str();
	let (credentials, host) = authority.rsplit_once('@').unwrap_or(("", authority));
	let mut request = Request::get(url.path_and_query().map_or("/", |path| path.as_str()))
		.header(HOST, host)
		.header(USER_AGENT, "bulwark")
		.header(ACCEPT, "*/*")
		.body(Empty::<Bytes>::new())?;
	if !credentials.is_empty() {
		let value = basic_auth(credentials).parse()?;
		request.headers_mut().insert(AUTHORIZATION, value);
	}
	let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
	// ends once the response is read or dropped.
	tokio::spawn(conn);
	Ok(sender.send_request(request).await?)
}

/// reads a size-capped body.
async fn read(mut body: Incoming) -> Result<Vec<u8>> {
	const TOO_LARGE: &str = "list is too large";
	let max = u64::try_from(MAX_LIST_BYTES)?;
	// the declared length, if there is one.
	ensure!(body.size_hint().lower() <= max, TOO_LARGE);
	let mut text = Vec::new();
	while let Some(frame) = body.frame().await {
		let Ok(chunk) = frame.context("fetch interrupted")?.into_data() else {
			continue;
		};
		ensure!(text.len() + chunk.len() <= MAX_LIST_BYTES, TOO_LARGE);
		text.extend_from_slice(&chunk);
	}
	Ok(text)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn redirects_are_resolved() {
		let base = Uri::from_static("https://a.test:8443/lists/ads/list.txt?v=1");
		for (location, expected) in [
			(
				"http://b.test/x?u=http://c.test/",
				"http://b.test/x?u=http://c.test/",
			),
			("//b.test/x", "https://b.test/x"),
			("/x?y#z", "https://a.test:8443/x?y"),
			(
				"/x?u=http://c.test/",
				"https://a.test:8443/x?u=http://c.test/",
			),
			("new.txt", "https://a.test:8443/lists/ads/new.txt"),
			(
				"./../new.txt?a=../b",
				"https://a.test:8443/lists/new.txt?a=../b",
			),
			("../../../../x/", "https://a.test:8443/x/"),
			("?v=2", "https://a.test:8443/lists/ads/list.txt?v=2"),
		] {
			assert_eq!(join(&base, location).unwrap(), expected, "{location}");
		}
		let bare = Uri::from_static("http://a.test");
		assert_eq!(join(&bare, "x").unwrap(), "http://a.test/x");
		assert_eq!(join(&bare, "/a b").unwrap(), "http://a.test/a%20b");
	}

	#[test]
	fn urls_may_have_unusual_characters() {
		for (url, expected) in [
			("https://a.test", "https://a.test/"),
			(
				"https://bücher.test:8443/x",
				"https://xn--bcher-kva.test:8443/x",
			),
			(
				"http://a.test/ü b?q=ü%20#ü",
				"http://a.test/%C3%BC%20b?q=%C3%BC%20",
			),
			("http://[::1]:80/x|y", "http://[::1]:80/x%7Cy"),
		] {
			assert_eq!(parse_url(url).unwrap(), expected, "{url}");
		}
		for invalid in ["", "a.test/x", "https://", "https:///x", "https://a b/"] {
			let host = parse_url(invalid)
				.ok()
				.and_then(|url| url.host().map(str::to_string));
			assert_eq!(host, None, "{invalid}");
		}
	}

	#[test]
	fn credentials_are_decoded() {
		assert_eq!(
			basic_auth("Aladdin:open%20sesame"),
			"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
		);
		assert_eq!(basic_auth("user"), "Basic dXNlcjo=");
		assert_eq!(basic_auth("100%%2x%41%:"), "Basic MTAwJSUyeEElOg==");
	}
}
