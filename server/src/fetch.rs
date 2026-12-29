//! filter list downloads.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use bulwark_upstream::tlsconf::https_config;
use bytes::Bytes;
use http::header::{ACCEPT, HOST, LOCATION, USER_AGENT};
use http::{Request, Response};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;
use url::{Position, Url};

/// largest filter list accepted, which keeps a wrong URL from filling the memory.
const MAX_LIST_BYTES: usize = 128 * 1024 * 1024;

/// time allowed for a whole download, including redirects.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// time allowed for connecting to each address, which leaves time to try others.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_REDIRECTS: usize = 10;

/// downloads a filter list over HTTP or HTTPS, following redirects.
///
/// # Errors
///
/// returns an error for the user if the URL is invalid, or the server is unreachable, does not
/// respond with a success status, takes too long, or sends too much.
pub async fn fetch_list(url: &str) -> Result<Vec<u8>> {
	let url = Url::parse(url).context("invalid URL")?;
	tokio::time::timeout(DOWNLOAD_TIMEOUT, download(url))
		.await
		.context("fetch timed out")?
}

async fn download(mut url: Url) -> Result<Vec<u8>> {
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
				url = url.join(location).context("invalid redirect")?;
			}
			_ => bail!("fetch status {status}"),
		}
	}
	bail!("too many redirects")
}

/// requests a URL, returning once the response's headers arrive.
async fn get(url: &Url) -> Result<Response<Incoming>> {
	let host = url.host_str().context("no host in URL")?;
	let host = host.trim_matches(['[', ']']);
	let port = url.port_or_known_default().context("no port in URL")?;
	match url.scheme() {
		"http" => send(connect(host, port).await?, url).await,
		"https" => {
			let tcp = connect(host, port).await?;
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

async fn send<S>(stream: S, url: &Url) -> Result<Response<Incoming>>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	let request = Request::get(&url[Position::BeforePath..Position::AfterQuery])
		.header(HOST, &url[Position::BeforeHost..Position::AfterPort])
		.header(USER_AGENT, "bulwark")
		.header(ACCEPT, "*/*")
		.body(Empty::<Bytes>::new())?;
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
