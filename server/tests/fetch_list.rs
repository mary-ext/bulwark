//! downloads filter lists from servers that redirect, fail, and misbehave.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bulwark::fetch::fetch_list;
use bulwark_upstream::tlsconf::test_roots::add_trust_root;
use rustls_pki_types::PrivateKeyDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const LIST: &str = "||ads.test^\n";

/// the raw response to a request for `path`.
fn respond(path: &str, addr: SocketAddr) -> String {
	let found = |location: &str| {
		format!("HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\n\r\n")
	};
	match path {
		"/list" => format!(
			"HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{LIST}",
			LIST.len()
		),
		"/chunked?a=1&b" => format!(
			"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{LIST}\r\n0\r\n\r\n",
			LIST.len()
		),
		"/until-close" => format!("HTTP/1.1 200 OK\r\n\r\n{LIST}"),
		"/interrupted" => format!("HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n{LIST}"),
		"/huge" => "HTTP/1.1 200 OK\r\ncontent-length: 1000000000\r\n\r\n".into(),
		"/a/relative" => found("../list"),
		"/absolute-path" => found("/a/relative"),
		"/absolute" => found(&format!("http://{addr}/absolute-path")),
		"/loop" => found("/loop"),
		"/other-scheme" => found("ftp://127.0.0.1/list"),
		"/nowhere" => "HTTP/1.1 302 Found\r\ncontent-length: 0\r\n\r\n".into(),
		_ => "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".into(),
	}
}

/// answers one request, then closes.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, addr: SocketAddr) {
	let mut request = Vec::new();
	while !request.ends_with(b"\r\n\r\n") {
		let Ok(byte) = stream.read_u8().await else {
			return;
		};
		request.push(byte);
	}
	let request = String::from_utf8(request).unwrap();
	assert!(request.contains(&format!("host: {addr}\r\n")), "{request}");
	assert!(request.contains("user-agent: bulwark\r\n"), "{request}");
	let path = request.split(' ').nth(1).unwrap();
	let _ = stream.write_all(respond(path, addr).as_bytes()).await;
	let _ = stream.shutdown().await;
}

async fn spawn_server(tls: Option<TlsAcceptor>) -> SocketAddr {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			let tls = tls.clone();
			tokio::spawn(async move {
				match tls {
					Some(tls) => {
						if let Ok(stream) = tls.accept(tcp).await {
							serve(stream, addr).await;
						}
					}
					None => serve(tcp, addr).await,
				}
			});
		}
	});
	addr
}

/// fetches a list, returning the error's text on failure.
async fn fetch(url: &str) -> Result<String, String> {
	let result = tokio::time::timeout(Duration::from_secs(5), fetch_list(url)).await;
	match result.expect("the download finishes") {
		Ok(text) => Ok(String::from_utf8(text).unwrap()),
		Err(e) => Err(format!("{e:#}")),
	}
}

#[tokio::test]
async fn reads_bodies_of_every_framing() {
	let addr = spawn_server(None).await;
	for path in ["list", "list#top", "chunked?a=1&b", "until-close"] {
		assert_eq!(fetch(&format!("http://{addr}/{path}")).await.unwrap(), LIST);
	}
}

#[tokio::test]
async fn follows_redirects() {
	let addr = spawn_server(None).await;
	let fetch = async |path: &str| fetch(&format!("http://{addr}/{path}")).await;
	assert_eq!(fetch("absolute").await.unwrap(), LIST);
	assert_eq!(fetch("loop").await.unwrap_err(), "too many redirects");
	assert_eq!(
		fetch("nowhere").await.unwrap_err(),
		"fetch status 302 Found"
	);
	let error = fetch("other-scheme").await.unwrap_err();
	assert!(error.contains("ftp"), "{error}");
}

#[tokio::test]
async fn reports_failures() {
	let addr = spawn_server(None).await;
	let fetch = async |path: &str| fetch(&format!("http://{addr}/{path}")).await;
	assert_eq!(
		fetch("missing").await.unwrap_err(),
		"fetch status 404 Not Found"
	);
	assert_eq!(fetch("huge").await.unwrap_err(), "list is too large");
	let error = fetch("interrupted").await.unwrap_err();
	assert!(error.contains("fetch interrupted"), "{error}");
}

#[tokio::test]
async fn rejects_unusable_urls() {
	for url in ["", "list.txt", "file:///etc/passwd", "http://"] {
		assert!(fetch(url).await.is_err(), "{url}");
	}
}

#[tokio::test]
async fn https_checks_certificates() {
	let tls_server = async |trusted: bool| {
		let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
		if trusted {
			add_trust_root(cert.cert.der().clone());
		}
		let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
		let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
		let config = rustls::ServerConfig::builder_with_provider(provider)
			.with_safe_default_protocol_versions()
			.unwrap()
			.with_no_client_auth()
			.with_single_cert(vec![cert.cert.der().clone()], key)
			.unwrap();
		spawn_server(Some(TlsAcceptor::from(Arc::new(config)))).await
	};
	let (trusted, untrusted) = (tls_server(true).await, tls_server(false).await);
	let fetch_from = async |addr| fetch(&format!("https://{addr}/list")).await;
	assert_eq!(fetch_from(trusted).await.unwrap(), LIST);
	let error = fetch_from(untrusted).await.unwrap_err();
	assert!(error.contains("certificate"), "{error}");
}
