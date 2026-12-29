//! connection handling of DNS-over-HTTPS across HTTP versions.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bulwark_upstream::bootstrap::Bootstrap;
use bulwark_upstream::doh::DohTransport;
use bulwark_upstream::error::UpstreamError;
use bulwark_upstream::pool::{PoolEntry, PoolSettings, UpstreamPool};
use bulwark_upstream::spec::UpstreamSpec;
use bulwark_upstream::tlsconf::test_roots::add_trust_root;
use bulwark_upstream::transport::Transport;
use bulwark_wire::consts::TYPE_A;
use bulwark_wire::query::QueryKey;
use bytes::Bytes;
use futures::future::join_all;
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Barrier;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const H2: &[u8] = b"h2";
const H1: &[u8] = b"http/1.1";

/// no test should come close to this.
const PATIENCE: Duration = Duration::from_secs(5);

// #region mock server

/// how a mock responds, once `gathering` requests are waiting at the same time.
struct Behaviour {
	alt_svc: Option<&'static str>,
	status: StatusCode,
	gathering: Barrier,
	/// bytes sent after the answer.
	padding: usize,
}

impl Default for Behaviour {
	fn default() -> Self {
		Self {
			alt_svc: None,
			status: StatusCode::OK,
			gathering: Barrier::new(1),
			padding: 0,
		}
	}
}

struct Mock {
	addr: SocketAddr,
	behaviour: Behaviour,
	/// connections accepted so far.
	accepted: AtomicUsize,
	/// connections that are still open.
	open: AtomicUsize,
	/// requests received over TCP and QUIC.
	tcp_requests: AtomicUsize,
	quic_requests: AtomicUsize,
}

impl Mock {
	fn url(&self) -> String {
		format!("https://{}/dns-query", self.addr)
	}

	fn accepted(&self) -> usize {
		self.accepted.load(Ordering::SeqCst)
	}

	fn tcp_requests(&self) -> usize {
		self.tcp_requests.load(Ordering::SeqCst)
	}

	async fn wait_for_open(&self, count: usize) {
		let reached = async {
			while self.open.load(Ordering::SeqCst) != count {
				tokio::time::sleep(Duration::from_millis(5)).await;
			}
		};
		let open = || self.open.load(Ordering::SeqCst);
		assert!(
			timeout(PATIENCE, reached).await.is_ok(),
			"{} connections are open instead of {count}",
			open()
		);
	}

	async fn respond(&self, query: &[u8]) -> Response<Full<Bytes>> {
		assert_eq!(query[..2], [0, 0], "transaction ids are constant");
		self.behaviour.gathering.wait().await;
		let mut message = Message::from_vec(query).unwrap();
		message.metadata.message_type = MessageType::Response;
		let mut body = message.to_vec().unwrap();
		body.resize(body.len() + self.behaviour.padding, 0);
		let mut response = Response::builder().status(self.behaviour.status);
		if let Some(value) = self.behaviour.alt_svc {
			response = response.header("alt-svc", value);
		}
		response.body(Full::from(body)).unwrap()
	}

	async fn respond_tcp(&self, req: Request<hyper::body::Incoming>) -> Response<Full<Bytes>> {
		self.tcp_requests.fetch_add(1, Ordering::SeqCst);
		assert_eq!(req.method(), Method::POST);
		assert_eq!(req.uri().path(), "/dns-query");
		assert_eq!(req.headers()["content-type"], "application/dns-message");
		assert_eq!(req.headers()["accept"], "application/dns-message");
		assert_eq!(req.headers()["user-agent"], "bulwark");
		if req.version() == Version::HTTP_11 {
			let host = req.headers()["host"].to_str().unwrap();
			assert!(host.ends_with(&format!(":{}", self.addr.port())), "{host}");
			assert_eq!(req.uri().authority(), None);
		}
		let query = req.into_body().collect().await.unwrap().to_bytes();
		self.respond(&query).await
	}
}

/// a certificate that upstream transports trust, for every mock in this process, as trusted roots are
/// only read once.
fn trusted_cert() -> &'static (CertificateDer<'static>, PrivateKeyDer<'static>) {
	static CERT: OnceLock<(CertificateDer<'static>, PrivateKeyDer<'static>)> = OnceLock::new();
	CERT.get_or_init(|| {
		let names = vec!["127.0.0.1".into(), "doh.test".into()];
		let cert = rcgen::generate_simple_self_signed(names).unwrap();
		let der = cert.cert.der().clone();
		add_trust_root(der.clone());
		let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
		(der, key)
	})
}

fn server_tls(alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
	let (cert, key) = trusted_cert();
	let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
	let mut config = rustls::ServerConfig::builder_with_provider(provider)
		.with_safe_default_protocol_versions()
		.unwrap()
		.with_no_client_auth()
		.with_single_cert(vec![cert.clone()], key.clone_key())
		.unwrap();
	config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
	Arc::new(config)
}

/// starts a server speaking the given protocols over TCP.
async fn spawn_mock(alpn: &[&[u8]], behaviour: Behaviour) -> Arc<Mock> {
	let acceptor = TlsAcceptor::from(server_tls(alpn));
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let mock = Arc::new(Mock {
		addr: listener.local_addr().unwrap(),
		behaviour,
		accepted: AtomicUsize::new(0),
		open: AtomicUsize::new(0),
		tcp_requests: AtomicUsize::new(0),
		quic_requests: AtomicUsize::new(0),
	});
	let server = mock.clone();
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			let (acceptor, mock) = (acceptor.clone(), server.clone());
			tokio::spawn(async move {
				let Ok(tls) = acceptor.accept(tcp).await else {
					return;
				};
				mock.accepted.fetch_add(1, Ordering::SeqCst);
				mock.open.fetch_add(1, Ordering::SeqCst);
				let handler = mock.clone();
				let service = hyper::service::service_fn(move |req| {
					let mock = handler.clone();
					async move { http::Result::Ok(mock.respond_tcp(req).await) }
				});
				let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
					.serve_connection(TokioIo::new(tls), service)
					.await;
				mock.open.fetch_sub(1, Ordering::SeqCst);
			});
		}
	});
	mock
}

/// additionally serves a mock over HTTP/3, on the same port.
fn serve_h3(mock: &Arc<Mock>) {
	let tls = server_tls(&[b"h3"]);
	let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
	let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
	let endpoint = quinn::Endpoint::server(config, mock.addr).unwrap();
	let mock = mock.clone();
	tokio::spawn(async move {
		while let Some(incoming) = endpoint.accept().await {
			let mock = mock.clone();
			tokio::spawn(async move {
				let conn = h3_quinn::Connection::new(incoming.await.unwrap());
				let mut conn = h3::server::Connection::<_, Bytes>::new(conn).await.unwrap();
				mock.accepted.fetch_add(1, Ordering::SeqCst);
				mock.open.fetch_add(1, Ordering::SeqCst);
				while let Ok(Some(resolver)) = conn.accept().await {
					let mock = mock.clone();
					tokio::spawn(async move {
						let (req, mut stream) = resolver.resolve_request().await.unwrap();
						mock.quic_requests.fetch_add(1, Ordering::SeqCst);
						assert_eq!(req.method(), Method::GET);
						assert_eq!(req.uri().path(), "/dns-query");
						let query = req.uri().query().unwrap().strip_prefix("dns=").unwrap();
						let query = URL_SAFE_NO_PAD.decode(query).unwrap();
						let (parts, body) = mock.respond(&query).await.into_parts();
						let response = Response::from_parts(parts, ());
						let body = body.collect().await.unwrap().to_bytes();
						// the client may hang up early.
						let _ = stream.send_response(response).await;
						let _ = stream.send_data(body).await;
						let _ = stream.finish().await;
					});
				}
				mock.open.fetch_sub(1, Ordering::SeqCst);
			});
		}
	});
}

// #endregion

fn query(name: &str) -> Vec<u8> {
	QueryKey::for_name(name, TYPE_A).unwrap().to_query()
}

fn transport(url: &str, bootstrap: Vec<SocketAddr>) -> DohTransport {
	let spec = UpstreamSpec::parse(url).unwrap();
	DohTransport::new(&spec, Arc::new(Bootstrap::new(bootstrap))).unwrap()
}

async fn ask(transport: &DohTransport, name: &str) -> Result<Vec<u8>, UpstreamError> {
	timeout(PATIENCE, transport.query(&query(name)))
		.await
		.expect("the query finishes")
}

/// asks `count` queries at once, expecting answers.
async fn ask_many(transport: &DohTransport, count: usize) {
	let names: Vec<_> = (0..count).map(|i| format!("q{i}.test")).collect();
	let answers = join_all(names.iter().map(|name| ask(transport, name))).await;
	for (answer, name) in answers.into_iter().zip(&names) {
		let question = QueryKey::for_name(name, TYPE_A).unwrap();
		assert!(answer.unwrap()[12..].starts_with(question.question()));
	}
}

#[tokio::test]
async fn h2_multiplexes_queries_on_one_connection() {
	let behaviour = Behaviour {
		gathering: Barrier::new(8),
		..Default::default()
	};
	let mock = spawn_mock(&[H2, H1], behaviour).await;
	let transport = transport(&mock.url(), Vec::new());
	ask_many(&transport, 8).await;
	ask_many(&transport, 8).await;
	assert_eq!(mock.accepted(), 1);
}

#[tokio::test]
async fn h1_servers_get_a_connection_per_concurrent_query() {
	let behaviour = Behaviour {
		gathering: Barrier::new(4),
		..Default::default()
	};
	let mock = spawn_mock(&[H1], behaviour).await;
	let transport = transport(&mock.url(), Vec::new());
	ask_many(&transport, 4).await;
	assert_eq!(mock.accepted(), 4);
	ask_many(&transport, 4).await;
	assert_eq!(mock.accepted(), 4, "connections are reused");
}

#[tokio::test]
async fn servers_without_alpn_get_h1() {
	let mock = spawn_mock(&[], Behaviour::default()).await;
	let transport = transport(&mock.url(), Vec::new());
	ask(&transport, "a.test").await.unwrap();
	ask(&transport, "b.test").await.unwrap();
	assert_eq!(mock.accepted(), 1);
}

/// lets time pass at once, while everything is idle.
async fn skip(duration: Duration) {
	tokio::time::pause();
	tokio::time::sleep(duration).await;
	tokio::time::resume();
}

#[tokio::test]
async fn idle_connections_close_and_are_replaced() {
	for alpn in [H2, H1] {
		let mock = spawn_mock(&[alpn], Behaviour::default()).await;
		let transport = transport(&mock.url(), Vec::new());
		ask(&transport, "a.test").await.unwrap();
		mock.wait_for_open(1).await;

		skip(Duration::from_secs(20)).await;
		ask(&transport, "b.test").await.unwrap();
		skip(Duration::from_secs(20)).await;
		mock.wait_for_open(1).await;
		assert_eq!(mock.accepted(), 1, "queries postpone the timeout");

		skip(Duration::from_secs(31)).await;
		mock.wait_for_open(0).await;
		ask(&transport, "c.test").await.unwrap();
		assert_eq!(mock.accepted(), 2);
	}
}

#[tokio::test]
async fn reset_closes_the_connection() {
	for alpn in [H2, H1] {
		let mock = spawn_mock(&[alpn], Behaviour::default()).await;
		let transport = transport(&mock.url(), Vec::new());
		ask(&transport, "a.test").await.unwrap();
		transport.reset();
		mock.wait_for_open(0).await;
		ask(&transport, "b.test").await.unwrap();
		assert_eq!(mock.accepted(), 2);
	}
}

#[tokio::test]
async fn error_statuses_are_not_retried() {
	let behaviour = Behaviour {
		status: StatusCode::TOO_MANY_REQUESTS,
		..Default::default()
	};
	let mock = spawn_mock(&[H2], behaviour).await;
	let transport = transport(&mock.url(), Vec::new());
	for asked in 1..=2 {
		let error = ask(&transport, "a.test").await.unwrap_err();
		assert_eq!(
			error.to_string(),
			"http error: status 429 Too Many Requests"
		);
		assert_eq!(mock.tcp_requests(), asked);
	}
	assert_eq!(mock.accepted(), 1);
}

#[tokio::test]
async fn oversized_responses_are_rejected() {
	let behaviour = Behaviour {
		padding: 64 * 1024,
		..Default::default()
	};
	let mock = spawn_mock(&[H2], behaviour).await;
	serve_h3(&mock);
	let result = ask(&transport(&mock.url(), Vec::new()), "a.test").await;
	assert!(matches!(result, Err(UpstreamError::Http(_))), "{result:?}");

	let pool = h3_pool(&mock, Duration::from_secs(5));
	let key = QueryKey::for_name("a.test", TYPE_A).unwrap();
	let result = timeout(PATIENCE, pool.resolve(&key)).await.unwrap();
	let error = result.unwrap_err().to_string();
	assert!(error.contains("DoH response too large"), "{error}");
}

#[tokio::test]
async fn advertised_h3_is_used_until_reset() {
	let behaviour = Behaviour {
		alt_svc: Some("h3=\":443\"; ma=60"),
		..Default::default()
	};
	let mock = spawn_mock(&[H2], behaviour).await;
	serve_h3(&mock);
	let transport = transport(&mock.url(), Vec::new());
	ask(&transport, "a.test").await.unwrap();
	assert_eq!(mock.quic_requests.load(Ordering::SeqCst), 0);
	ask_many(&transport, 4).await;
	assert_eq!(mock.tcp_requests(), 1);
	assert_eq!(mock.quic_requests.load(Ordering::SeqCst), 4);
	assert_eq!(mock.accepted(), 2, "one of each kind");

	transport.reset();
	mock.wait_for_open(0).await;
	ask(&transport, "b.test").await.unwrap();
	assert_eq!(mock.accepted(), 3, "the advertisement is remembered");
	assert_eq!(mock.tcp_requests(), 1);
}

/// counts datagrams without ever answering them.
fn blackhole(socket: UdpSocket) -> Arc<AtomicUsize> {
	let received = Arc::new(AtomicUsize::new(0));
	let counter = received.clone();
	tokio::spawn(async move {
		let mut buf = [0; 2048];
		while socket.recv_from(&mut buf).await.is_ok() {
			counter.fetch_add(1, Ordering::SeqCst);
		}
	});
	received
}

#[tokio::test]
async fn stalled_h3_falls_back_within_the_query_and_is_not_retried() {
	let behaviour = Behaviour {
		alt_svc: Some("h3=\":443\""),
		..Default::default()
	};
	let mock = spawn_mock(&[H2], behaviour).await;
	let received = blackhole(UdpSocket::bind(mock.addr).await.unwrap());
	let transport = transport(&mock.url(), Vec::new());

	ask(&transport, "a.test").await.unwrap();
	assert_eq!(
		received.load(Ordering::SeqCst),
		0,
		"nothing is advertised yet"
	);

	let query = query("b.test");
	timeout(Duration::from_secs(3), transport.query(&query))
		.await
		.expect("a stalled HTTP/3 attempt leaves time to fall back")
		.unwrap();
	assert!(
		received.load(Ordering::SeqCst) > 0,
		"the advertised endpoint is tried"
	);

	let started = std::time::Instant::now();
	ask(&transport, "c.test").await.unwrap();
	assert!(
		started.elapsed() < Duration::from_millis(500),
		"later queries skip HTTP/3"
	);
}

/// a pool that asks a mock over HTTP/3 only.
fn h3_pool(mock: &Mock, query_timeout: Duration) -> UpstreamPool {
	let entry = PoolEntry {
		spec: format!("h3://{}/dns-query", mock.addr),
		name: None,
	};
	let settings = PoolSettings {
		query_timeout,
		..Default::default()
	};
	UpstreamPool::build(&[entry], settings).unwrap()
}

#[tokio::test]
async fn forced_h3_multiplexes_and_never_falls_back() {
	let behaviour = Behaviour {
		gathering: Barrier::new(4),
		..Default::default()
	};
	let mock = spawn_mock(&[H2], behaviour).await;
	let keys = ["a.test", "b.test", "c.test", "d.test"].map(|n| QueryKey::for_name(n, TYPE_A));
	let keys = keys.map(Option::unwrap);
	{
		let pool = h3_pool(&mock, Duration::from_millis(300));
		assert!(pool.resolve(&keys[0]).await.is_err());
		assert_eq!(mock.accepted(), 0);
	}

	serve_h3(&mock);
	let pool = h3_pool(&mock, Duration::from_secs(5));
	let answers = join_all(keys.iter().map(|key| pool.resolve(key)));
	for answer in timeout(PATIENCE, answers).await.unwrap() {
		answer.unwrap();
	}
	assert_eq!(mock.accepted(), 1);
	assert_eq!(mock.tcp_requests(), 0);
	drop(pool);
	mock.wait_for_open(0).await;
}

/// answers A queries with the given addresses, and others without records.
async fn spawn_bootstrap(addresses: Vec<[u8; 4]>) -> SocketAddr {
	let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let addr = socket.local_addr().unwrap();
	tokio::spawn(async move {
		let mut buf = [0; 512];
		while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
			let mut message = Message::from_vec(&buf[..len]).unwrap();
			message.metadata.message_type = MessageType::Response;
			let question = message.queries[0].clone();
			if question.query_type() == RecordType::A {
				for ip in &addresses {
					let data = RData::A(A((*ip).into()));
					let record = Record::from_rdata(question.name().clone(), 60, data);
					message.answers.push(record);
				}
			}
			let _ = socket.send_to(&message.to_vec().unwrap(), peer).await;
		}
	});
	addr
}

#[tokio::test]
async fn hostnames_are_bootstrapped_and_every_address_tried() {
	let mock = spawn_mock(&[H2], Behaviour::default()).await;
	let port = mock.addr.port();
	// the mock only listens on the last one.
	let bootstrap = spawn_bootstrap(vec![[127, 0, 0, 2], [127, 0, 0, 1]]).await;
	let good = transport(
		&format!("https://doh.test:{port}/dns-query"),
		vec![bootstrap],
	);
	ask(&good, "a.test").await.unwrap();

	let misnamed = transport(
		&format!("https://other.test:{port}/dns-query"),
		vec![bootstrap],
	);
	let result = ask(&misnamed, "a.test").await;
	assert!(matches!(result, Err(UpstreamError::Tls(_))), "{result:?}");
	assert_eq!(mock.tcp_requests(), 1);
}
