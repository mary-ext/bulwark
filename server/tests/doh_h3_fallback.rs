//! falls back from an advertised HTTP/3 endpoint that never answers.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulwark_upstream::bootstrap::Bootstrap;
use bulwark_upstream::doh::DohTransport;
use bulwark_upstream::spec::UpstreamSpec;
use bulwark_upstream::tlsconf::test_roots::add_trust_root;
use bulwark_upstream::transport::Transport;
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::PrivateKeyDer;
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

fn tls_acceptor() -> TlsAcceptor {
	let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
	add_trust_root(cert.cert.der().clone());
	let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
	let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
	let mut config = rustls::ServerConfig::builder_with_provider(provider)
		.with_safe_default_protocol_versions()
		.unwrap()
		.with_no_client_auth()
		.with_single_cert(vec![cert.cert.der().clone()], key)
		.unwrap();
	config.alpn_protocols = vec![b"h2".to_vec()];
	TlsAcceptor::from(Arc::new(config))
}

/// serves DoH over h2, advertising HTTP/3 on the same port in every response.
async fn serve_h2(listener: TcpListener) {
	let acceptor = tls_acceptor();
	let alt_svc = format!("h3=\":{}\"", listener.local_addr().unwrap().port());
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			let acceptor = acceptor.clone();
			let alt_svc = alt_svc.clone();
			tokio::spawn(async move {
				let tls = acceptor.accept(tcp).await.unwrap();
				let service = hyper::service::service_fn(|req| {
					let alt_svc = alt_svc.clone();
					async move { answer(req, &alt_svc).await }
				});
				let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
					.serve_connection(TokioIo::new(tls), service)
					.await;
			});
		}
	});
}

async fn answer(
	req: http::Request<hyper::body::Incoming>,
	alt_svc: &str,
) -> http::Result<http::Response<Full<Bytes>>> {
	let body = req.into_body().collect().await.unwrap().to_bytes();
	let mut message = Message::from_vec(&body).unwrap();
	message.metadata.message_type = MessageType::Response;
	http::Response::builder()
		.header("content-type", "application/dns-message")
		.header("alt-svc", alt_svc)
		.body(Full::new(Bytes::from(message.to_vec().unwrap())))
}

/// counts datagrams without ever answering them.
fn blackhole(socket: UdpSocket) -> Arc<AtomicU64> {
	let received = Arc::new(AtomicU64::new(0));
	let counter = received.clone();
	tokio::spawn(async move {
		let mut buf = [0u8; 2048];
		while socket.recv_from(&mut buf).await.is_ok() {
			counter.fetch_add(1, Ordering::Relaxed);
		}
	});
	received
}

fn query() -> Message {
	let mut message = Message::new(7, MessageType::Query, OpCode::Query);
	let name = Name::from_str("example.com.").unwrap();
	message.queries.push(Query::query(name, RecordType::A));
	message
}

#[tokio::test]
async fn stalled_h3_falls_back_within_the_query_and_is_not_retried() {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	let received = blackhole(UdpSocket::bind(addr).await.unwrap());
	serve_h2(listener).await;

	let spec = UpstreamSpec::parse(&format!("https://{addr}/dns-query")).unwrap();
	let transport = DohTransport::new(spec, Arc::new(Bootstrap::new(Vec::new())));

	transport.query(&query()).await.unwrap();
	assert_eq!(
		received.load(Ordering::Relaxed),
		0,
		"nothing is advertised before the first response"
	);

	tokio::time::timeout(Duration::from_secs(3), transport.query(&query()))
		.await
		.expect("a stalled HTTP/3 attempt leaves time to fall back")
		.unwrap();
	let attempts = received.load(Ordering::Relaxed);
	assert!(attempts > 0, "the advertised endpoint is tried");

	let started = Instant::now();
	transport.query(&query()).await.unwrap();
	assert!(
		started.elapsed() < Duration::from_millis(500),
		"later queries skip HTTP/3 even though h2 keeps advertising it"
	);
}
