//! recovers from a DoQ server that forgets a connection without closing it, as after a crash or an
//! expired NAT mapping.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulwark_upstream::pool::{PoolEntry, PoolSettings, UpstreamPool};
use bulwark_upstream::tlsconf::test_roots::add_trust_root;
use bulwark_wire::consts::TYPE_A;
use bulwark_wire::query::QueryKey;
use hickory_proto::op::{Message, MessageType};
use rustls_pki_types::PrivateKeyDer;
use tokio::net::UdpSocket;

fn server_endpoint() -> quinn::Endpoint {
	let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
	add_trust_root(cert.cert.der().clone());
	let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
	let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
	let mut tls = rustls::ServerConfig::builder_with_provider(provider)
		.with_protocol_versions(&[&rustls::version::TLS13])
		.unwrap()
		.with_no_client_auth()
		.with_single_cert(vec![cert.cert.der().clone()], key)
		.unwrap();
	tls.alpn_protocols = vec![b"doq".to_vec()];
	let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
	let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
	quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}

async fn serve(endpoint: quinn::Endpoint) {
	while let Some(incoming) = endpoint.accept().await {
		tokio::spawn(async move {
			let Ok(conn) = incoming.await else { return };
			while let Ok((mut send, mut recv)) = conn.accept_bi().await {
				let framed = recv.read_to_end(4096).await.unwrap();
				let mut message = Message::from_vec(&framed[2..]).unwrap();
				message.metadata.message_type = MessageType::Response;
				let response = message.to_vec().unwrap();
				let len = u16::try_from(response.len()).unwrap().to_be_bytes();
				send.write_all(&[&len, response.as_slice()].concat())
					.await
					.unwrap();
				send.finish().unwrap();
			}
		});
	}
}

/// relays datagrams to `server`. once `forget` is set, drops those of existing connections until a
/// client starts a new one.
async fn relay(socket: UdpSocket, server: SocketAddr, forget: Arc<AtomicBool>) {
	const LONG_HEADER: u8 = 0x80;
	let socket = Arc::new(socket);
	let mut routes: Vec<(SocketAddr, Arc<UdpSocket>)> = Vec::new();
	let mut buf = [0; 2048];
	while let Ok((n, client)) = socket.recv_from(&mut buf).await {
		if forget.load(Ordering::SeqCst) {
			if buf[0] & LONG_HEADER == 0 {
				continue;
			}
			forget.store(false, Ordering::SeqCst);
		}
		let route = routes.iter().find(|(c, _)| *c == client);
		let upstream = match route {
			Some((_, upstream)) => upstream.clone(),
			None => {
				let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
				upstream.connect(server).await.unwrap();
				routes.push((client, upstream.clone()));
				let (from, to) = (upstream.clone(), socket.clone());
				tokio::spawn(async move {
					let mut buf = [0; 2048];
					while let Ok(n) = from.recv(&mut buf).await {
						let _ = to.send_to(&buf[..n], client).await;
					}
				});
				upstream
			}
		};
		let _ = upstream.send(&buf[..n]).await;
	}
}

#[tokio::test]
async fn forgotten_connection_costs_one_query() {
	let endpoint = server_endpoint();
	let server = endpoint.local_addr().unwrap();
	tokio::spawn(serve(endpoint));
	let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let addr = socket.local_addr().unwrap();
	let forget = Arc::new(AtomicBool::new(false));
	tokio::spawn(relay(socket, server, forget.clone()));

	let entry = PoolEntry {
		spec: format!("quic://{addr}"),
		name: None,
	};
	let settings = PoolSettings {
		query_timeout: Duration::from_secs(1),
		..Default::default()
	};
	let pool = UpstreamPool::build(&[entry], settings).unwrap();
	let key = |name: &str| QueryKey::for_name(name, TYPE_A).unwrap();
	pool.resolve(&key("before.test")).await.unwrap();

	forget.store(true, Ordering::SeqCst);
	assert!(pool.resolve(&key("lost.test")).await.is_err());

	let started = Instant::now();
	pool.resolve(&key("after.test")).await.unwrap();
	assert!(started.elapsed() < Duration::from_millis(500));
}
