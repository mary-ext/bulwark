//! in-process upstreams and helpers shared by the transport benchmarks.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bulwark_upstream::pool::{PoolEntry, PoolSettings, UpstreamPool};
use bulwark_wire::consts::TYPE_A;
use bulwark_wire::query::QueryKey;
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// names accepted by [`spawn_mock`].
pub const TRANSPORTS: [&str; 6] = ["udp", "tcp", "dot", "doh", "doh3", "doq"];

/// starts an upstream answering after `delay`, returning its spec. `None` if the transport is unknown.
pub async fn spawn_mock(transport: &str, delay: Duration, certs: &Certs) -> Option<String> {
	Some(match transport {
		"udp" => mock_udp(delay).await,
		"tcp" => mock_tcp(delay).await,
		"dot" => mock_dot(delay, certs).await,
		"doh" => mock_doh_h12(delay, certs).await,
		"doh3" => mock_doh_h3(delay, certs).await,
		"doq" => mock_doq(delay, certs).await,
		_ => return None,
	})
}

pub fn env_usize(key: &str, default: usize) -> usize {
	std::env::var(key)
		.ok()
		.and_then(|v| v.parse().ok())
		.unwrap_or(default)
}

fn answer(query: &Message) -> Message {
	let mut resp = query.clone();
	resp.metadata.message_type = MessageType::Response;
	resp.metadata.recursion_available = true;
	if let Some(q) = query.queries.first() {
		if q.name().to_ascii().starts_with("nx-") {
			resp.metadata.response_code = ResponseCode::NXDomain;
		} else {
			resp.metadata.response_code = ResponseCode::NoError;
			resp.answers.push(Record::from_rdata(
				q.name().clone(),
				300,
				RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
			));
		}
	}
	resp
}
async fn respond(bytes: &[u8], delay: Duration) -> Option<Vec<u8>> {
	let query = Message::from_vec(bytes).ok()?;
	let resp = answer(&query);
	let out = resp.to_vec().ok()?;
	if !delay.is_zero() {
		tokio::time::sleep(delay).await;
	}
	Some(out)
}
async fn read_prefixed<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<Vec<u8>> {
	let mut len = [0u8; 2];
	r.read_exact(&mut len).await.ok()?;
	let n = u16::from_be_bytes(len) as usize;
	let mut buf = vec![0u8; n];
	r.read_exact(&mut buf).await.ok()?;
	Some(buf)
}
async fn write_prefixed<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &[u8]) -> std::io::Result<()> {
	let mut framed = Vec::with_capacity(msg.len() + 2);
	framed.extend_from_slice(&(msg.len() as u16).to_be_bytes());
	framed.extend_from_slice(msg);
	w.write_all(&framed).await?;
	w.flush().await
}

pub fn query(name: &str) -> QueryKey {
	QueryKey::for_name(name, TYPE_A).unwrap()
}

pub struct Certs {
	pub ca_der: CertificateDer<'static>,
	chain: Vec<CertificateDer<'static>>,
	key: PrivateKeyDer<'static>,
}

pub fn generate_certs() -> Certs {
	use rcgen::{
		BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
		KeyPair, KeyUsagePurpose,
	};
	let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
	ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
	ca_params
		.distinguished_name
		.push(DnType::CommonName, "Bulwark Bench CA");
	ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
	let ca_key = KeyPair::generate().unwrap();
	let ca_cert = ca_params.self_signed(&ca_key).unwrap();
	let mut leaf_params =
		CertificateParams::new(vec!["127.0.0.1".to_string(), "::1".to_string()]).unwrap();
	leaf_params
		.distinguished_name
		.push(DnType::CommonName, "bulwark-mock-upstream");
	leaf_params.is_ca = IsCa::NoCa;
	leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
	let leaf_key = KeyPair::generate().unwrap();
	let issuer = Issuer::from_params(&ca_params, &ca_key);
	let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

	Certs {
		ca_der: ca_cert.der().clone(),
		chain: vec![leaf_cert.der().clone()],
		key: PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
	}
}
fn server_tls(certs: &Certs, alpn: &[&[u8]], tls13_only: bool) -> rustls::ServerConfig {
	let versions = if tls13_only {
		&[&rustls::version::TLS13]
	} else {
		rustls::DEFAULT_VERSIONS
	};
	let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
	let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
		.with_protocol_versions(versions)
		.expect("provider supports the protocol versions")
		.with_no_client_auth()
		.with_single_cert(certs.chain.clone(), certs.key.clone_key())
		.expect("server cert");
	cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
	cfg
}

async fn mock_udp(delay: Duration) -> String {
	let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
	let addr = sock.local_addr().unwrap();
	tokio::spawn(async move {
		let mut buf = vec![0u8; 4096];
		loop {
			let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
				break;
			};
			let data = buf[..n].to_vec();
			let sock = sock.clone();
			tokio::spawn(async move {
				if let Some(out) = respond(&data, delay).await {
					let _ = sock.send_to(&out, peer).await;
				}
			});
		}
	});
	format!("udp://{addr}")
}

async fn mock_tcp(delay: Duration) -> String {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		while let Ok((mut stream, _)) = listener.accept().await {
			stream.set_nodelay(true).ok();
			tokio::spawn(async move {
				while let Some(msg) = read_prefixed(&mut stream).await {
					if let Some(out) = respond(&msg, delay).await {
						if write_prefixed(&mut stream, &out).await.is_err() {
							break;
						}
					}
				}
			});
		}
	});
	format!("tcp://{addr}")
}

async fn mock_dot(delay: Duration, certs: &Certs) -> String {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls(certs, &[], false)));
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			tcp.set_nodelay(true).ok();
			let acceptor = acceptor.clone();
			tokio::spawn(async move {
				let Ok(mut tls) = acceptor.accept(tcp).await else {
					return;
				};
				while let Some(msg) = read_prefixed(&mut tls).await {
					if let Some(out) = respond(&msg, delay).await {
						if write_prefixed(&mut tls, &out).await.is_err() {
							break;
						}
					}
				}
			});
		}
	});
	format!("tls://127.0.0.1:{}", addr.port())
}
fn quic_endpoint(certs: &Certs, alpn: &[&[u8]]) -> (quinn::Endpoint, u16) {
	let tls = server_tls(certs, alpn, true);
	let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("quic server config");
	let server_config = quinn::ServerConfig::with_crypto(Arc::new(qsc));
	let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
		.expect("quic listen");
	let port = endpoint.local_addr().unwrap().port();
	(endpoint, port)
}

async fn mock_doq(delay: Duration, certs: &Certs) -> String {
	let (endpoint, port) = quic_endpoint(certs, &[b"doq"]);
	tokio::spawn(async move {
		while let Some(incoming) = endpoint.accept().await {
			tokio::spawn(async move {
				let Ok(conn) = incoming.await else { return };
				while let Ok((mut send, mut recv)) = conn.accept_bi().await {
					tokio::spawn(async move {
						let Ok(data) = recv.read_to_end(64 * 1024).await else {
							return;
						};
						if data.len() < 2 {
							return;
						}
						if let Some(out) = respond(&data[2..], delay).await {
							let _ = send.write_all(&(out.len() as u16).to_be_bytes()).await;
							let _ = send.write_all(&out).await;
							let _ = send.finish();
							let _ = send.stopped().await;
						}
					});
				}
			});
		}
	});
	format!("quic://127.0.0.1:{port}")
}

async fn mock_doh_h12(delay: Duration, certs: &Certs) -> String {
	use http_body_util::BodyExt;
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	let acceptor =
		tokio_rustls::TlsAcceptor::from(Arc::new(server_tls(certs, &[b"h2", b"http/1.1"], false)));
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			tcp.set_nodelay(true).ok();
			let acceptor = acceptor.clone();
			tokio::spawn(async move {
				let Ok(tls) = acceptor.accept(tcp).await else {
					return;
				};
				let service = hyper::service::service_fn(
					move |req: http::Request<hyper::body::Incoming>| async move {
						let body = req
							.into_body()
							.collect()
							.await
							.map(|b| b.to_bytes())
							.unwrap_or_default();
						let reply = respond(&body, delay).await.unwrap_or_default();
						http::Response::builder()
							.status(200)
							.header(http::header::CONTENT_TYPE, "application/dns-message")
							.body(http_body_util::Full::new(Bytes::from(reply)))
					},
				);
				let io = hyper_util::rt::TokioIo::new(tls);
				let _ = hyper_util::server::conn::auto::Builder::new(
					hyper_util::rt::TokioExecutor::new(),
				)
				.serve_connection(io, service)
				.await;
			});
		}
	});
	format!("https://127.0.0.1:{}/dns-query", addr.port())
}

async fn mock_doh_h3(delay: Duration, certs: &Certs) -> String {
	let (endpoint, port) = quic_endpoint(certs, &[b"h3"]);
	tokio::spawn(async move {
		while let Some(incoming) = endpoint.accept().await {
			tokio::spawn(async move {
				let Ok(conn) = incoming.await else { return };
				let Ok(mut h3) =
					h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await
				else {
					return;
				};
				while let Ok(Some(resolver)) = h3.accept().await {
					tokio::spawn(async move {
						let Ok((req, mut stream)) = resolver.resolve_request().await else {
							return;
						};
						let body = req
							.uri()
							.query()
							.and_then(|q| q.strip_prefix("dns="))
							.and_then(|dns| URL_SAFE_NO_PAD.decode(dns).ok())
							.unwrap_or_default();
						let reply = respond(&body, delay).await.unwrap_or_default();
						let resp = http::Response::builder()
							.status(200)
							.header(http::header::CONTENT_TYPE, "application/dns-message")
							.body(())
							.unwrap();
						if stream.send_response(resp).await.is_ok() {
							let _ = stream.send_data(Bytes::from(reply)).await;
							let _ = stream.finish().await;
						}
					});
				}
			});
		}
	});
	format!("h3://127.0.0.1:{port}/dns-query")
}

pub fn report(label: &str, mut ns: Vec<u64>) {
	if ns.is_empty() {
		println!("    {label:<26} (no samples)");
		return;
	}
	ns.sort_unstable();
	let n = ns.len();
	let sum: u128 = ns.iter().map(|&x| u128::from(x)).sum();
	let mean = sum as f64 / n as f64;
	let pct = |q: f64| ns[(((n as f64) * q) as usize).min(n - 1)];
	println!(
		"    {label:<26} mean={:>8.1}µs  p50={:>8.1}  p90={:>8.1}  p99={:>8.1}  max={:>8.1}µs",
		mean / 1000.0,
		pct(0.50) as f64 / 1000.0,
		pct(0.90) as f64 / 1000.0,
		pct(0.99) as f64 / 1000.0,
		ns[n - 1] as f64 / 1000.0,
	);
}

pub fn build_pool(spec: &str) -> Arc<UpstreamPool> {
	Arc::new(
		UpstreamPool::build(
			&[PoolEntry {
				spec: spec.to_string(),
				name: Some("mock".into()),
			}],
			PoolSettings {
				query_timeout: Duration::from_secs(5),
				bootstrap: vec![],
			},
		)
		.unwrap_or_else(|e| panic!("build pool for {spec}: {e}")),
	)
}
