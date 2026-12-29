//! DNS over byte streams: TCP and TLS (RFC 7858), pipelining queries.

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::io::{split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::connection::{Connection, Dial, OwnedTask, Waiters};
use crate::error::{Result, UpstreamError};
use crate::spec::UpstreamSpec;
use crate::tlsconf::dot_config;
use crate::transport::IDLE_TIMEOUT;

/// the sending half of a stream, dropped once the receiving half ends. the stream only closes when both
/// are gone, and the connection may not be used again for a long time.
type SharedWriter<S> = Arc<Mutex<Option<WriteHalf<S>>>>;

/// an open stream and the task receiving its responses.
pub(crate) struct StreamConnection<S> {
	write: SharedWriter<S>,
	waiters: Arc<Waiters>,
	_receiver: OwnedTask,
}

impl<S: AsyncRead + AsyncWrite + Send + 'static> StreamConnection<S> {
	pub(crate) fn new(stream: S) -> Self {
		let (read, write) = split(stream);
		let waiters = Arc::new(Waiters::default());
		let write = Arc::new(Mutex::new(Some(write)));
		let receiver = {
			let (write, waiters) = (write.clone(), waiters.clone());
			async move {
				receive(read, &waiters).await;
				write.lock().await.take();
			}
		};
		Self {
			write,
			waiters,
			_receiver: OwnedTask(tokio::spawn(receiver)),
		}
	}
}

impl<S: AsyncRead + AsyncWrite + Send + 'static> Connection for StreamConnection<S> {
	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		let (query, waiter) = self.waiters.register(query)?;
		let framed = frame(&query)?;
		{
			let mut write = self.write.lock().await;
			let sent = async {
				let write = write.as_mut().ok_or(std::io::ErrorKind::NotConnected)?;
				write.write_all(&framed).await?;
				write.flush().await
			};
			if let Err(e) = sent.await {
				self.waiters.close();
				return Err(e.into());
			}
		}
		waiter.response().await
	}

	fn is_closed(&self) -> bool {
		self.waiters.is_closed()
	}
}

/// prefixes a message with its length, as stream transports and DNS-over-QUIC expect.
pub(crate) fn frame(message: &[u8]) -> Result<Vec<u8>> {
	let len = u16::try_from(message.len())
		.map_err(|_| UpstreamError::Proto("message too large".into()))?;
	let mut framed = Vec::with_capacity(2 + message.len());
	framed.extend(len.to_be_bytes());
	framed.extend_from_slice(message);
	Ok(framed)
}

async fn read_message<R: AsyncRead + Unpin>(read: &mut R) -> std::io::Result<Vec<u8>> {
	let len = read.read_u16().await?;
	let mut message = vec![0; usize::from(len)];
	read.read_exact(&mut message).await?;
	Ok(message)
}

async fn receive<R: AsyncRead + Unpin>(mut read: R, waiters: &Waiters) {
	// a timeout may interrupt a message halfway, so the stream is unusable after one.
	while let Ok(Ok(message)) = tokio::time::timeout(IDLE_TIMEOUT, read_message(&mut read)).await {
		waiters.deliver(message);
	}
	waiters.close();
}

async fn connect_tcp(addr: SocketAddr) -> Result<TcpStream> {
	let stream = TcpStream::connect(addr).await?;
	stream.set_nodelay(true)?;
	Ok(stream)
}

/// opens a TLS stream.
pub(crate) async fn connect_tls(
	config: Arc<ClientConfig>,
	server_name: ServerName<'static>,
	addr: SocketAddr,
) -> Result<TlsStream<TcpStream>> {
	let tcp = connect_tcp(addr).await?;
	let tls = TlsConnector::from(config).connect(server_name, tcp).await;
	tls.map_err(|e| UpstreamError::Tls(e.to_string()))
}

/// the name that an upstream's certificate must be valid for.
///
/// # Errors
///
/// returns [`UpstreamError::Tls`] if the host is not a valid TLS server name.
pub(crate) fn tls_server_name(spec: &UpstreamSpec) -> Result<ServerName<'static>> {
	ServerName::try_from(spec.server_name())
		.map_err(|e| UpstreamError::Tls(format!("invalid server name: {e}")))
}

/// opens plain TCP connections.
pub(crate) struct TcpDialer;

impl Dial for TcpDialer {
	type Conn = StreamConnection<TcpStream>;

	async fn dial(&self, addr: SocketAddr) -> Result<Self::Conn> {
		Ok(StreamConnection::new(connect_tcp(addr).await?))
	}
}

/// opens DNS-over-TLS connections.
pub(crate) struct TlsDialer {
	server_name: ServerName<'static>,
}

impl TlsDialer {
	/// creates a dialer that verifies the spec's hostname.
	///
	/// # Errors
	///
	/// returns [`UpstreamError::Tls`] if the host is not a valid TLS server name.
	pub(crate) fn new(spec: &UpstreamSpec) -> Result<Self> {
		Ok(Self {
			server_name: tls_server_name(spec)?,
		})
	}
}

impl Dial for TlsDialer {
	type Conn = StreamConnection<TlsStream<TcpStream>>;

	async fn dial(&self, addr: SocketAddr) -> Result<Self::Conn> {
		let tls = connect_tls(dot_config(), self.server_name.clone(), addr).await?;
		Ok(StreamConnection::new(tls))
	}
}

#[cfg(test)]
mod tests {
	use bulwark_wire::consts::{RCODE_NOERROR, TYPE_A};
	use bulwark_wire::query::QueryKey;
	use bulwark_wire::response::Synthesized;
	use tokio::io::DuplexStream;

	use super::*;

	fn key(name: &str) -> QueryKey {
		QueryKey::for_name(name, TYPE_A).unwrap()
	}

	/// reads one query per name, then answers them in reverse order.
	async fn serve(mut server: DuplexStream, names: &[&str]) {
		let mut responses = Vec::new();
		for name in names {
			let query = read_message(&mut server).await.unwrap();
			let mut response = Synthesized::new(&key(name), RCODE_NOERROR)
				.finish()
				.bytes()
				.to_vec();
			response[..2].copy_from_slice(&query[..2]);
			responses.push(response);
		}
		for response in responses.iter().rev() {
			let framed = frame(response).unwrap();
			server.write_all(&framed).await.unwrap();
		}
	}

	#[tokio::test]
	async fn pipelines_queries_answered_out_of_order() {
		let (client, server) = tokio::io::duplex(1024);
		let server = tokio::spawn(serve(server, &["a.test", "b.test"]));
		let conn = StreamConnection::new(client);

		let (a, b) = (key("a.test").to_query(), key("b.test").to_query());
		let (a, b) = tokio::join!(conn.exchange(&a), conn.exchange(&b));

		assert_eq!(&a.unwrap()[12..], key("a.test").question());
		assert_eq!(&b.unwrap()[12..], key("b.test").question());
		server.await.unwrap();
	}

	#[tokio::test]
	async fn closed_stream_fails_waiting_queries() {
		let (client, server) = tokio::io::duplex(1024);
		let conn = StreamConnection::new(client);
		let query = key("a.test").to_query();
		let (result, ()) = tokio::join!(conn.exchange(&query), async { drop(server) });
		assert!(result.is_err());
		assert!(conn.is_closed());
	}

	#[tokio::test(start_paused = true)]
	async fn idle_stream_closes() {
		let (client, mut server) = tokio::io::duplex(1024);
		let conn = StreamConnection::new(client);
		tokio::time::sleep(IDLE_TIMEOUT / 2).await;
		assert!(!conn.is_closed());
		tokio::time::sleep(IDLE_TIMEOUT).await;
		assert!(conn.is_closed());
		assert!(server.read_u8().await.is_err(), "the server sees it close");
	}
}
