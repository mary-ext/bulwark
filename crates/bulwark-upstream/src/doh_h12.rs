//! DNS-over-HTTPS over HTTP/2, or HTTP/1.1 for servers without it.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, Response, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::client::TlsStream;

use crate::connection::{check_answer, with_zero_id, Connection, Dial};
use crate::doh::{
	check_status, http, query_url, request, H3Availability, DNS_MESSAGE, MAX_DOH_BODY,
};
use crate::error::Result;
use crate::spec::UpstreamSpec;
use crate::stream::{connect_tls, tls_server_name};
use crate::tlsconf::https_config;
use crate::transport::IDLE_TIMEOUT;

/// unread data that an HTTP/2 server may send, per response and in total.
const STREAM_WINDOW: u32 = 64 * 1024;
const CONNECTION_WINDOW: u32 = 1024 * 1024;

/// sends requests through a connection, which closes when this is dropped or left unused for
/// [`IDLE_TIMEOUT`].
#[derive(Clone)]
struct Sender<S> {
	inner: S,
	/// postpones the idle timeout.
	used: Arc<Notify>,
}

impl<S> Sender<S> {
	/// starts driving a connection. holds on to `guard` until it closes.
	fn new<C, G>(inner: S, conn: C, guard: G) -> Self
	where
		C: Future<Output = hyper::Result<()>> + Send + 'static,
		G: Send + 'static,
	{
		let used = Arc::new(Notify::new());
		let still_used = used.clone();
		tokio::spawn(async move {
			let _guard = guard;
			let idle = async {
				let used = || tokio::time::timeout(IDLE_TIMEOUT, still_used.notified());
				while used().await.is_ok() {}
			};
			tokio::select! {
				_ = conn => {}
				() = idle => {}
			}
		});
		Self { inner, used }
	}
}

type H1Sender = Sender<http1::SendRequest<Full<Bytes>>>;
type H2Sender = Sender<http2::SendRequest<Full<Bytes>>>;

/// connections to an HTTP/1.1 server, each carrying one query at a time.
#[derive(Default)]
struct H1Pool {
	/// connections without a query, the latest used last.
	idle: Mutex<Vec<H1Sender>>,
	/// has another reference for each open connection.
	open: Arc<()>,
}

impl H1Pool {
	/// takes an idle connection, if there is one.
	fn take(&self) -> Option<H1Sender> {
		let mut idle = self.idle.lock();
		idle.retain(|sender| !sender.inner.is_closed());
		idle.pop()
	}

	/// makes a connection available to other queries.
	fn put(&self, sender: H1Sender) {
		self.idle.lock().push(sender);
	}

	/// adds a connection over `tls`, returning it for the first query.
	async fn add(&self, tls: TlsStream<TcpStream>) -> Result<H1Sender> {
		let (sender, conn) = http1::handshake(TokioIo::new(tls)).await.map_err(http)?;
		Ok(Sender::new(sender, conn, self.open.clone()))
	}
}

enum Protocol {
	H1(H1Pool),
	H2(H2Sender),
}

/// where and how to send queries.
struct Target {
	url: Uri,
	/// the parts of `url` that HTTP/1.1 requests name separately.
	host: HeaderValue,
	path: Uri,
	server_name: ServerName<'static>,
	/// updated from the headers of every response.
	h3_availability: Arc<H3Availability>,
}

impl Target {
	async fn connect(&self, addr: SocketAddr) -> Result<TlsStream<TcpStream>> {
		let config = https_config(&[b"h2", b"http/1.1"])?;
		connect_tls(config, self.server_name.clone(), addr).await
	}

	fn h1_request(&self, query: &[u8]) -> Result<Request<Full<Bytes>>> {
		let mut request = post(self.path.clone(), query)?;
		request.headers_mut().insert(HOST, self.host.clone());
		Ok(request)
	}

	/// reads a size-capped response and checks that it answers the query.
	async fn read(&self, response: Response<Incoming>, query: &[u8]) -> Result<Vec<u8>> {
		check_status(&response)?;
		self.h3_availability.learn(response.headers());
		let body = Limited::new(response.into_body(), MAX_DOH_BODY);
		let body = body.collect().await.map_err(http)?.to_bytes();
		check_answer(query, &body)?;
		Ok(body.into())
	}
}

fn post(uri: Uri, query: &[u8]) -> Result<Request<Full<Bytes>>> {
	request()
		.method(Method::POST)
		.uri(uri)
		.header(CONTENT_TYPE, DNS_MESSAGE)
		.body(Full::from(query.to_vec()))
		.map_err(http)
}

/// an HTTP/2 connection, or as many HTTP/1.1 ones as there are concurrent queries.
pub(crate) struct H12Connection {
	target: Arc<Target>,
	addr: SocketAddr,
	protocol: Protocol,
}

impl Connection for H12Connection {
	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		// a constant transaction id lets HTTP caches recognize repeated queries (RFC 8484 §4.1).
		let query = with_zero_id(query);
		match &self.protocol {
			Protocol::H1(pool) => {
				let mut sender = match pool.take() {
					Some(sender) => sender,
					None => pool.add(self.target.connect(self.addr).await?).await?,
				};
				sender.used.notify_one();
				sender.inner.ready().await.map_err(http)?;
				let response = sender.inner.send_request(self.target.h1_request(&query)?);
				let response = response.await.map_err(http)?;
				let answer = self.target.read(response, &query).await?;
				pool.put(sender);
				Ok(answer)
			}
			Protocol::H2(sender) => {
				sender.used.notify_one();
				let request = post(self.target.url.clone(), &query)?;
				let response = sender.inner.clone().send_request(request);
				let response = response.await.map_err(http)?;
				self.target.read(response, &query).await
			}
		}
	}

	fn is_closed(&self) -> bool {
		match &self.protocol {
			Protocol::H1(pool) => Arc::strong_count(&pool.open) == 1,
			Protocol::H2(sender) => sender.inner.is_closed(),
		}
	}
}

/// opens HTTP/2 or HTTP/1.1 connections, whichever the server prefers.
pub(crate) struct H12Dialer(Arc<Target>);

impl H12Dialer {
	/// creates a dialer that verifies the spec's hostname. its connections keep `h3_availability` up to
	/// date.
	///
	/// # Errors
	///
	/// returns an error if the spec does not make a valid URL or TLS server name.
	pub(crate) fn new(spec: &UpstreamSpec, h3_availability: Arc<H3Availability>) -> Result<Self> {
		let url = query_url(spec)?;
		let host = url.authority().map_or("", |a| a.as_str());
		let path = url.path_and_query().map_or("/", |p| p.as_str());
		Ok(Self(Arc::new(Target {
			host: host.parse().map_err(http)?,
			path: path.parse().map_err(http)?,
			url,
			server_name: tls_server_name(spec)?,
			h3_availability,
		})))
	}
}

impl Dial for H12Dialer {
	type Conn = H12Connection;

	async fn dial(&self, addr: SocketAddr) -> Result<H12Connection> {
		let tls = self.0.connect(addr).await?;
		let protocol = if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
			let (sender, conn) = http2::Builder::new(TokioExecutor::new())
				.initial_stream_window_size(STREAM_WINDOW)
				.initial_connection_window_size(CONNECTION_WINDOW)
				.handshake(TokioIo::new(tls))
				.await
				.map_err(http)?;
			Protocol::H2(Sender::new(sender, conn, ()))
		} else {
			let pool = H1Pool::default();
			let sender = pool.add(tls).await?;
			pool.put(sender);
			Protocol::H1(pool)
		};
		Ok(H12Connection {
			target: self.0.clone(),
			addr,
			protocol,
		})
	}
}
