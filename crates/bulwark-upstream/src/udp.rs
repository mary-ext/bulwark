//! plain DNS over UDP, falling back to TCP for truncated responses.

use std::net::SocketAddr;
use std::sync::Arc;

use bulwark_wire::message::Message;
use bulwark_wire::query::UDP_PAYLOAD;
use futures::future::BoxFuture;
use futures::FutureExt;
use tokio::net::UdpSocket;

use crate::bootstrap::SharedBootstrap;
use crate::connection::{local_for, Connection, Dial, OwnedTask, PerQuery, Persistent, Waiters};
use crate::error::Result;
use crate::spec::UpstreamSpec;
use crate::stream::TcpDialer;
use crate::transport::{Transport, IDLE_TIMEOUT};

/// a connected socket and the task receiving its responses.
pub(crate) struct UdpConnection {
	socket: Arc<UdpSocket>,
	waiters: Arc<Waiters>,
	_receiver: OwnedTask,
}

impl Connection for UdpConnection {
	async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
		let (query, waiter) = self.waiters.register(query)?;
		self.socket.send(&query).await?;
		waiter.response().await
	}

	fn is_closed(&self) -> bool {
		self.waiters.is_closed()
	}
}

async fn receive(socket: Arc<UdpSocket>, waiters: Arc<Waiters>) {
	// upstreams may exceed the advertised payload size, but not usefully.
	let mut buf = [0; UDP_PAYLOAD as usize * 2];
	loop {
		match tokio::time::timeout(IDLE_TIMEOUT, socket.recv(&mut buf)).await {
			Ok(Ok(len)) => waiters.deliver(buf[..len].to_vec()),
			Ok(Err(_)) => break,
			Err(_) if waiters.close_if_idle() => break,
			Err(_) => {}
		}
	}
	waiters.close();
}

/// opens connected UDP sockets.
pub(crate) struct UdpDialer;

impl Dial for UdpDialer {
	type Conn = UdpConnection;

	async fn dial(&self, addr: SocketAddr) -> Result<UdpConnection> {
		let socket = Arc::new(UdpSocket::bind(local_for(addr)).await?);
		socket.connect(addr).await?;
		let waiters = Arc::new(Waiters::default());
		let receiver = receive(socket.clone(), waiters.clone());
		Ok(UdpConnection {
			socket,
			waiters,
			_receiver: OwnedTask(tokio::spawn(receiver)),
		})
	}
}

/// plain DNS over UDP, with TCP fallback.
pub(crate) struct UdpTransport {
	udp: Persistent<UdpDialer>,
	tcp: PerQuery<TcpDialer>,
}

impl UdpTransport {
	/// creates a transport that connects on first use.
	pub(crate) fn new(spec: UpstreamSpec, bootstrap: SharedBootstrap) -> Self {
		Self {
			udp: Persistent::new(spec.clone(), UdpDialer, bootstrap.clone()),
			tcp: PerQuery::new(spec, TcpDialer, bootstrap),
		}
	}
}

impl Transport for UdpTransport {
	fn query<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
		async move {
			let response = self.udp.query(query).await?;
			if Message::parse(&response).is_some_and(|m| m.is_truncated()) {
				return self.tcp.query(query).await;
			}
			Ok(response)
		}
		.boxed()
	}

	fn reset(&self) {
		self.udp.reset();
	}
}
