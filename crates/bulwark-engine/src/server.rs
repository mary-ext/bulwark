//! UDP and TCP DNS listeners.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bulwark_wire::query::ReplyTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::Semaphore;

use crate::{Engine, Progress};

/// timeout between TCP queries.
const TCP_IDLE: Duration = Duration::from_secs(30);

/// timeout for active TCP reads and writes.
const TCP_IO: Duration = Duration::from_secs(10);

/// maximum UDP queries per listener that wait for an upstream.
const MAX_UDP_INFLIGHT: usize = 1024;

/// max concurrent TCP connections per listener.
const MAX_TCP_CONNS: usize = 512;

/// pause after failing to accept a connection, which keeps failing while file descriptors run out.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// binds UDP + TCP on every address and serves them from then on. must be called within a runtime, which
/// serves everything but UDP queries that need no upstream.
///
/// # Errors
///
/// returns the first bind failure; listeners already started keep running.
pub async fn spawn(engine: Arc<Engine>, binds: &[SocketAddr]) -> io::Result<()> {
	for &addr in binds {
		let udp = UdpSocket::bind(addr)?;
		let tcp = TcpListener::bind(addr).await?;
		tracing::info!(%addr, "DNS listening (UDP + TCP)");
		let (udp_engine, runtime) = (engine.clone(), Handle::current());
		thread::Builder::new()
			.name("dns-udp".into())
			.spawn(move || serve_udp(&udp_engine, udp, &runtime))?;
		tokio::spawn(serve_tcp(engine.clone(), tcp));
	}
	Ok(())
}

/// answers queries on a thread of its own. most need no upstream, and waiting for the next one right on
/// the socket takes less than half the system calls that waiting for it on the runtime would.
fn serve_udp(engine: &Arc<Engine>, socket: UdpSocket, runtime: &Handle) {
	// stale answers are refreshed by tasks.
	let _context = runtime.enter();
	let socket = Arc::new(socket);
	let inflight = Arc::new(Semaphore::new(MAX_UDP_INFLIGHT));
	let mut buf = [0; 4096];
	loop {
		let (n, peer) = match socket.recv_from(&mut buf) {
			Ok(v) => v,
			Err(e) => {
				tracing::warn!(error = %e, "UDP recv error");
				continue;
			}
		};
		let waiting = match engine.begin(&buf[..n], peer.ip(), ReplyTransport::Udp) {
			Progress::Done(Some(reply)) => {
				let _ = socket.send_to(&reply, peer);
				continue;
			}
			Progress::Done(None) => continue,
			Progress::Waiting(waiting) => waiting,
		};
		// clients ask again, while waiting here would hold up queries that need no upstream.
		let Ok(permit) = inflight.clone().try_acquire_owned() else {
			tracing::debug!("too many queries are waiting for upstreams; dropping one");
			continue;
		};
		let engine = engine.clone();
		let socket = socket.clone();
		runtime.spawn(async move {
			let _permit = permit;
			if let Some(reply) = engine.finish(waiting).await {
				// does not wait, since datagrams leave the send buffer right away.
				let _ = socket.send_to(&reply, peer);
			}
		});
	}
}

async fn serve_tcp(engine: Arc<Engine>, listener: TcpListener) {
	let conns = Arc::new(Semaphore::new(MAX_TCP_CONNS));
	loop {
		let Ok(permit) = conns.clone().acquire_owned().await else {
			return; // semaphore closed: listener is shutting down.
		};
		match listener.accept().await {
			Ok((stream, peer)) => {
				let engine = engine.clone();
				tokio::spawn(async move {
					let _permit = permit;
					if let Err(e) = serve_tcp_conn(engine, stream, peer).await {
						tracing::trace!(error = %e, "TCP connection closed");
					}
				});
			}
			Err(e) => {
				tracing::warn!(error = %e, "TCP accept error");
				tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
			}
		}
	}
}

/// answers queries one after another until the client is done or stalls.
async fn serve_tcp_conn(
	engine: Arc<Engine>,
	mut stream: TcpStream,
	peer: SocketAddr,
) -> io::Result<()> {
	stream.set_nodelay(true)?;
	loop {
		let len = tokio::time::timeout(TCP_IDLE, stream.read_u16()).await??;
		let mut query = vec![0; usize::from(len)];
		tokio::time::timeout(TCP_IO, stream.read_exact(&mut query)).await??;

		let reply = engine.handle(&query, peer.ip(), ReplyTransport::Tcp).await;
		let Some(reply) = reply else {
			return Ok(());
		};
		let len = u16::try_from(reply.len()).map_err(io::Error::other)?;
		let framed = [&len.to_be_bytes(), reply.as_slice()].concat();
		tokio::time::timeout(TCP_IO, stream.write_all(&framed)).await??;
	}
}

#[cfg(test)]
mod tests {
	use bulwark_wire::consts::{RCODE_NXDOMAIN, TYPE_A};
	use bulwark_wire::message::Message;
	use bulwark_wire::query::QueryKey;
	use tokio::net::UdpSocket;

	use super::{serve_udp, thread, Duration, Handle, MAX_UDP_INFLIGHT};
	use crate::tests::make_engine;

	#[tokio::test]
	async fn stuck_upstreams_do_not_hold_up_other_queries() {
		let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let engine = make_engine("||blocked.test^", silent.local_addr().unwrap()).await;
		let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
		let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		client.connect(server.local_addr().unwrap()).await.unwrap();
		let runtime = Handle::current();
		thread::spawn(move || serve_udp(&engine, server, &runtime));

		let query = |name: &str| QueryKey::for_name(name, TYPE_A).unwrap().to_query();
		for i in 0..MAX_UDP_INFLIGHT + 100 {
			client
				.send(&query(&format!("stuck{i}.test")))
				.await
				.unwrap();
			if i % 64 == 0 {
				tokio::time::sleep(Duration::from_millis(1)).await; // the socket's buffer is limited.
			}
		}
		client.send(&query("blocked.test")).await.unwrap();
		let mut buf = [0; 512];
		let receiving = tokio::time::timeout(Duration::from_millis(300), client.recv(&mut buf));
		let len = receiving.await.expect("answered in time").unwrap();
		let reply = Message::parse(&buf[..len]).unwrap();
		assert_eq!(reply.rcode(), RCODE_NXDOMAIN);
	}
}
