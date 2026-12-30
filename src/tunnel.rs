use std::{
	collections::{hash_map::RandomState, HashMap},
	hash::BuildHasher,
	io,
	net::SocketAddr,
	sync::{
		atomic::{AtomicU64, Ordering},
		Arc, RwLock,
	},
	time::Duration,
};

use futures_util::{future::join_all, SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener, UdpSocket};
use tokio::{
	io::copy_bidirectional,
	sync::{mpsc, Mutex},
	task::JoinSet,
	time::timeout,
};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tun_rs::AsyncDevice;
use wisp_mux::{ClientMux, StreamType, WispError};

use crate::{util::WispConnection, Result, WhisperEvent};

struct FastRng(AtomicU64);

impl FastRng {
	fn new() -> Self {
		let seed = RandomState::new().hash_one(0u64);
		Self(AtomicU64::new(seed))
	}

	fn next_u64(&self) -> u64 {
		let mut z = self.0.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
		z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
		z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
		z ^ (z >> 31)
	}

	fn index(&self, len: usize) -> usize {
		debug_assert!(len > 0);
		if len == 1 {
			return 0;
		}
		let bound = len as u64;
		let threshold = bound.wrapping_neg() % bound;
		loop {
			let value = self.next_u64();
			if value >= threshold {
				return (value % bound) as usize;
			}
		}
	}
}

type PooledMux = (usize, Arc<ClientMux>);
type DriverResult = (usize, std::result::Result<(), WispError>);

#[derive(Clone)]
pub(crate) struct MuxPool {
	connections: Arc<RwLock<Vec<PooledMux>>>,
	rng: Arc<FastRng>,
}

impl MuxPool {
	pub(crate) fn new(connections: Vec<PooledMux>) -> Self {
		Self {
			connections: Arc::new(RwLock::new(connections)),
			rng: Arc::new(FastRng::new()),
		}
	}

	pub(crate) fn pick(&self) -> Option<Arc<ClientMux>> {
		let guard = self
			.connections
			.read()
			.unwrap_or_else(|err| err.into_inner());
		if guard.is_empty() {
			return None;
		}
		let idx = self.rng.index(guard.len());
		Some(guard[idx].1.clone())
	}

	pub(crate) fn remove(&self, id: usize) -> usize {
		let mut guard = self
			.connections
			.write()
			.unwrap_or_else(|err| err.into_inner());
		guard.retain(|(conn_id, _)| *conn_id != id);
		guard.len()
	}

	pub(crate) fn all(&self) -> Vec<Arc<ClientMux>> {
		self.connections
			.read()
			.unwrap_or_else(|err| err.into_inner())
			.iter()
			.map(|(_, mux)| mux.clone())
			.collect()
	}
}

pub async fn start_whisper(
	connections: Vec<WispConnection>,
	tun: &AsyncDevice,
	mtu: u16,
	mut stop: mpsc::UnboundedReceiver<WhisperEvent>,
) -> Result<()> {
	if connections.is_empty() {
		return Err(io::Error::new(
			io::ErrorKind::InvalidInput,
			"At least one Wisp connection is required",
		)
		.into());
	}
	let (stack, runner, udp, tcp) = StackBuilder::default()
		.enable_tcp(true)
		.enable_udp(true)
		.mtu(mtu.into())
		.build()?;
	let (mut stack_tx, mut stack_rx) = stack.split();
	let tcp = tcp.expect("TCP enabled");
	let udp = udp.expect("UDP enabled");
	let runner = runner.expect("TCP runner enabled");
	let (pool, mut drivers) = split_connections(connections);
	let from_tun = async {
		let mut packet = vec![0; usize::from(mtu)];
		loop {
			let size = tun.recv(&mut packet).await?;
			if size == 0 {
				return Err(io::Error::new(
					io::ErrorKind::UnexpectedEof,
					"TUN read closed",
				));
			}
			if let Err(err) = stack_tx.send(packet[..size].to_vec()).await {
				if err.kind() != io::ErrorKind::InvalidInput {
					return Err(err);
				}
				log::debug!("Dropped malformed IP packet: {err}");
			}
		}
	};
	let to_tun = async {
		while let Some(packet) = stack_rx.next().await {
			let packet = packet?;
			if tun.send(&packet).await? != packet.len() {
				return Err(io::Error::new(
					io::ErrorKind::WriteZero,
					"Short TUN packet write",
				));
			}
		}
		Ok(())
	};

	let requested_stop = tokio::select! {
		biased;
		_ = stop.recv() => true,
		result = drive_connections(&mut drivers, &pool) => { result?; false },
		result = from_tun => { result?; false },
		result = to_tun => { result?; false },
		result = runner => { result?; false },
		() = forward_tcp(tcp, &pool) => false,
		() = forward_udp(udp, &pool) => false,
	};
	if requested_stop {
		// Drive the WebSocket closes without letting an unresponsive peer delay cleanup.
		let active = pool.all();
		let _ = timeout(Duration::from_secs(1), async {
			let close_all = join_all(active.iter().map(|mux| mux.close()));
			let drain_drivers = async { while drivers.join_next().await.is_some() {} };
			tokio::join!(close_all, drain_drivers);
		})
		.await;
		return Ok(());
	}
	Err(io::Error::new(io::ErrorKind::UnexpectedEof, "The Wisp tunnel closed").into())
}

fn split_connections(connections: Vec<WispConnection>) -> (MuxPool, JoinSet<DriverResult>) {
	let mut muxes = Vec::with_capacity(connections.len());
	let mut drivers = JoinSet::new();
	for (id, connection) in connections.into_iter().enumerate() {
		muxes.push((id, Arc::new(connection.mux)));
		let driver = connection.driver;
		drivers.spawn(async move { (id, driver.await) });
	}
	(MuxPool::new(muxes), drivers)
}

async fn drive_connections(
	drivers: &mut JoinSet<DriverResult>,
	pool: &MuxPool,
) -> std::result::Result<(), WispError> {
	let mut last_error = None;
	while let Some(result) = drivers.join_next().await {
		match result {
			Ok((id, outcome)) => {
				let remaining = pool.remove(id);
				match outcome {
					Ok(()) => {
						if remaining > 0 {
							log::warn!("Wisp connection closed ({remaining} remaining)");
						}
					}
					Err(err) => {
						if remaining > 0 {
							log::warn!("Wisp connection failed ({remaining} remaining): {err}");
						}
						last_error = Some(err);
					}
				}
			}
			Err(err) => {
				log::error!("Wisp connection task failed: {err}");
			}
		}
	}
	match last_error {
		Some(err) => Err(err),
		None => Ok(()),
	}
}

async fn forward_tcp(mut listener: TcpListener, pool: &MuxPool) {
	let mut tasks = JoinSet::new();
	loop {
		tokio::select! {
			result = tasks.join_next(), if !tasks.is_empty() => {
				if let Some(Err(err)) = result {
					log::error!("TCP forwarding task failed: {err}");
				}
			}
			stream = listener.next() => {
				let Some((mut local, _, dest)) = stream else { return };
				let Some(mux) = pool.pick() else { return };
				tasks.spawn(async move {
					let result: Result<()> = async {
						let mut remote = mux.client_new_stream(StreamType::Tcp, dest.ip().to_string(), dest.port())
							.await?.into_io().into_asyncrw().compat();
						copy_bidirectional(&mut local, &mut remote).await?;
						Ok(())
					}.await;
					if let Err(err) = result {
						log::debug!("TCP forwarding to {dest} ended: {err}");
					}
				});
			}
		}
	}
}

async fn forward_udp(socket: UdpSocket, pool: &MuxPool) {
	let (mut read, write) = socket.split();
	let write = Arc::new(Mutex::new(write));
	let mut tasks = JoinSet::new();
	let mut flows = HashMap::<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>>::new();

	loop {
		tokio::select! {
			result = tasks.join_next(), if !tasks.is_empty() => {
				match result {
					Some(Ok(key)) => { flows.remove(&key); }
					Some(Err(err)) => log::error!("UDP forwarding task failed: {err}"),
					_ => ()
				}
			}
			packet = read.next() => {
				// The netstack can return None for an invalid UDP header. Its input
				// channel stays open as long as the stack in start_whisper is alive.
				let Some((packet, src, dest)) = packet else { continue };
				let key = (src, dest);
				if let Some(sender) = flows.get(&key) {
					let _ = sender.try_send(packet);
					continue;
				}
				let Some(mux) = pool.pick() else { return };
				// wisp-mux 5.1 gates the named UDP variant on a v2 extension. In v1 UDP
				// is mandatory: use its standard CONNECT type (0x02) without extension negotiation.
				let stream_type = if mux.downgraded {
					StreamType::Unknown(u8::from(StreamType::Udp))
				} else {
					StreamType::Udp
				};
				let (sender, mut packets) = mpsc::channel(64);
				if sender.try_send(packet).is_err() {
					continue;
				}
				flows.insert(key, sender);
				let write = write.clone();
				tasks.spawn(async move {
					let idle = Duration::from_secs(30);
					let result: Result<()> = async {
						let stream = timeout(idle, mux.client_new_stream(stream_type, dest.ip().to_string(), dest.port())).await??;
						let deadline = tokio::time::sleep(idle);
						tokio::pin!(deadline);
						loop {
							tokio::select! {
								_ = &mut deadline => break,
								packet = packets.recv() => {
									let Some(packet) = packet else { break };
									timeout(idle, stream.write(packet)).await??;
								}
								packet = stream.read() => {
									let Some(packet) = packet else { break };
									write.lock().await.send((packet.to_vec(), dest, src)).await?;
								}
							}
							deadline.as_mut().reset(tokio::time::Instant::now() + idle);
						}
						Ok(())
					}.await;
					if let Err(err) = result {
						log::debug!("UDP forwarding to {dest} ended: {err}");
					}
					key
				});
			}
		}
	}
}

#[cfg(test)]
mod tests;
