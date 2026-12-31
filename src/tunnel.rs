use std::{
	collections::{hash_map::RandomState, HashMap},
	future::Future,
	hash::BuildHasher,
	io,
	net::SocketAddr,
	pin::Pin,
	sync::{
		atomic::{AtomicU64, Ordering},
		Arc, RwLock,
	},
	time::{Duration, Instant},
};

use futures_util::{future::join_all, SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener, UdpSocket};
use tokio::{
	io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
	sync::{mpsc, Mutex},
	task::JoinSet,
	time::{sleep, timeout},
};
use tun_rs::AsyncDevice;
use wisp_mux::{ClientMux, CloseReason, MuxStream, StreamType, WispError};

use crate::{util::WispConnection, Result, WhisperEvent};

// Asymmetric TCP buffers: large download window to prevent backpressuring wisp-mux,
// tighter upload window and chunk size so local TCP backpressure avoids satellite uplink bloat.
const TCP_SEND_BUFFER_SIZE: u32 = 1024 * 1024;
const TCP_RECV_BUFFER_SIZE: u32 = 128 * 1024;
const TCP_UPLOAD_CHUNK_SIZE: usize = 16 * 1024;
const STACK_CHANNEL_CAPACITY: usize = 4096;
const TCP_CHANNEL_CAPACITY: usize = 2048;
const UDP_CHANNEL_CAPACITY: usize = 1024;

pub const DEFAULT_RECONNECT_INITIAL_DELAY: Duration = Duration::from_millis(500);
pub const DEFAULT_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);
pub(crate) const RECONNECT_HEALTHY_DURATION: Duration = Duration::from_secs(10);
const RECONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);

pub type BoxedConnectFuture = Pin<Box<dyn Future<Output = Result<WispConnection>> + Send>>;
pub type Reconnector = Arc<dyn Fn() -> BoxedConnectFuture + Send + Sync>;
pub type PoolChangeCallback = Arc<dyn Fn(usize, usize) + Send + Sync>;

#[derive(Clone)]
pub struct ReconnectConfig {
	pub connect: Reconnector,
	pub initial_delay: Duration,
	pub max_delay: Duration,
	/// Number of consecutive failed reconnect attempts while zero connections are active
	/// before returning an error so the caller can perform a full reconnect. `0` retries forever.
	pub max_empty_failures: usize,
	pub on_pool_change: Option<PoolChangeCallback>,
}

impl ReconnectConfig {
	pub fn new(connect: Reconnector) -> Self {
		Self {
			connect,
			initial_delay: DEFAULT_RECONNECT_INITIAL_DELAY,
			max_delay: DEFAULT_RECONNECT_MAX_DELAY,
			max_empty_failures: 3,
			on_pool_change: None,
		}
	}
}

pub(crate) fn backoff_delay(initial: Duration, max: Duration, attempt: u32) -> Duration {
	let shift = attempt.min(16);
	let multiplier = 1u32 << shift;
	initial.saturating_mul(multiplier).min(max)
}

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
type ReconnectResult = (usize, u32, Result<WispConnection>);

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

	pub(crate) fn insert(&self, id: usize, mux: Arc<ClientMux>) -> usize {
		let mut guard = self
			.connections
			.write()
			.unwrap_or_else(|err| err.into_inner());
		guard.retain(|(conn_id, _)| *conn_id != id);
		guard.push((id, mux));
		guard.len()
	}

	pub(crate) fn remove(&self, id: usize) -> usize {
		let mut guard = self
			.connections
			.write()
			.unwrap_or_else(|err| err.into_inner());
		guard.retain(|(conn_id, _)| *conn_id != id);
		guard.len()
	}

	pub(crate) fn len(&self) -> usize {
		self.connections
			.read()
			.unwrap_or_else(|err| err.into_inner())
			.len()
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
	start_whisper_with_reconnect(connections, tun, mtu, &mut stop, None).await
}

pub async fn start_whisper_with_reconnect(
	connections: Vec<WispConnection>,
	tun: &AsyncDevice,
	mtu: u16,
	stop: &mut mpsc::UnboundedReceiver<WhisperEvent>,
	reconnect: Option<ReconnectConfig>,
) -> Result<()> {
	if connections.is_empty() {
		return Err(io::Error::new(
			io::ErrorKind::InvalidInput,
			"At least one Wisp connection is required",
		)
		.into());
	}
	let target = connections.len();
	let allow_empty = reconnect.is_some();
	let (stack, runner, udp, tcp) = StackBuilder::default()
		.enable_tcp(true)
		.enable_udp(true)
		.mtu(mtu.into())
		.stack_buffer_size(STACK_CHANNEL_CAPACITY)
		.tcp_buffer_size(TCP_CHANNEL_CAPACITY)
		.udp_buffer_size(UDP_CHANNEL_CAPACITY)
		.tcp_recv_buffer_size(TCP_RECV_BUFFER_SIZE)
		.tcp_send_buffer_size(TCP_SEND_BUFFER_SIZE)
		.build()?;
	let (mut stack_tx, mut stack_rx) = stack.split();
	let tcp = tcp.expect("TCP enabled");
	let udp = udp.expect("UDP enabled");
	let runner = runner.expect("TCP runner enabled");
	let (pool, mut drivers) = split_connections(connections);
	let mut reconnects = JoinSet::new();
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

	let outcome: Result<bool> = tokio::select! {
		biased;
		_ = stop.recv() => Ok(true),
		result = drive_connections(&mut drivers, &mut reconnects, &pool, target, reconnect.as_ref()) => result.map(|()| false),
		result = from_tun => result.map(|()| false).map_err(Into::into),
		result = to_tun => result.map(|()| false).map_err(Into::into),
		result = runner => result.map(|()| false).map_err(Into::into),
		() = forward_tcp(tcp, &pool, allow_empty) => Ok(false),
		() = forward_udp(udp, &pool, allow_empty) => Ok(false),
	};
	reconnects.abort_all();
	if matches!(outcome, Ok(true)) {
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
	outcome?;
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

fn spawn_reconnect(
	reconnects: &mut JoinSet<ReconnectResult>,
	cfg: &ReconnectConfig,
	id: usize,
	streak: u32,
) {
	let delay = backoff_delay(cfg.initial_delay, cfg.max_delay, streak);
	let connect = cfg.connect.clone();
	reconnects.spawn(async move {
		if !delay.is_zero() {
			sleep(delay).await;
		}
		let result = match timeout(RECONNECT_ATTEMPT_TIMEOUT, connect()).await {
			Ok(result) => result,
			Err(_) => Err(io::Error::new(
				io::ErrorKind::TimedOut,
				"Timed out reconnecting to the Wisp server",
			)
			.into()),
		};
		(id, streak, result)
	});
}

async fn drive_connections(
	drivers: &mut JoinSet<DriverResult>,
	reconnects: &mut JoinSet<ReconnectResult>,
	pool: &MuxPool,
	target: usize,
	reconnect: Option<&ReconnectConfig>,
) -> Result<()> {
	let mut last_error: Option<Box<dyn std::error::Error + Send + Sync>> = None;
	let mut empty_failures = 0usize;
	let now = Instant::now();
	let mut slot_opened_at = vec![now; target];
	let mut slot_streak = vec![0u32; target];

	loop {
		if drivers.is_empty() && reconnects.is_empty() {
			return match last_error {
				Some(err) => Err(err),
				None => Ok(()),
			};
		}
		tokio::select! {
			Some(result) = drivers.join_next(), if !drivers.is_empty() => {
				match result {
					Ok((id, outcome)) => {
						let remaining = pool.remove(id);
						match outcome {
							Ok(()) => {
								if remaining > 0 || reconnect.is_some() {
									log::warn!("Wisp connection closed ({remaining}/{target} active)");
								}
							}
							Err(err) => {
								if remaining > 0 || reconnect.is_some() {
									log::warn!("Wisp connection failed ({remaining}/{target} active): {err}");
								}
								last_error = Some(err.into());
							}
						}
						if let Some(cfg) = reconnect {
							if let Some(cb) = &cfg.on_pool_change {
								cb(remaining, target);
							}
							let streak = if slot_opened_at[id].elapsed() >= RECONNECT_HEALTHY_DURATION {
								0
							} else {
								slot_streak[id]
							};
							slot_streak[id] = streak;
							spawn_reconnect(reconnects, cfg, id, streak);
						}
					}
					Err(err) => {
						log::error!("Wisp connection task failed: {err}");
					}
				}
			}
			Some(result) = reconnects.join_next(), if !reconnects.is_empty() => {
				let Some(cfg) = reconnect else { continue };
				match result {
					Ok((id, streak, Ok(conn))) => {
						let active = pool.insert(id, Arc::new(conn.mux));
						empty_failures = 0;
						slot_opened_at[id] = Instant::now();
						slot_streak[id] = streak.saturating_add(1);
						let driver = conn.driver;
						drivers.spawn(async move { (id, driver.await) });
						log::info!("Wisp connection restored ({active}/{target} active)");
						if let Some(cb) = &cfg.on_pool_change {
							cb(active, target);
						}
					}
					Ok((id, streak, Err(err))) => {
						let active = pool.len();
						log::warn!("Wisp reconnect failed ({active}/{target} active): {err}");
						last_error = Some(err);
						if active == 0 {
							empty_failures += 1;
							if cfg.max_empty_failures > 0 && empty_failures >= cfg.max_empty_failures {
								return Err(last_error.take().unwrap());
							}
						}
						let next_streak = streak.saturating_add(1);
						slot_streak[id] = next_streak;
						spawn_reconnect(reconnects, cfg, id, next_streak);
					}
					Err(err) => {
						log::error!("Wisp reconnect task failed: {err}");
					}
				}
			}
		}
	}
}

fn is_abnormal_close_reason(reason: CloseReason) -> bool {
	!matches!(reason, CloseReason::Voluntary | CloseReason::Unknown)
}

fn log_stream_end(proto: &str, dest: SocketAddr, reason: Option<CloseReason>, result: Result<()>) {
	match (result, reason) {
		(Ok(()), Some(reason)) if is_abnormal_close_reason(reason) => {
			log::warn!("Wisp {proto} stream to {dest} closed: {reason}");
		}
		(Err(err), Some(reason)) => {
			log::warn!("Wisp {proto} stream to {dest} ended ({reason}): {err}");
		}
		(Err(err), None) => {
			log::warn!("Wisp {proto} stream to {dest} ended: {err}");
		}
		(Ok(()), Some(reason)) => {
			log::debug!("Wisp {proto} stream to {dest} closed: {reason}");
		}
		(Ok(()), None) => {}
	}
}

async fn relay_tcp_stream<S>(local: S, remote: MuxStream) -> Result<()>
where
	S: AsyncRead + AsyncWrite + Unpin,
{
	let (mut local_read, mut local_write) = tokio::io::split(local);
	let (remote_read, remote_write) = remote.into_split();

	let upload = async {
		let mut buf = vec![0u8; TCP_UPLOAD_CHUNK_SIZE];
		loop {
			let n = local_read.read(&mut buf).await?;
			if n == 0 {
				// Local side half-closed (SHUT_WR). Wisp has no half-close, so keep
				// `remote_write` alive until the remote side finishes sending data.
				return Result::Ok(());
			}
			remote_write.write(&buf[..n]).await?;
		}
	};
	let download = async {
		while let Some(bytes) = remote_read.read().await {
			local_write.write_all(&bytes).await?;
		}
		let _ = local_write.shutdown().await;
		Result::Ok(())
	};

	tokio::pin!(upload);
	tokio::pin!(download);
	let mut upload_done = false;
	loop {
		tokio::select! {
			result = &mut upload, if !upload_done => {
				result?;
				upload_done = true;
			}
			result = &mut download => {
				return result;
			}
		}
	}
}

async fn forward_tcp(mut listener: TcpListener, pool: &MuxPool, allow_empty: bool) {
	let mut tasks = JoinSet::new();
	loop {
		tokio::select! {
			result = tasks.join_next(), if !tasks.is_empty() => {
				if let Some(Err(err)) = result {
					log::error!("TCP forwarding task failed: {err}");
				}
			}
			stream = listener.next() => {
				let Some((local, _, dest)) = stream else { return };
				let Some(mux) = pool.pick() else {
					if allow_empty {
						log::debug!("Dropped TCP stream to {dest}: no active Wisp connections");
						continue;
					}
					return;
				};
				tasks.spawn(async move {
					let stream = match mux
						.client_new_stream(StreamType::Tcp, dest.ip().to_string(), dest.port())
						.await
					{
						Ok(stream) => stream,
						Err(err) => {
							log::warn!("Could not open Wisp TCP stream to {dest}: {err}");
							return;
						}
					};
					let closer = stream.get_close_handle();
					let result = relay_tcp_stream(local, stream).await;
					log_stream_end("TCP", dest, closer.get_close_reason(), result);
				});
			}
		}
	}
}

async fn forward_udp(socket: UdpSocket, pool: &MuxPool, allow_empty: bool) {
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
				let Some(mux) = pool.pick() else {
					if allow_empty {
						log::debug!("Dropped UDP datagram to {dest}: no active Wisp connections");
						continue;
					}
					return;
				};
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
					let stream = match timeout(
						idle,
						mux.client_new_stream(stream_type, dest.ip().to_string(), dest.port()),
					)
					.await
					{
						Ok(Ok(stream)) => stream,
						Ok(Err(err)) => {
							log::warn!("Could not open Wisp UDP stream to {dest}: {err}");
							return key;
						}
						Err(_) => {
							log::warn!("Timed out opening Wisp UDP stream to {dest}");
							return key;
						}
					};
					let closer = stream.get_close_handle();
					let result: Result<()> = async {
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
					}
					.await;
					log_stream_end("UDP", dest, closer.get_close_reason(), result);
					key
				});
			}
		}
	}
}

#[cfg(test)]
mod tests;
