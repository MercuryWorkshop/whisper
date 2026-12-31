use std::{
	future::Future,
	io,
	net::SocketAddr,
	pin::Pin,
	sync::{
		atomic::{AtomicU64, Ordering},
		Arc,
	},
	time::{Duration, Instant},
};

use fastwebsockets::{handshake, FragmentCollectorRead};
use http_body_util::Empty;
use hyper::{
	body::Bytes,
	header::{CONNECTION, HOST, UPGRADE},
	Request,
};
use hyper_util::rt::TokioExecutor;
use tokio::{
	io::AsyncWrite,
	net::TcpStream,
	sync::{Mutex, Notify},
	time::{sleep, timeout},
};
#[cfg(feature = "native-tls")]
use tokio_native_tls::{native_tls, TlsConnector};
#[cfg(all(feature = "rustls", not(feature = "native-tls")))]
use tokio_rustls::{
	rustls::{crypto::aws_lc_rs, pki_types::ServerName, ClientConfig, RootCertStore},
	TlsConnector,
};
#[cfg(any(feature = "native-tls", feature = "rustls"))]
use tokio_util::either::Either;
use wisp_mux::{
	extensions::udp::UdpProtocolExtensionBuilder,
	ws::{
		Frame as WispFrame, LockedWebSocketWrite, OpCode as WispOpCode,
		WebSocketRead as WispWebSocketRead, WebSocketWrite as WispWebSocketWrite,
	},
	ClientMux, WispError,
};

use crate::{Result, WispServer};

pub const DEFAULT_WS_PING_INTERVAL: Duration = Duration::from_secs(25);
pub const DEFAULT_WS_PING_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy)]
pub struct WispOptions {
	pub v2: bool,
	pub tcp_nodelay: bool,
	pub ws_ping_interval: Option<Duration>,
	pub ws_ping_timeout: Duration,
}

impl Default for WispOptions {
	fn default() -> Self {
		Self {
			v2: false,
			tcp_nodelay: true,
			ws_ping_interval: Some(DEFAULT_WS_PING_INTERVAL),
			ws_ping_timeout: DEFAULT_WS_PING_TIMEOUT,
		}
	}
}

struct RxActivity {
	started_at: Instant,
	count: AtomicU64,
	last_rx_ms: AtomicU64,
	notify: Notify,
}

impl RxActivity {
	fn new() -> Self {
		Self {
			started_at: Instant::now(),
			count: AtomicU64::new(0),
			last_rx_ms: AtomicU64::new(0),
			notify: Notify::new(),
		}
	}

	fn now_ms(&self) -> u64 {
		self.started_at
			.elapsed()
			.as_millis()
			.try_into()
			.unwrap_or(u64::MAX)
	}

	fn record(&self) {
		self.last_rx_ms.store(self.now_ms(), Ordering::Release);
		self.count.fetch_add(1, Ordering::Release);
		self.notify.notify_waiters();
	}

	fn idle_duration(&self) -> Duration {
		let now = self.now_ms();
		let last = self.last_rx_ms.load(Ordering::Acquire);
		Duration::from_millis(now.saturating_sub(last))
	}
}

struct PingAwareRead<R> {
	inner: R,
	activity: Arc<RxActivity>,
}

impl<R: WispWebSocketRead + Send> WispWebSocketRead for PingAwareRead<R> {
	fn wisp_read_frame<'life0, 'life1, 'async_trait>(
		&'life0 mut self,
		tx: &'life1 LockedWebSocketWrite,
	) -> Pin<
		Box<
			dyn Future<Output = std::result::Result<WispFrame<'static>, WispError>>
				+ Send
				+ 'async_trait,
		>,
	>
	where
		'life0: 'async_trait,
		'life1: 'async_trait,
		Self: 'async_trait,
	{
		Box::pin(async move {
			loop {
				let frame = self.inner.wisp_read_frame(tx).await?;
				self.activity.record();
				if frame.opcode == WispOpCode::Pong {
					continue;
				}
				return Ok(frame);
			}
		})
	}
}

struct SharedWebSocketWrite<W>(Arc<Mutex<W>>);

impl<W> Clone for SharedWebSocketWrite<W> {
	fn clone(&self) -> Self {
		Self(self.0.clone())
	}
}

impl<S: AsyncWrite + Unpin + Send + 'static>
	SharedWebSocketWrite<fastwebsockets::WebSocketWrite<S>>
{
	async fn send_ping(&self) -> std::result::Result<(), WispError> {
		let mut guard = self.0.lock().await;
		guard
			.write_frame(fastwebsockets::Frame::new(
				true,
				fastwebsockets::OpCode::Ping,
				None,
				fastwebsockets::Payload::Borrowed(&[]),
			))
			.await
			.map_err(Into::into)
	}
}

impl<S: AsyncWrite + Unpin + Send + 'static> WispWebSocketWrite
	for SharedWebSocketWrite<fastwebsockets::WebSocketWrite<S>>
{
	fn wisp_write_frame<'life0, 'life1, 'async_trait>(
		&'life0 mut self,
		frame: WispFrame<'life1>,
	) -> Pin<Box<dyn Future<Output = std::result::Result<(), WispError>> + Send + 'async_trait>>
	where
		'life0: 'async_trait,
		'life1: 'async_trait,
		Self: 'async_trait,
	{
		Box::pin(async move {
			let mut guard = self.0.lock().await;
			WispWebSocketWrite::wisp_write_frame(&mut *guard, frame).await
		})
	}

	fn wisp_close<'life0, 'async_trait>(
		&'life0 mut self,
	) -> Pin<Box<dyn Future<Output = std::result::Result<(), WispError>> + Send + 'async_trait>>
	where
		'life0: 'async_trait,
		Self: 'async_trait,
	{
		Box::pin(async move {
			let mut guard = self.0.lock().await;
			WispWebSocketWrite::wisp_close(&mut *guard).await
		})
	}
}

async fn run_ws_pings<S: AsyncWrite + Unpin + Send + 'static>(
	writer: SharedWebSocketWrite<fastwebsockets::WebSocketWrite<S>>,
	activity: Arc<RxActivity>,
	interval: Duration,
	ping_timeout: Duration,
) -> WispError {
	loop {
		// Wait until no frame has been received for `interval` so keepalive pings
		// do not contend with active upload/download traffic for the write lock.
		loop {
			let idle = activity.idle_duration();
			if idle >= interval {
				break;
			}
			sleep(interval.saturating_sub(idle)).await;
		}
		let notified = activity.notify.notified();
		tokio::pin!(notified);
		notified.as_mut().enable();
		let rx_before = activity.count.load(Ordering::Acquire);
		match timeout(ping_timeout, writer.send_ping()).await {
			Ok(Ok(())) => {}
			Ok(Err(err)) => return err,
			Err(_) => {
				return WispError::WsImplError(
					io::Error::new(io::ErrorKind::TimedOut, "WebSocket ping write timed out")
						.into(),
				);
			}
		}
		if activity.count.load(Ordering::Acquire) == rx_before
			&& timeout(ping_timeout, notified).await.is_err()
		{
			return WispError::WsImplError(
				io::Error::new(
					io::ErrorKind::TimedOut,
					"WebSocket keepalive ping timed out",
				)
				.into(),
			);
		}
	}
}

pub struct WispConnection {
	pub peer_addr: SocketAddr,
	pub(crate) mux: ClientMux,
	pub(crate) driver: Pin<Box<dyn Future<Output = std::result::Result<(), WispError>> + Send>>,
}

pub async fn connect_to_wisp(opts: &WispServer, v2: bool) -> Result<WispConnection> {
	connect_to_wisp_with_options(
		opts,
		WispOptions {
			v2,
			..WispOptions::default()
		},
	)
	.await
}

pub async fn connect_to_wisp_with_options(
	opts: &WispServer,
	wisp: WispOptions,
) -> Result<WispConnection> {
	let tls = opts.uses_tls()?;
	let authority = opts.url.authority().expect("validated Wisp authority");
	let host = authority
		.host()
		.trim_start_matches('[')
		.trim_end_matches(']');
	let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });

	// Overriding the TCP destination does not change the hostname used for TLS.
	let socket = if let Some(ip) = opts.connect_ip {
		TcpStream::connect((ip, port)).await?
	} else {
		TcpStream::connect((host, port)).await?
	};
	socket.set_nodelay(wisp.tcp_nodelay)?;
	let peer_addr = socket.peer_addr()?;

	#[cfg(any(feature = "native-tls", feature = "rustls"))]
	let socket = if tls {
		#[cfg(feature = "native-tls")]
		let tls_stream = TlsConnector::from(native_tls::TlsConnector::new()?)
			.connect(host, socket)
			.await?;
		#[cfg(all(feature = "rustls", not(feature = "native-tls")))]
		let tls_stream = {
			let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
			let config = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
				.with_safe_default_protocol_versions()?
				.with_root_certificates(roots)
				.with_no_client_auth();
			TlsConnector::from(std::sync::Arc::new(config))
				.connect(ServerName::try_from(host.to_owned())?, socket)
				.await?
		};
		Either::Left(tls_stream)
	} else {
		Either::Right(socket)
	};

	let req = Request::builder()
		.method("GET")
		.uri(opts.url.path_and_query().map_or("/", |path| path.as_str()))
		.header(HOST, opts.http_host.as_ref().unwrap_or(authority).as_str())
		.header(UPGRADE, "websocket")
		.header(CONNECTION, "Upgrade")
		.header("Sec-WebSocket-Key", handshake::generate_key())
		.header("Sec-WebSocket-Version", "13")
		.body(Empty::<Bytes>::new())?;
	let (ws, _) = handshake::client(&TokioExecutor::new(), req, socket).await?;
	let (rx, tx) = ws.split(tokio::io::split);
	let activity = Arc::new(RxActivity::new());
	let read = PingAwareRead {
		inner: FragmentCollectorRead::new(rx),
		activity: activity.clone(),
	};
	let write = SharedWebSocketWrite(Arc::new(Mutex::new(tx)));
	let ping_writer = write.clone();
	let ext: [_; 1] = [Box::new(UdpProtocolExtensionBuilder) as _];
	let response = ClientMux::create(read, write, wisp.v2.then_some(&ext[..])).await?;
	let (mux, driver) = if wisp.v2 {
		response.with_udp_extension_required().await?
	} else {
		response.with_no_required_extensions()
	};
	let driver: Pin<Box<dyn Future<Output = std::result::Result<(), WispError>> + Send>> =
		if let Some(interval) = wisp.ws_ping_interval {
			let ping_timeout = wisp.ws_ping_timeout;
			Box::pin(async move {
				tokio::select! {
					result = driver => result,
					err = run_ws_pings(ping_writer, activity, interval, ping_timeout) => Err(err),
				}
			})
		} else {
			Box::pin(driver)
		};
	Ok(WispConnection {
		peer_addr,
		mux,
		driver,
	})
}

pub async fn connect_to_wisp_pool(
	opts: &WispServer,
	v2: bool,
	count: usize,
) -> Result<Vec<WispConnection>> {
	connect_to_wisp_pool_with_options(
		opts,
		WispOptions {
			v2,
			..WispOptions::default()
		},
		count,
	)
	.await
}

pub async fn connect_to_wisp_pool_with_options(
	opts: &WispServer,
	wisp: WispOptions,
	count: usize,
) -> Result<Vec<WispConnection>> {
	if count == 0 {
		return Err(io::Error::new(
			io::ErrorKind::InvalidInput,
			"Connection count must be at least 1",
		)
		.into());
	}
	opts.uses_tls()?;
	if count == 1 {
		return Ok(vec![connect_to_wisp_with_options(opts, wisp).await?]);
	}
	if opts.connect_ip.is_some() {
		return futures_util::future::try_join_all(
			(0..count).map(|_| connect_to_wisp_with_options(opts, wisp)),
		)
		.await;
	}
	// Establish one connection first so DNS resolution and IPv4/IPv6 selection
	// happen once and every pooled connection reaches the same peer IP.
	let first = connect_to_wisp_with_options(opts, wisp).await?;
	let pinned = WispServer {
		url: opts.url.clone(),
		connect_ip: Some(first.peer_addr.ip()),
		http_host: opts.http_host.clone(),
	};
	let mut connections = Vec::with_capacity(count);
	connections.push(first);
	connections.extend(
		futures_util::future::try_join_all(
			(1..count).map(|_| connect_to_wisp_with_options(&pinned, wisp)),
		)
		.await?,
	);
	Ok(connections)
}
