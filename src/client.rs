use std::{
	io,
	net::{IpAddr, Ipv4Addr, SocketAddr},
	sync::{Arc, Mutex as StdMutex},
	time::{Duration, Instant},
};

use clap::{Args, Parser};
use http::{uri::Authority, Uri};
use log::{info, warn};
#[cfg(not(target_os = "android"))]
use tokio::{
	net::lookup_host,
	process::{Child, Command},
};
use tokio::{
	sync::mpsc::UnboundedReceiver,
	time::{sleep, timeout},
};
#[cfg(not(target_os = "android"))]
use tun_rs::DeviceBuilder;

#[cfg(not(target_os = "android"))]
use crate::util::WispConnection;
use crate::{
	tunnel::{
		backoff_delay, start_whisper_with_reconnect, ReconnectConfig, Reconnector,
		DEFAULT_RECONNECT_INITIAL_DELAY, DEFAULT_RECONNECT_MAX_DELAY, RECONNECT_HEALTHY_DURATION,
	},
	util::{
		connect_to_wisp_pool_with_options, connect_to_wisp_with_options, WispOptions,
		DEFAULT_WS_PING_INTERVAL, DEFAULT_WS_PING_TIMEOUT,
	},
	Result, WhisperEvent,
};

pub const DEFAULT_CONNECTIONS: usize = 5;
pub const DEFAULT_WS_PING_INTERVAL_SECS: u64 = DEFAULT_WS_PING_INTERVAL.as_secs();
const DEFAULT_MTU: u16 = 1500;
const DEFAULT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 10, 2);
const DEFAULT_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
#[cfg(any(windows, target_os = "android"))]
const DEFAULT_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

#[derive(Debug, Clone)]
pub enum ClientStatus {
	Connecting,
	Connected {
		peer: SocketAddr,
		active: usize,
		total: usize,
	},
	Reconnecting {
		error: String,
		delay: Duration,
	},
}

/// Wisp client that exposes the Wisp connection over a TUN device.
#[derive(Debug, Parser)]
#[command(version)]
pub struct Cli {
	#[command(flatten)]
	pub wisp: WispServer,
	#[command(flatten)]
	pub tun: TunOptions,
	/// Reach the Wisp server through cloudflared access (routes must be configured manually).
	#[arg(short, long, conflicts_with_all = ["connect_ip", "http_host"])]
	pub cf: bool,
	/// Use Wisp v2 with the UDP extension.
	#[arg(long)]
	pub wisp_v2: bool,
	/// Number of Wisp connections to load balance across.
	#[arg(long, default_value_t = DEFAULT_CONNECTIONS, value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..))]
	pub connections: usize,
	/// Disable TCP_NODELAY on Wisp connections.
	#[arg(long)]
	pub no_tcp_nodelay: bool,
	/// Disable WebSocket keepalive pings on Wisp connections.
	#[arg(long)]
	pub no_ws_ping: bool,
	/// WebSocket keepalive ping interval in seconds.
	#[arg(long, default_value_t = DEFAULT_WS_PING_INTERVAL_SECS, value_parser = clap::value_parser!(u64).range(1..))]
	pub ws_ping_interval: u64,
}

impl Cli {
	pub(crate) fn wisp_options(&self) -> WispOptions {
		WispOptions {
			v2: self.wisp_v2,
			tcp_nodelay: !self.no_tcp_nodelay,
			ws_ping_interval: (!self.no_ws_ping)
				.then(|| Duration::from_secs(self.ws_ping_interval.max(1))),
			ws_ping_timeout: DEFAULT_WS_PING_TIMEOUT,
		}
	}
}

#[derive(Debug, Args)]
pub struct TunOptions {
	/// TUN device name (an unused utun number is selected on macOS if omitted).
	#[arg(short, long)]
	pub tun: Option<String>,
	/// TUN device MTU in bytes.
	#[arg(short, long, default_value_t = DEFAULT_MTU, value_parser = clap::value_parser!(u16).range(576..))]
	pub mtu: u16,
	/// IPv4 address of the TUN device.
	#[arg(short, long, default_value_t = DEFAULT_IP)]
	pub ip: Ipv4Addr,
	/// IPv4 netmask of the TUN device.
	#[arg(short = 'M', long)]
	#[cfg_attr(windows, arg(default_value_t = DEFAULT_MASK))]
	#[cfg_attr(not(windows), arg(default_value_t = Ipv4Addr::UNSPECIFIED))]
	pub mask: Ipv4Addr,
	/// Point-to-point destination (optional).
	#[arg(short, long)]
	#[cfg_attr(not(windows), arg(default_value = "0.0.0.0"))]
	pub dest: Option<Ipv4Addr>,
	/// Leave Windows IPv4 routing and DNS to the caller.
	#[cfg(windows)]
	#[arg(long)]
	pub no_auto_route: bool,
	/// DNS server to use when automatic routing is enabled.
	#[cfg(any(windows, target_os = "android"))]
	#[arg(long, default_value_t = DEFAULT_DNS)]
	pub dns: Ipv4Addr,
}

impl Default for TunOptions {
	fn default() -> Self {
		Self {
			tun: None,
			mtu: DEFAULT_MTU,
			ip: DEFAULT_IP,
			mask: DEFAULT_MASK,
			dest: None,
			#[cfg(windows)]
			no_auto_route: false,
			#[cfg(any(windows, target_os = "android"))]
			dns: DEFAULT_DNS,
		}
	}
}

#[derive(Debug, Clone, Args)]
pub struct WispServer {
	/// Wisp WebSocket URL, e.g. wss://example.org/wisp/.
	#[arg(short, long)]
	pub url: Uri,
	/// Connect to this IP instead of resolving the URL's hostname.
	#[arg(long)]
	pub connect_ip: Option<IpAddr>,
	/// Optionally override the HTTP Host header on a plain HTTP connection.
	#[arg(long, requires = "connect_ip")]
	pub http_host: Option<Authority>,
}

impl WispServer {
	pub(crate) fn uses_tls(&self) -> io::Result<bool> {
		let tls = match self.url.scheme_str() {
			Some("wss" | "https") => true,
			Some("ws" | "http") => false,
			_ => {
				return Err(invalid_input(
					"Use a ws://, wss://, http://, or https:// Wisp URL",
				))
			}
		};
		if tls && !cfg!(any(feature = "native-tls", feature = "rustls")) {
			return Err(io::Error::new(
				io::ErrorKind::Unsupported,
				"wss:// requires a TLS feature",
			));
		}
		if self
			.url
			.authority()
			.is_none_or(|authority| !valid_authority(authority))
		{
			return Err(invalid_input(
				"The Wisp URL requires a host and optional valid port, without user info",
			));
		}
		if let Some(host) = &self.http_host {
			if self.connect_ip.is_none() {
				return Err(invalid_input("An HTTP Host override requires a connect IP"));
			}
			if tls {
				return Err(invalid_input(
					"A custom HTTP Host requires a plain ws:// or http:// URL",
				));
			}
			if !valid_authority(host) {
				return Err(invalid_input(
					"HTTP Host must be a hostname or IP, optionally with a port",
				));
			}
		}
		Ok(tls)
	}
}

fn valid_authority(authority: &Authority) -> bool {
	let host = authority.host();
	!host.is_empty()
		&& !authority.as_str().contains('@')
		&& (authority.as_str() == host || authority.port_u16().is_some_and(|port| port != 0))
}

fn invalid_input(message: &str) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(not(target_os = "android"))]
enum SessionOutcome {
	Stopped,
	Fatal(Box<dyn std::error::Error + Send + Sync>),
	Retry {
		error: Box<dyn std::error::Error + Send + Sync>,
		established_at: Option<Instant>,
	},
}

#[cfg(not(target_os = "android"))]
fn is_fatal_local_io(err: &io::Error) -> bool {
	matches!(
		err.kind(),
		io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
	)
}

async fn sleep_or_stop(delay: Duration, stop: &mut UnboundedReceiver<WhisperEvent>) -> bool {
	tokio::select! {
		biased;
		_ = stop.recv() => true,
		() = sleep(delay) => false,
	}
}

/// Connect, create the TUN device, then forward and automatically reconnect on errors until stopped.
#[cfg(not(target_os = "android"))]
pub async fn run_client(
	opts: Cli,
	mut stop: UnboundedReceiver<WhisperEvent>,
	on_status: impl FnMut(ClientStatus) + Send + 'static,
) -> Result<()> {
	opts.wisp.uses_tls()?;
	if opts.connections == 0 {
		return Err(invalid_input("Connection count must be at least 1").into());
	}
	if opts.tun.mtu < 576 {
		return Err(invalid_input("TUN MTU must be at least 576 bytes").into());
	}
	if opts.cf && opts.wisp.connect_ip.is_some() {
		return Err(invalid_input("An IP override cannot be combined with cloudflared").into());
	}
	#[cfg(windows)]
	let wintun = crate::windows::wintun_path()?;

	let status_cb = Arc::new(StdMutex::new(on_status));
	let notify = |status: ClientStatus| {
		let mut guard = status_cb.lock().unwrap_or_else(|err| err.into_inner());
		guard(status);
	};

	let mut session_streak = 0u32;
	loop {
		if stop.try_recv().is_ok() || stop.is_closed() {
			return Ok(());
		}
		notify(ClientStatus::Connecting);

		let outcome = run_session(
			&opts,
			#[cfg(windows)]
			&wintun,
			&mut stop,
			&status_cb,
		)
		.await;

		match outcome {
			SessionOutcome::Stopped => return Ok(()),
			SessionOutcome::Fatal(err) => return Err(err),
			SessionOutcome::Retry {
				error,
				established_at,
			} => {
				if stop.try_recv().is_ok() || stop.is_closed() {
					return Ok(());
				}
				if established_at.is_some_and(|t| t.elapsed() >= RECONNECT_HEALTHY_DURATION) {
					session_streak = 0;
				}
				let delay = backoff_delay(
					DEFAULT_RECONNECT_INITIAL_DELAY,
					DEFAULT_RECONNECT_MAX_DELAY,
					session_streak,
				);
				session_streak = session_streak.saturating_add(1);
				warn!(
					"Wisp connection error: {error}; reconnecting in {:.1}s",
					delay.as_secs_f32()
				);
				notify(ClientStatus::Reconnecting {
					error: error.to_string(),
					delay,
				});
				if sleep_or_stop(delay, &mut stop).await {
					return Ok(());
				}
			}
		}
	}
}

#[cfg(not(target_os = "android"))]
async fn run_session<F>(
	opts: &Cli,
	#[cfg(windows)] wintun: &str,
	stop: &mut UnboundedReceiver<WhisperEvent>,
	status_cb: &Arc<StdMutex<F>>,
) -> SessionOutcome
where
	F: FnMut(ClientStatus) + Send + 'static,
{
	let connect_result = tokio::select! {
		biased;
		_ = stop.recv() => return SessionOutcome::Stopped,
		result = timeout(Duration::from_secs(20), connect(opts)) => {
			match result {
				Ok(inner) => inner,
				Err(_) => Err(io::Error::new(
					io::ErrorKind::TimedOut,
					"Timed out connecting to the Wisp server",
				)
				.into()),
			}
		}
	};
	let (connections, reconnect_target, mut cloudflared) = match connect_result {
		Ok(connected) => connected,
		Err(err) => {
			if opts.cf
				&& err
					.downcast_ref::<io::Error>()
					.is_some_and(|io_err| io_err.kind() == io::ErrorKind::NotFound)
			{
				return SessionOutcome::Fatal(err);
			}
			return SessionOutcome::Retry {
				error: err,
				established_at: None,
			};
		}
	};

	let peer_addr = connections[0].peer_addr;
	let total = connections.len();
	if total == 1 {
		info!("Wisp connected to {peer_addr}");
	} else {
		info!("Wisp connected to {peer_addr} ({total} connections)");
	}

	#[cfg(windows)]
	let auto_route = !opts.tun.no_auto_route && !opts.cf;
	#[cfg(windows)]
	let peer_route = if auto_route {
		match crate::windows::peer_route(peer_addr.ip()) {
			Ok(route) => route,
			Err(err) => {
				return SessionOutcome::Retry {
					error: err.into(),
					established_at: None,
				}
			}
		}
	} else {
		None
	};

	let mut builder =
		DeviceBuilder::new()
			.mtu(opts.tun.mtu)
			.ipv4(opts.tun.ip, opts.tun.mask, opts.tun.dest);
	if let Some(name) = &opts.tun.tun {
		builder = builder.name(name);
	} else if cfg!(windows) {
		builder = builder.name("Whisper");
	} else if cfg!(target_os = "linux") {
		builder = builder.name("whisper0");
	}
	#[cfg(windows)]
	{
		builder = builder.wintun_file(wintun.to_owned());
		if auto_route {
			builder = builder.metric(5);
		}
	}
	let tun = match builder.build_async() {
		Ok(tun) => tun,
		Err(err) => {
			#[cfg(windows)]
			let hint =
				" (run Whisper as Administrator and use the DLL that matches its architecture)";
			#[cfg(not(windows))]
			let hint = " (check TUN permissions and settings)";
			let fatal = is_fatal_local_io(&err);
			let wrapped = io::Error::new(
				err.kind(),
				format!("Could not create TUN device{hint}: {err}"),
			);
			return if fatal {
				SessionOutcome::Fatal(wrapped.into())
			} else {
				SessionOutcome::Retry {
					error: wrapped.into(),
					established_at: None,
				}
			};
		}
	};
	#[cfg(windows)]
	let _routes = if auto_route {
		if let Err(err) = tun.set_dns_servers(&[opts.tun.dns.into()]) {
			return SessionOutcome::Retry {
				error: err.into(),
				established_at: None,
			};
		}
		match tun
			.if_index()
			.and_then(|index| crate::windows::Routes::install(index, peer_route))
		{
			Ok(routes) => Some(routes),
			Err(err) => {
				return SessionOutcome::Retry {
					error: err.into(),
					established_at: None,
				}
			}
		}
	} else {
		None
	};

	if stop.try_recv().is_ok() || stop.is_closed() {
		return SessionOutcome::Stopped;
	}
	if let Ok(name) = tun.name() {
		info!("TUN interface {name} is ready");
	}

	let established_at = Instant::now();
	{
		let mut guard = status_cb.lock().unwrap_or_else(|err| err.into_inner());
		guard(ClientStatus::Connected {
			peer: peer_addr,
			active: total,
			total,
		});
	}

	let reconnect_server = Arc::new(reconnect_target);
	let wisp_opts = opts.wisp_options();
	let reconnector: Reconnector = Arc::new(move || {
		let server = reconnect_server.clone();
		Box::pin(async move { connect_to_wisp_with_options(&server, wisp_opts).await })
	});
	let mut reconnect_cfg = ReconnectConfig::new(reconnector);
	let pool_status_cb = status_cb.clone();
	reconnect_cfg.on_pool_change = Some(Arc::new(move |active, total| {
		let mut guard = pool_status_cb.lock().unwrap_or_else(|err| err.into_inner());
		guard(ClientStatus::Connected {
			peer: peer_addr,
			active,
			total,
		});
	}));

	let forwarding =
		start_whisper_with_reconnect(connections, &tun, opts.tun.mtu, stop, Some(reconnect_cfg));
	let result = if let Some(child) = &mut cloudflared {
		tokio::select! {
			result = forwarding => result,
			status = child.wait() => match status {
				Ok(status) => Err(io::Error::other(format!("cloudflared exited: {status}")).into()),
				Err(err) => Err(err.into()),
			},
		}
	} else {
		forwarding.await
	};

	match result {
		Ok(()) => SessionOutcome::Stopped,
		Err(error) => SessionOutcome::Retry {
			error,
			established_at: Some(established_at),
		},
	}
}

#[cfg(not(target_os = "android"))]
async fn connect(opts: &Cli) -> Result<(Vec<WispConnection>, WispServer, Option<Child>)> {
	let wisp_opts = opts.wisp_options();
	if !opts.cf {
		let connections =
			connect_to_wisp_pool_with_options(&opts.wisp, wisp_opts, opts.connections).await?;
		let pinned = WispServer {
			url: opts.wisp.url.clone(),
			connect_ip: Some(connections[0].peer_addr.ip()),
			http_host: opts.wisp.http_host.clone(),
		};
		return Ok((connections, pinned, None));
	}
	let url = &opts.wisp.url;
	let host = url.host().expect("validated Wisp host");
	let port = url
		.port_u16()
		.unwrap_or(if opts.wisp.uses_tls()? { 443 } else { 80 });
	let addresses: Vec<_> = lookup_host((host.trim_matches(['[', ']']), port))
		.await?
		.collect();
	info!("Keep the cloudflared endpoint outside the TUN routes: {addresses:?}");
	let local = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
	let mut command = Command::new("cloudflared");
	command.args([
		"access",
		"tcp",
		"--hostname",
		host,
		"--listener",
		&local.to_string(),
	]);
	let mut child = command.kill_on_drop(true).spawn()?;
	let local_wisp = WispServer {
		url: Uri::builder()
			.scheme("ws")
			.authority(local.to_string())
			.path_and_query(url.path_and_query().map_or("/", |path| path.as_str()))
			.build()?,
		connect_ip: Some(local.ip()),
		http_host: None,
	};
	let connections = tokio::select! {
		result = async {
			let first = loop {
				match connect_to_wisp_with_options(&local_wisp, wisp_opts).await {
					Err(err) if err.downcast_ref::<io::Error>().is_some_and(|err| err.kind() == io::ErrorKind::ConnectionRefused) => {
						sleep(Duration::from_millis(100)).await;
					}
					result => break result?,
				}
			};
			let mut connections = Vec::with_capacity(opts.connections);
			connections.push(first);
			if opts.connections > 1 {
				connections.extend(
					connect_to_wisp_pool_with_options(&local_wisp, wisp_opts, opts.connections - 1)
						.await?,
				);
			}
			Result::Ok(connections)
		} => result?,
		status = child.wait() => return Err(io::Error::other(format!("cloudflared exited: {}", status?)).into()),
	};
	Ok((connections, local_wisp, Some(child)))
}

/// Connect and forward over an already-created TUN device (such as Android's VpnService),
/// automatically reconnecting on errors until stopped.
pub async fn run_client_on_tun(
	opts: Cli,
	tun: tun_rs::AsyncDevice,
	mut stop: UnboundedReceiver<WhisperEvent>,
	on_status: impl FnMut(ClientStatus) + Send + 'static,
) -> Result<()> {
	opts.wisp.uses_tls()?;
	if opts.connections == 0 {
		return Err(invalid_input("Connection count must be at least 1").into());
	}
	if opts.tun.mtu < 576 {
		return Err(invalid_input("TUN MTU must be at least 576 bytes").into());
	}
	let status_cb = Arc::new(StdMutex::new(on_status));
	let notify = |status: ClientStatus| {
		let mut guard = status_cb.lock().unwrap_or_else(|err| err.into_inner());
		guard(status);
	};
	let wisp_opts = opts.wisp_options();
	let mut session_streak = 0u32;

	loop {
		if stop.try_recv().is_ok() || stop.is_closed() {
			return Ok(());
		}
		notify(ClientStatus::Connecting);

		let connect_result = tokio::select! {
			biased;
			_ = stop.recv() => return Ok(()),
			result = timeout(
				Duration::from_secs(20),
				connect_to_wisp_pool_with_options(&opts.wisp, wisp_opts, opts.connections),
			) => match result {
				Ok(inner) => inner,
				Err(_) => Err(io::Error::new(
					io::ErrorKind::TimedOut,
					"Timed out connecting to the Wisp server",
				)
				.into()),
			}
		};

		let (err, established_at) = match connect_result {
			Err(err) => (err, None),
			Ok(connections) => {
				let peer_addr = connections[0].peer_addr;
				let total = connections.len();
				if total == 1 {
					info!("Wisp connected to {peer_addr}");
				} else {
					info!("Wisp connected to {peer_addr} ({total} connections)");
				}
				let established_at = Instant::now();
				notify(ClientStatus::Connected {
					peer: peer_addr,
					active: total,
					total,
				});

				let reconnect_server = Arc::new(WispServer {
					url: opts.wisp.url.clone(),
					connect_ip: Some(peer_addr.ip()),
					http_host: opts.wisp.http_host.clone(),
				});
				let reconnector: Reconnector = Arc::new(move || {
					let server = reconnect_server.clone();
					Box::pin(async move { connect_to_wisp_with_options(&server, wisp_opts).await })
				});
				let mut reconnect_cfg = ReconnectConfig::new(reconnector);
				let pool_status_cb = status_cb.clone();
				reconnect_cfg.on_pool_change = Some(Arc::new(move |active, total| {
					let mut guard = pool_status_cb.lock().unwrap_or_else(|err| err.into_inner());
					guard(ClientStatus::Connected {
						peer: peer_addr,
						active,
						total,
					});
				}));

				match start_whisper_with_reconnect(
					connections,
					&tun,
					opts.tun.mtu,
					&mut stop,
					Some(reconnect_cfg),
				)
				.await
				{
					Ok(()) => return Ok(()),
					Err(err) => (err, Some(established_at)),
				}
			}
		};

		if stop.try_recv().is_ok() || stop.is_closed() {
			return Ok(());
		}
		if established_at.is_some_and(|t| t.elapsed() >= RECONNECT_HEALTHY_DURATION) {
			session_streak = 0;
		}
		let delay = backoff_delay(
			DEFAULT_RECONNECT_INITIAL_DELAY,
			DEFAULT_RECONNECT_MAX_DELAY,
			session_streak,
		);
		session_streak = session_streak.saturating_add(1);
		warn!(
			"Wisp connection error: {err}; reconnecting in {:.1}s",
			delay.as_secs_f32()
		);
		notify(ClientStatus::Reconnecting {
			error: err.to_string(),
			delay,
		});
		if sleep_or_stop(delay, &mut stop).await {
			return Ok(());
		}
	}
}
