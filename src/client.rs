use std::{
	io,
	net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
	time::Duration,
};

use clap::{Args, Parser};
use http::{uri::Authority, Uri};
use log::info;
use tokio::{
	net::lookup_host,
	process::{Child, Command},
	sync::mpsc::UnboundedReceiver,
	time::{sleep, timeout},
};
use tun_rs::DeviceBuilder;

use crate::{
	start_whisper,
	util::{connect_to_wisp, connect_to_wisp_pool, WispConnection},
	Result, WhisperEvent,
};

pub const DEFAULT_CONNECTIONS: usize = 5;
const DEFAULT_MTU: u16 = 1500;
const DEFAULT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 10, 2);
const DEFAULT_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
#[cfg(windows)]
const DEFAULT_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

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
	/// Windows DNS server to use when automatic routing is enabled.
	#[cfg(windows)]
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
			#[cfg(windows)]
			dns: DEFAULT_DNS,
		}
	}
}

#[derive(Debug, Args)]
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

/// Connect, create the TUN device, then forward until a stop event or an I/O failure.
pub async fn run_client(
	opts: Cli,
	mut stop: UnboundedReceiver<WhisperEvent>,
	ready: impl FnOnce(SocketAddr),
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
	let (connections, mut cloudflared) = tokio::select! {
		biased;
		_ = stop.recv() => return Ok(()),
		result = timeout(Duration::from_secs(20), connect(&opts)) => {
			result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Timed out connecting to the Wisp server"))??
		}
	};
	let peer_addr = connections[0].peer_addr;
	if connections.len() == 1 {
		info!("Wisp connected to {peer_addr}");
	} else {
		info!(
			"Wisp connected to {peer_addr} ({} connections)",
			connections.len()
		);
	}

	#[cfg(windows)]
	let auto_route = !opts.tun.no_auto_route && !opts.cf;
	#[cfg(windows)]
	let peer_route = if auto_route {
		crate::windows::peer_route(peer_addr.ip())?
	} else {
		None
	};

	let mut builder =
		DeviceBuilder::new()
			.mtu(opts.tun.mtu)
			.ipv4(opts.tun.ip, opts.tun.mask, opts.tun.dest);
	if let Some(name) = opts.tun.tun {
		builder = builder.name(name);
	} else if cfg!(windows) {
		builder = builder.name("Whisper");
	} else if cfg!(target_os = "linux") {
		builder = builder.name("whisper0");
	}
	#[cfg(windows)]
	{
		builder = builder.wintun_file(wintun);
		if auto_route {
			builder = builder.metric(5);
		}
	}
	let tun = builder.build_async().map_err(|err| {
		#[cfg(windows)]
		let hint = " (run Whisper as Administrator and use the DLL that matches its architecture)";
		#[cfg(not(windows))]
		let hint = " (check TUN permissions and settings)";
		io::Error::new(
			err.kind(),
			format!("Could not create TUN device{hint}: {err}"),
		)
	})?;
	#[cfg(windows)]
	let _routes = if auto_route {
		tun.set_dns_servers(&[opts.tun.dns.into()])?;
		Some(crate::windows::Routes::install(
			tun.if_index()?,
			peer_route,
		)?)
	} else {
		None
	};

	if stop.try_recv().is_ok() || stop.is_closed() {
		return Ok(());
	}
	info!("TUN interface {} is ready", tun.name()?);
	ready(peer_addr);
	let forwarding = start_whisper(connections, &tun, opts.tun.mtu, stop);
	if let Some(child) = &mut cloudflared {
		tokio::select! {
			result = forwarding => result,
			status = child.wait() => Err(io::Error::other(format!("cloudflared exited: {}", status?)).into()),
		}
	} else {
		forwarding.await
	}
}

async fn connect(opts: &Cli) -> Result<(Vec<WispConnection>, Option<Child>)> {
	if !opts.cf {
		return Ok((
			connect_to_wisp_pool(&opts.wisp, opts.wisp_v2, opts.connections).await?,
			None,
		));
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
	let local = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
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
				match connect_to_wisp(&local_wisp, opts.wisp_v2).await {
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
					connect_to_wisp_pool(&local_wisp, opts.wisp_v2, opts.connections - 1).await?,
				);
			}
			Result::Ok(connections)
		} => result?,
		status = child.wait() => return Err(io::Error::other(format!("cloudflared exited: {}", status?)).into()),
	};
	Ok((connections, Some(child)))
}
