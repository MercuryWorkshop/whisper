use std::{future::Future, io, net::SocketAddr, pin::Pin};

use fastwebsockets::{handshake, FragmentCollectorRead};
use http_body_util::Empty;
use hyper::{
	body::Bytes,
	header::{CONNECTION, HOST, UPGRADE},
	Request,
};
use hyper_util::rt::TokioExecutor;
use tokio::net::TcpStream;
#[cfg(feature = "native-tls")]
use tokio_native_tls::{native_tls, TlsConnector};
#[cfg(all(feature = "rustls", not(feature = "native-tls")))]
use tokio_rustls::{
	rustls::{crypto::aws_lc_rs, pki_types::ServerName, ClientConfig, RootCertStore},
	TlsConnector,
};
#[cfg(any(feature = "native-tls", feature = "rustls"))]
use tokio_util::either::Either;
use wisp_mux::{extensions::udp::UdpProtocolExtensionBuilder, ClientMux, WispError};

use crate::{Result, WispServer};

pub struct WispConnection {
	pub peer_addr: SocketAddr,
	pub(crate) mux: ClientMux,
	pub(crate) driver: Pin<Box<dyn Future<Output = std::result::Result<(), WispError>> + Send>>,
}

pub async fn connect_to_wisp(opts: &WispServer, v2: bool) -> Result<WispConnection> {
	let tls = opts.uses_tls()?;
	if tls && !cfg!(any(feature = "native-tls", feature = "rustls")) {
		return Err(io::Error::other("wss:// requires a TLS feature").into());
	}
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
	let ext: [_; 1] = [Box::new(UdpProtocolExtensionBuilder) as _];
	let response =
		ClientMux::create(FragmentCollectorRead::new(rx), tx, v2.then_some(&ext[..])).await?;
	let (mux, driver) = if v2 {
		response.with_udp_extension_required().await?
	} else {
		response.with_no_required_extensions()
	};
	Ok(WispConnection {
		peer_addr,
		mux,
		driver: Box::pin(driver),
	})
}

pub async fn connect_to_wisp_pool(
	opts: &WispServer,
	v2: bool,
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
		return Ok(vec![connect_to_wisp(opts, v2).await?]);
	}
	if opts.connect_ip.is_some() {
		return futures_util::future::try_join_all((0..count).map(|_| connect_to_wisp(opts, v2)))
			.await;
	}
	// Establish one connection first so DNS resolution and IPv4/IPv6 selection
	// happen once and every pooled connection reaches the same peer IP.
	let first = connect_to_wisp(opts, v2).await?;
	let pinned = WispServer {
		url: opts.url.clone(),
		connect_ip: Some(first.peer_addr.ip()),
		http_host: opts.http_host.clone(),
	};
	let mut connections = Vec::with_capacity(count);
	connections.push(first);
	connections.extend(
		futures_util::future::try_join_all((1..count).map(|_| connect_to_wisp(&pinned, v2)))
			.await?,
	);
	Ok(connections)
}
