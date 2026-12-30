use std::{
	convert::Infallible,
	future,
	sync::{
		atomic::{AtomicUsize, Ordering},
		Mutex as StdMutex,
	},
};

use clap::Parser;
use fastwebsockets::{upgrade, FragmentCollectorRead};
use http::header::HOST;
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
	net::TcpListener,
	sync::{oneshot, watch},
};
use wisp_mux::{extensions::udp::UdpProtocolExtensionBuilder, ServerMux};

use super::*;
use crate::{
	util::{connect_to_wisp, connect_to_wisp_pool},
	Cli, DEFAULT_CONNECTIONS,
};

async fn accept_wisp_server(
	listener: &TcpListener,
	v2: bool,
	expected_uri: String,
	expected_host: String,
) -> Result<(
	ServerMux,
	impl future::Future<Output = std::result::Result<(), WispError>> + Send,
)> {
	let (socket, _) = listener.accept().await?;
	let (send_upgrade, recv_upgrade) = oneshot::channel();
	let send_upgrade = StdMutex::new(Some(send_upgrade));
	let service = service_fn(move |mut request| {
		assert_eq!(request.uri(), expected_uri.as_str());
		assert_eq!(request.headers()[HOST], expected_host.as_str());
		let (response, upgrade) = upgrade::upgrade(&mut request).unwrap();
		assert!(send_upgrade
			.lock()
			.unwrap()
			.take()
			.unwrap()
			.send(upgrade)
			.is_ok());
		future::ready(Ok::<_, Infallible>(response))
	});
	http1::Builder::new()
		.serve_connection(TokioIo::new(socket), service)
		.with_upgrades()
		.await?;
	let (rx, tx) = recv_upgrade.await?.await?.split(tokio::io::split);
	let extensions: [_; 1] = [Box::new(UdpProtocolExtensionBuilder) as _];
	let (mux, driver) = ServerMux::create(
		FragmentCollectorRead::new(rx),
		tx,
		32,
		v2.then_some(&extensions[..]),
	)
	.await?
	.with_no_required_extensions();
	Ok((mux, driver))
}

async fn round_trip(v2: bool, http_host: Option<&str>) -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let src: SocketAddr = "10.0.10.2:54321".parse()?;
	let dest: SocketAddr = "192.0.2.10:9000".parse()?;
	let authority = if v2 {
		peer.to_string()
	} else {
		format!("wisp.invalid:{}", peer.port())
	};
	let mut args = vec![
		"whisper".into(),
		"--url".into(),
		format!("ws://{authority}/wisp/?key=value"),
	];
	if !v2 {
		args.extend(["--connect-ip".into(), peer.ip().to_string()]);
	}
	if let Some(host) = http_host {
		args.extend(["--http-host".into(), host.into()]);
	}
	let server = Cli::try_parse_from(args)?.wisp;
	let expected_host = http_host.unwrap_or(&authority).to_owned();
	let (test_done, done) = oneshot::channel();
	let serve = async {
		let (mux, driver) =
			accept_wisp_server(&listener, v2, "/wisp/?key=value".into(), expected_host).await?;
		let echo = async {
			let (header, stream) = mux.server_new_stream().await.expect("UDP stream");
			assert_eq!(header.stream_type, StreamType::Udp);
			assert_eq!(header.destination_hostname, dest.ip().to_string());
			assert_eq!(header.destination_port, dest.port());
			for expected in [b"one".as_slice(), b"second datagram".as_slice()] {
				let packet = stream.read().await.expect("UDP datagram");
				assert_eq!(packet, expected);
				stream.write(packet).await?;
			}
			done.await?;
			Result::Ok(())
		};
		tokio::select! {
			biased;
			result = echo => result,
			result = driver => Err(io::Error::other(format!("Test server closed early: {result:?}")).into()),
		}
	};
	let client = async {
		let connection = connect_to_wisp(&server, v2).await?;
		assert_eq!(connection.peer_addr, peer);
		assert_eq!(connection.mux.downgraded, !v2);
		let (pool, mut drivers) = split_connections(vec![connection]);
		let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build()?;
		let (mut probe, _, probe_udp, _) = StackBuilder::default().enable_udp(true).build()?;
		let (mut replies, mut queries) = probe_udp.unwrap().split();
		let probe = async {
			for bytes in [b"one".as_slice(), b"second datagram".as_slice()] {
				queries.send((bytes.to_vec(), src, dest)).await?;
				stack.send(probe.next().await.unwrap()?).await?;
				probe.send(stack.next().await.unwrap()?).await?;
				assert_eq!(replies.next().await.unwrap(), (bytes.to_vec(), dest, src));
			}
			test_done.send(()).expect("echo server still running");
			Result::Ok(())
		};
		tokio::select! {
			result = probe => result,
			result = drive_connections(&mut drivers, &pool) => Err(io::Error::other(format!("Test client closed early: {result:?}")).into()),
			() = forward_udp(udp.unwrap(), &pool) => Err(io::Error::other("UDP forwarding ended early").into()),
		}
	};
	timeout(Duration::from_secs(5), async {
		tokio::try_join!(serve, client)
	})
	.await??;
	Ok(())
}

#[tokio::test]
async fn v1_udp_round_trip_with_ip_override() -> Result<()> {
	round_trip(false, None).await
}

#[tokio::test]
async fn v1_udp_round_trip_with_http_host_override() -> Result<()> {
	round_trip(false, Some("vhost.invalid:8080")).await
}

#[tokio::test]
async fn v2_udp_round_trip_with_normal_websocket() -> Result<()> {
	round_trip(true, None).await
}

#[test]
fn cli_connections_defaults_and_validation() {
	let cli = Cli::try_parse_from(["whisper", "--url", "ws://127.0.0.1:8080/wisp/"]).unwrap();
	assert_eq!(cli.connections, DEFAULT_CONNECTIONS);
	assert_eq!(cli.connections, 5);

	let cli = Cli::try_parse_from([
		"whisper",
		"--url",
		"ws://127.0.0.1:8080/wisp/",
		"--connections",
		"8",
	])
	.unwrap();
	assert_eq!(cli.connections, 8);

	let err = Cli::try_parse_from([
		"whisper",
		"--url",
		"ws://127.0.0.1:8080/wisp/",
		"--connections",
		"0",
	]);
	assert!(err.is_err());
}

#[test]
fn fast_rng_uniform_indices() {
	let rng = FastRng::new();
	assert_eq!(rng.index(1), 0);

	let mut counts = [0usize; 5];
	let samples = 10_000;
	for _ in 0..samples {
		counts[rng.index(counts.len())] += 1;
	}
	for count in counts {
		assert!(
			(1500..=2500).contains(&count),
			"unexpected bucket count {count} in {counts:?}"
		);
	}
}

#[tokio::test]
async fn connect_pool_rejects_zero() {
	let server = Cli::try_parse_from(["whisper", "--url", "ws://127.0.0.1:1/wisp/"])
		.unwrap()
		.wisp;
	let err = connect_to_wisp_pool(&server, false, 0)
		.await
		.err()
		.expect("zero connections must fail");
	let io_err = err.downcast_ref::<io::Error>().expect("io error");
	assert_eq!(io_err.kind(), io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn load_balances_udp_flows_across_default_connections() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let cli = Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?;
	assert_eq!(cli.connections, DEFAULT_CONNECTIONS);

	let dest: SocketAddr = "192.0.2.20:9000".parse()?;
	let flow_count = 40u16;
	let (stop_tx, stop_rx) = watch::channel(false);
	let per_conn_streams: Arc<Vec<AtomicUsize>> =
		Arc::new((0..cli.connections).map(|_| AtomicUsize::new(0)).collect());

	let server_counts = per_conn_streams.clone();
	let serve = async {
		let mut server_tasks = JoinSet::new();
		for conn_idx in 0..cli.connections {
			let (mux, driver) =
				accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
			let counts = server_counts.clone();
			let mut stop_rx = stop_rx.clone();
			server_tasks.spawn(async move {
				let serve_streams = async {
					let mut stream_tasks = JoinSet::new();
					loop {
						tokio::select! {
							_ = stop_rx.changed() => break,
							accepted = mux.server_new_stream() => {
								let Some((header, stream)) = accepted else { break };
								assert_eq!(header.stream_type, StreamType::Udp);
								counts[conn_idx].fetch_add(1, Ordering::Relaxed);
								stream_tasks.spawn(async move {
									while let Some(packet) = stream.read().await {
										if stream.write(packet).await.is_err() {
											break;
										}
									}
								});
							}
						}
					}
					stream_tasks.abort_all();
				};
				tokio::select! {
					biased;
					() = serve_streams => Result::Ok(()),
					result = driver => {
						if *stop_rx.borrow() {
							Ok(())
						} else {
							Err(io::Error::other(format!("Server {conn_idx} closed early: {result:?}")).into())
						}
					}
				}
			});
		}
		while let Some(res) = server_tasks.join_next().await {
			res??;
		}
		Result::Ok(())
	};

	let client = async {
		let connections = connect_to_wisp_pool(&cli.wisp, false, cli.connections).await?;
		assert_eq!(connections.len(), DEFAULT_CONNECTIONS);
		for conn in &connections {
			assert_eq!(conn.peer_addr, peer);
		}
		let (pool, mut drivers) = split_connections(connections);
		let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build()?;
		let (mut probe, _, probe_udp, _) = StackBuilder::default().enable_udp(true).build()?;
		let (mut replies, mut queries) = probe_udp.unwrap().split();

		let probe_task = async {
			for i in 0..flow_count {
				let src: SocketAddr = format!("10.0.10.2:{}", 40_000 + i).parse()?;
				for msg in [format!("flow-{i}-a"), format!("flow-{i}-b")] {
					queries.send((msg.as_bytes().to_vec(), src, dest)).await?;
					stack.send(probe.next().await.unwrap()?).await?;
					probe.send(stack.next().await.unwrap()?).await?;
					assert_eq!(replies.next().await.unwrap(), (msg.into_bytes(), dest, src));
				}
			}
			let _ = stop_tx.send(true);
			Result::Ok(())
		};

		tokio::select! {
			result = probe_task => result,
			result = drive_connections(&mut drivers, &pool) => Err(io::Error::other(format!("Client closed early: {result:?}")).into()),
			() = forward_udp(udp.unwrap(), &pool) => Err(io::Error::other("UDP forwarding ended early").into()),
		}
	};

	timeout(Duration::from_secs(10), async {
		tokio::try_join!(serve, client)
	})
	.await??;

	let counts: Vec<usize> = per_conn_streams
		.iter()
		.map(|c| c.load(Ordering::Relaxed))
		.collect();
	let total: usize = counts.iter().sum();
	let used_connections = counts.iter().filter(|&&c| c > 0).count();
	// Each flow sent 2 datagrams, which must reuse the same single Wisp stream per flow.
	assert_eq!(total, usize::from(flow_count));
	assert!(
		used_connections >= 2,
		"expected flows to be balanced across multiple connections, got {counts:?}"
	);
	Ok(())
}

#[tokio::test]
async fn load_balances_tcp_streams_across_pool() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let server =
		Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?.wisp;

	let conn_count = DEFAULT_CONNECTIONS;
	let stream_count = 30usize;
	let (stop_tx, stop_rx) = watch::channel(false);
	let per_conn_streams: Arc<Vec<AtomicUsize>> =
		Arc::new((0..conn_count).map(|_| AtomicUsize::new(0)).collect());

	let server_counts = per_conn_streams.clone();
	let serve = async {
		let mut server_tasks = JoinSet::new();
		for conn_idx in 0..conn_count {
			let (mux, driver) =
				accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
			let counts = server_counts.clone();
			let mut stop_rx = stop_rx.clone();
			server_tasks.spawn(async move {
				let serve_streams = async {
					let mut stream_tasks = JoinSet::new();
					loop {
						tokio::select! {
							_ = stop_rx.changed() => break,
							accepted = mux.server_new_stream() => {
								let Some((header, stream)) = accepted else { break };
								assert_eq!(header.stream_type, StreamType::Tcp);
								counts[conn_idx].fetch_add(1, Ordering::Relaxed);
								stream_tasks.spawn(async move {
									while let Some(packet) = stream.read().await {
										if stream.write(packet).await.is_err() {
											break;
										}
									}
								});
							}
						}
					}
					stream_tasks.abort_all();
				};
				tokio::select! {
					biased;
					() = serve_streams => Result::Ok(()),
					result = driver => {
						if *stop_rx.borrow() {
							Ok(())
						} else {
							Err(io::Error::other(format!("Server {conn_idx} closed early: {result:?}")).into())
						}
					}
				}
			});
		}
		while let Some(res) = server_tasks.join_next().await {
			res??;
		}
		Result::Ok(())
	};

	let client = async {
		let connections = connect_to_wisp_pool(&server, false, conn_count).await?;
		let (pool, mut drivers) = split_connections(connections);

		let client_work = async {
			for i in 0..stream_count {
				let mux = pool.pick().expect("active connection");
				let stream = mux
					.client_new_stream(StreamType::Tcp, "192.0.2.30".into(), 8080)
					.await?;
				let payload = format!("tcp-{i}");
				stream.write(payload.as_bytes().to_vec()).await?;
				let echoed = stream.read().await.expect("echoed TCP payload");
				assert_eq!(echoed, payload.as_bytes());
			}
			let _ = stop_tx.send(true);
			Result::Ok(())
		};

		tokio::select! {
			result = client_work => result,
			result = drive_connections(&mut drivers, &pool) => Err(io::Error::other(format!("Client closed early: {result:?}")).into()),
		}
	};

	timeout(Duration::from_secs(10), async {
		tokio::try_join!(serve, client)
	})
	.await??;

	let counts: Vec<usize> = per_conn_streams
		.iter()
		.map(|c| c.load(Ordering::Relaxed))
		.collect();
	let total: usize = counts.iter().sum();
	let used_connections = counts.iter().filter(|&&c| c > 0).count();
	assert_eq!(total, stream_count);
	assert!(
		used_connections >= 2,
		"expected TCP streams to be balanced across multiple connections, got {counts:?}"
	);
	Ok(())
}

#[tokio::test]
async fn removes_closed_connection_and_continues_on_remaining() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let server =
		Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?.wisp;

	let (close_first_tx, close_first_rx) = oneshot::channel();
	let (close_second_tx, close_second_rx) = oneshot::channel();

	let serve = async {
		let (mux1, driver1) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		let (mux2, driver2) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;

		let task1 = tokio::spawn(async move {
			tokio::pin!(driver1);
			tokio::select! {
				_ = close_first_rx => {
					let _ = tokio::join!(mux1.close(), &mut driver1);
				}
				_ = &mut driver1 => {}
			}
		});

		let task2 = tokio::spawn(async move {
			tokio::pin!(driver2);
			let mut stream_tasks = JoinSet::new();
			let mut close_second_rx = close_second_rx;
			loop {
				tokio::select! {
					_ = &mut close_second_rx => {
						let _ = tokio::join!(mux2.close(), &mut driver2);
						break;
					}
					_ = &mut driver2 => break,
					accepted = mux2.server_new_stream() => {
						let Some((_, stream)) = accepted else { break };
						stream_tasks.spawn(async move {
							while let Some(packet) = stream.read().await {
								if stream.write(packet).await.is_err() {
									break;
								}
							}
						});
					}
				}
			}
			stream_tasks.abort_all();
		});

		let _ = tokio::join!(task1, task2);
		Result::Ok(())
	};

	let client = async {
		let connections = connect_to_wisp_pool(&server, false, 2).await?;
		let (pool, mut drivers) = split_connections(connections);
		assert_eq!(pool.all().len(), 2);

		let driver_task = tokio::spawn({
			let pool = pool.clone();
			async move { drive_connections(&mut drivers, &pool).await }
		});

		// Close the first server connection and wait for the pool to evict it.
		close_first_tx.send(()).unwrap();
		timeout(Duration::from_secs(3), async {
			while pool.all().len() > 1 {
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await?;
		assert_eq!(pool.all().len(), 1);
		assert!(!driver_task.is_finished());

		// Subsequent streams still succeed on the remaining healthy connection.
		for i in 0..5 {
			let mux = pool.pick().expect("remaining connection");
			let stream = mux
				.client_new_stream(StreamType::Tcp, "192.0.2.40".into(), 443)
				.await?;
			let msg = format!("survives-{i}");
			stream.write(msg.as_bytes().to_vec()).await?;
			assert_eq!(stream.read().await.expect("echo"), msg.as_bytes());
		}

		// Closing the last connection finishes drive_connections.
		close_second_tx.send(()).unwrap();
		let _ = timeout(Duration::from_secs(3), driver_task).await??;
		assert!(pool.pick().is_none());
		Result::Ok(())
	};

	timeout(Duration::from_secs(10), async {
		tokio::try_join!(serve, client)
	})
	.await??;
	Ok(())
}
