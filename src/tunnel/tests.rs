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
	util::{
		connect_to_wisp, connect_to_wisp_pool, connect_to_wisp_with_options, WispOptions,
		DEFAULT_WS_PING_INTERVAL,
	},
	Cli, DEFAULT_CONNECTIONS, DEFAULT_WS_PING_INTERVAL_SECS,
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
		let mut reconnects = JoinSet::new();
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
			result = drive_connections(&mut drivers, &mut reconnects, &pool, 1, None) => Err(io::Error::other(format!("Test client closed early: {result:?}")).into()),
			() = forward_udp(udp.unwrap(), &pool, false) => Err(io::Error::other("UDP forwarding ended early").into()),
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
		let mut reconnects = JoinSet::new();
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
			result = drive_connections(&mut drivers, &mut reconnects, &pool, cli.connections, None) => Err(io::Error::other(format!("Client closed early: {result:?}")).into()),
			() = forward_udp(udp.unwrap(), &pool, false) => Err(io::Error::other("UDP forwarding ended early").into()),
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
		let mut reconnects = JoinSet::new();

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
			result = drive_connections(&mut drivers, &mut reconnects, &pool, conn_count, None) => Err(io::Error::other(format!("Client closed early: {result:?}")).into()),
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
			async move {
				let mut reconnects = JoinSet::new();
				drive_connections(&mut drivers, &mut reconnects, &pool, 2, None).await
			}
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

#[test]
fn backoff_delay_doubles_and_caps() {
	let initial = Duration::from_millis(500);
	let max = Duration::from_secs(30);
	assert_eq!(backoff_delay(initial, max, 0), Duration::from_millis(500));
	assert_eq!(backoff_delay(initial, max, 1), Duration::from_secs(1));
	assert_eq!(backoff_delay(initial, max, 2), Duration::from_secs(2));
	assert_eq!(backoff_delay(initial, max, 3), Duration::from_secs(4));
	assert_eq!(backoff_delay(initial, max, 6), Duration::from_secs(30));
	assert_eq!(backoff_delay(initial, max, 100), Duration::from_secs(30));
}

#[tokio::test]
async fn reconnects_dropped_connection_in_pool() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let server = Arc::new(
		Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?.wisp,
	);

	let (drop_first_tx, drop_first_rx) = oneshot::channel();
	let (stop_tx, stop_rx) = watch::channel(false);
	let restored_hits = Arc::new(AtomicUsize::new(0));
	let server_restored_hits = restored_hits.clone();

	let serve = async {
		let (mux1, driver1) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		let (mux2, driver2) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;

		let task1 = tokio::spawn(async move {
			tokio::pin!(driver1);
			tokio::select! {
				_ = drop_first_rx => {
					let _ = tokio::join!(mux1.close(), &mut driver1);
				}
				_ = &mut driver1 => {}
			}
		});

		let mut stop_rx2 = stop_rx.clone();
		let task2 = tokio::spawn(async move {
			tokio::pin!(driver2);
			let mut stream_tasks = JoinSet::new();
			loop {
				tokio::select! {
					_ = stop_rx2.changed() => {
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

		// Accept the replacement connection after mux1 closes.
		let (mux3, driver3) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		let mut stop_rx3 = stop_rx.clone();
		let task3 = tokio::spawn(async move {
			tokio::pin!(driver3);
			let mut stream_tasks = JoinSet::new();
			loop {
				tokio::select! {
					_ = stop_rx3.changed() => {
						let _ = tokio::join!(mux3.close(), &mut driver3);
						break;
					}
					_ = &mut driver3 => break,
					accepted = mux3.server_new_stream() => {
						let Some((_, stream)) = accepted else { break };
						server_restored_hits.fetch_add(1, Ordering::Relaxed);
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

		let _ = tokio::join!(task1, task2, task3);
		Result::Ok(())
	};

	let client = async {
		let connections = connect_to_wisp_pool(&server, false, 2).await?;
		let (pool, mut drivers) = split_connections(connections);
		let events = Arc::new(StdMutex::new(Vec::<(usize, usize)>::new()));
		let cb_events = events.clone();

		let reconnect_server = server.clone();
		let reconnector: Reconnector = Arc::new(move || {
			let server = reconnect_server.clone();
			Box::pin(async move { connect_to_wisp(&server, false).await })
		});
		let mut cfg = ReconnectConfig::new(reconnector);
		cfg.initial_delay = Duration::from_millis(20);
		cfg.max_delay = Duration::from_millis(100);
		cfg.on_pool_change = Some(Arc::new(move |active, total| {
			cb_events.lock().unwrap().push((active, total));
		}));

		let driver_task = tokio::spawn({
			let pool = pool.clone();
			async move {
				let mut reconnects = JoinSet::new();
				drive_connections(&mut drivers, &mut reconnects, &pool, 2, Some(&cfg)).await
			}
		});

		drop_first_tx.send(()).unwrap();
		timeout(Duration::from_secs(3), async {
			loop {
				let seen = events.lock().unwrap().clone();
				if seen.contains(&(1, 2)) && seen.last() == Some(&(2, 2)) {
					break;
				}
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await?;
		assert_eq!(pool.len(), 2);

		// Open enough streams that the replacement connection handles traffic.
		for i in 0..20 {
			let mux = pool.pick().expect("active connection");
			let stream = mux
				.client_new_stream(StreamType::Tcp, "192.0.2.50".into(), 443)
				.await?;
			let msg = format!("reconnected-{i}");
			stream.write(msg.as_bytes().to_vec()).await?;
			assert_eq!(stream.read().await.expect("echo"), msg.as_bytes());
		}
		assert!(
			restored_hits.load(Ordering::Relaxed) > 0,
			"expected replacement connection to serve streams"
		);

		let _ = stop_tx.send(true);
		driver_task.abort();
		Result::Ok(())
	};

	timeout(Duration::from_secs(10), async {
		tokio::try_join!(serve, client)
	})
	.await??;
	Ok(())
}

#[tokio::test]
async fn reconnects_after_all_connections_drop_without_stopping_forwarding() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let server = Arc::new(
		Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?.wisp,
	);

	let src: SocketAddr = "10.0.10.2:55000".parse()?;
	let dest: SocketAddr = "192.0.2.60:9000".parse()?;
	let (drop_all_tx, drop_all_rx) = oneshot::channel();
	let (allow_reconnect_tx, allow_reconnect_rx) = oneshot::channel();
	let (stop_tx, stop_rx) = watch::channel(false);

	let serve = async {
		let (mux1, driver1) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		let task1 = tokio::spawn(async move {
			tokio::pin!(driver1);
			let mut stream_tasks = JoinSet::new();
			let mut drop_all_rx = drop_all_rx;
			loop {
				tokio::select! {
					_ = &mut drop_all_rx => {
						let _ = tokio::join!(mux1.close(), &mut driver1);
						break;
					}
					_ = &mut driver1 => break,
					accepted = mux1.server_new_stream() => {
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
		let _ = task1.await;

		let _ = allow_reconnect_rx.await;
		let (mux2, driver2) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		let mut stop_rx = stop_rx.clone();
		tokio::pin!(driver2);
		let mut stream_tasks = JoinSet::new();
		loop {
			tokio::select! {
				_ = stop_rx.changed() => {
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
		Result::Ok(())
	};

	let client = async {
		let connections = connect_to_wisp_pool(&server, false, 1).await?;
		let (pool, mut drivers) = split_connections(connections);
		let mut reconnects = JoinSet::new();
		let reconnect_server = server.clone();
		let reconnector: Reconnector = Arc::new(move || {
			let server = reconnect_server.clone();
			Box::pin(async move { connect_to_wisp(&server, false).await })
		});
		let mut cfg = ReconnectConfig::new(reconnector);
		cfg.initial_delay = Duration::from_millis(20);
		cfg.max_delay = Duration::from_millis(50);
		cfg.max_empty_failures = 0;

		let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build()?;
		let (mut probe, _, probe_udp, _) = StackBuilder::default().enable_udp(true).build()?;
		let (mut replies, mut queries) = probe_udp.unwrap().split();

		let probe_task = async {
			// Verify initial traffic works.
			queries.send((b"before".to_vec(), src, dest)).await?;
			stack.send(probe.next().await.unwrap()?).await?;
			probe.send(stack.next().await.unwrap()?).await?;
			assert_eq!(
				replies.next().await.unwrap(),
				(b"before".to_vec(), dest, src)
			);

			// Drop the only connection and confirm pool empties without killing forward_udp.
			drop_all_tx.send(()).unwrap();
			timeout(Duration::from_secs(3), async {
				while pool.len() != 0 {
					tokio::time::sleep(Duration::from_millis(10)).await;
				}
			})
			.await?;

			// Send a packet while disconnected (must be dropped cleanly, not terminate forward_udp).
			let dropped_src: SocketAddr = "10.0.10.2:55001".parse()?;
			queries
				.send((b"during-outage".to_vec(), dropped_src, dest))
				.await?;
			stack.send(probe.next().await.unwrap()?).await?;

			// Allow server to accept the reconnect and wait for restoration.
			allow_reconnect_tx.send(()).unwrap();
			timeout(Duration::from_secs(3), async {
				while pool.len() != 1 {
					tokio::time::sleep(Duration::from_millis(10)).await;
				}
			})
			.await?;

			// Verify forwarding works again on the reconnected connection.
			let after_src: SocketAddr = "10.0.10.2:55002".parse()?;
			queries.send((b"after".to_vec(), after_src, dest)).await?;
			stack.send(probe.next().await.unwrap()?).await?;
			probe.send(stack.next().await.unwrap()?).await?;
			assert_eq!(
				replies.next().await.unwrap(),
				(b"after".to_vec(), dest, after_src)
			);

			let _ = stop_tx.send(true);
			Result::Ok(())
		};

		tokio::select! {
			result = probe_task => result,
			result = drive_connections(&mut drivers, &mut reconnects, &pool, 1, Some(&cfg)) => Err(io::Error::other(format!("Driver ended early: {result:?}")).into()),
			() = forward_udp(udp.unwrap(), &pool, true) => Err(io::Error::other("UDP forwarding ended during reconnect").into()),
		}
	};

	timeout(Duration::from_secs(10), async {
		tokio::try_join!(serve, client)
	})
	.await??;
	Ok(())
}

#[tokio::test]
async fn retries_failing_reconnector_and_bails_at_max_empty_failures() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let server = Arc::new(
		Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?.wisp,
	);

	// Part 1: Fails 2 times then recovers on 3rd attempt (within max_empty_failures = 5).
	let (drop_tx, drop_rx) = oneshot::channel();
	let (stop_tx, stop_rx) = watch::channel(false);
	let attempts = Arc::new(AtomicUsize::new(0));
	let reconnector_attempts = attempts.clone();

	let serve = async {
		let (mux1, driver1) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		tokio::pin!(driver1);
		tokio::select! {
			_ = drop_rx => {
				let _ = tokio::join!(mux1.close(), &mut driver1);
			}
			_ = &mut driver1 => {}
		}

		let (mux2, driver2) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		let mut stop_rx = stop_rx.clone();
		tokio::pin!(driver2);
		loop {
			tokio::select! {
				_ = stop_rx.changed() => {
					let _ = tokio::join!(mux2.close(), &mut driver2);
					break;
				}
				_ = &mut driver2 => break,
				accepted = mux2.server_new_stream() => {
					let Some((_, stream)) = accepted else { break };
					tokio::spawn(async move {
						while let Some(packet) = stream.read().await {
							if stream.write(packet).await.is_err() {
								break;
							}
						}
					});
				}
			}
		}
		Result::Ok(())
	};

	let client = async {
		let connections = connect_to_wisp_pool(&server, false, 1).await?;
		let (pool, mut drivers) = split_connections(connections);
		let reconnect_server = server.clone();
		let reconnector: Reconnector = Arc::new(move || {
			let attempt = reconnector_attempts.fetch_add(1, Ordering::Relaxed);
			let server = reconnect_server.clone();
			Box::pin(async move {
				if attempt < 2 {
					return Err(io::Error::new(
						io::ErrorKind::ConnectionRefused,
						"simulated transient outage",
					)
					.into());
				}
				connect_to_wisp(&server, false).await
			})
		});
		let mut cfg = ReconnectConfig::new(reconnector);
		cfg.initial_delay = Duration::from_millis(10);
		cfg.max_delay = Duration::from_millis(30);
		cfg.max_empty_failures = 5;

		let driver_task = tokio::spawn({
			let pool = pool.clone();
			async move {
				let mut reconnects = JoinSet::new();
				drive_connections(&mut drivers, &mut reconnects, &pool, 1, Some(&cfg)).await
			}
		});

		drop_tx.send(()).unwrap();
		timeout(Duration::from_secs(3), async {
			while attempts.load(Ordering::Relaxed) < 3 || pool.len() != 1 {
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await?;
		assert_eq!(attempts.load(Ordering::Relaxed), 3);

		let mux = pool.pick().expect("recovered connection");
		let stream = mux
			.client_new_stream(StreamType::Tcp, "192.0.2.70".into(), 443)
			.await?;
		stream.write(b"recovered".to_vec()).await?;
		assert_eq!(stream.read().await.expect("echo"), b"recovered".as_slice());

		let _ = stop_tx.send(true);
		driver_task.abort();
		Result::Ok(())
	};

	timeout(Duration::from_secs(10), async {
		tokio::try_join!(serve, client)
	})
	.await??;

	// Part 2: When reconnector always fails, drive_connections bails after max_empty_failures.
	let (drop2_tx, drop2_rx) = oneshot::channel();
	let fail_attempts = Arc::new(AtomicUsize::new(0));
	let fail_counter = fail_attempts.clone();

	let serve2 = async {
		let (mux, driver) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		tokio::pin!(driver);
		tokio::select! {
			_ = drop2_rx => {
				let _ = tokio::join!(mux.close(), &mut driver);
			}
			_ = &mut driver => {}
		}
		Result::Ok(())
	};

	let client2 = async {
		let connections = connect_to_wisp_pool(&server, false, 1).await?;
		let (pool, mut drivers) = split_connections(connections);
		let mut reconnects = JoinSet::new();
		let reconnector: Reconnector = Arc::new(move || {
			fail_counter.fetch_add(1, Ordering::Relaxed);
			Box::pin(async {
				Err(io::Error::new(io::ErrorKind::ConnectionRefused, "still offline").into())
			})
		});
		let mut cfg = ReconnectConfig::new(reconnector);
		cfg.initial_delay = Duration::from_millis(10);
		cfg.max_delay = Duration::from_millis(20);
		cfg.max_empty_failures = 2;

		drop2_tx.send(()).unwrap();
		let err = drive_connections(&mut drivers, &mut reconnects, &pool, 1, Some(&cfg))
			.await
			.expect_err("should bail out after max_empty_failures");
		assert!(err.to_string().contains("still offline"));
		assert_eq!(fail_attempts.load(Ordering::Relaxed), 2);
		Result::Ok(())
	};

	timeout(Duration::from_secs(10), async {
		tokio::try_join!(serve2, client2)
	})
	.await??;
	Ok(())
}

#[test]
fn cli_advanced_options_defaults_and_flags() {
	let cli = Cli::try_parse_from(["whisper", "--url", "ws://127.0.0.1:8080/wisp/"]).unwrap();
	let opts = cli.wisp_options();
	assert!(opts.tcp_nodelay);
	assert_eq!(opts.ws_ping_interval, Some(DEFAULT_WS_PING_INTERVAL));
	assert_eq!(cli.ws_ping_interval, DEFAULT_WS_PING_INTERVAL_SECS);

	let cli = Cli::try_parse_from([
		"whisper",
		"--url",
		"ws://127.0.0.1:8080/wisp/",
		"--no-tcp-nodelay",
		"--no-ws-ping",
	])
	.unwrap();
	let opts = cli.wisp_options();
	assert!(!opts.tcp_nodelay);
	assert_eq!(opts.ws_ping_interval, None);

	let cli = Cli::try_parse_from([
		"whisper",
		"--url",
		"ws://127.0.0.1:8080/wisp/",
		"--ws-ping-interval",
		"10",
	])
	.unwrap();
	assert_eq!(
		cli.wisp_options().ws_ping_interval,
		Some(Duration::from_secs(10))
	);

	assert!(Cli::try_parse_from([
		"whisper",
		"--url",
		"ws://127.0.0.1:8080/wisp/",
		"--ws-ping-interval",
		"0",
	])
	.is_err());
}

#[test]
fn close_reason_abnormal_classification() {
	assert!(!is_abnormal_close_reason(CloseReason::Voluntary));
	assert!(!is_abnormal_close_reason(CloseReason::Unknown));
	assert!(is_abnormal_close_reason(CloseReason::Unexpected));
	assert!(is_abnormal_close_reason(CloseReason::ServerStreamTimedOut));
	assert!(is_abnormal_close_reason(CloseReason::ServerStreamThrottled));
	assert!(is_abnormal_close_reason(
		CloseReason::ServerStreamConnectionRefused
	));
}

#[tokio::test]
async fn ws_keepalive_pings_succeed_with_pong_and_keep_connection_alive() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let server =
		Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?.wisp;
	let (stop_tx, mut stop_rx) = watch::channel(false);

	let serve = async {
		let (mux, driver) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		tokio::pin!(driver);
		loop {
			tokio::select! {
				_ = stop_rx.changed() => {
					let _ = tokio::join!(mux.close(), &mut driver);
					break;
				}
				_ = &mut driver => break,
				accepted = mux.server_new_stream() => {
					let Some((_, stream)) = accepted else { break };
					tokio::spawn(async move {
						while let Some(packet) = stream.read().await {
							if stream.write(packet).await.is_err() {
								break;
							}
						}
					});
				}
			}
		}
		Result::Ok(())
	};

	let client = async {
		let opts = WispOptions {
			v2: false,
			tcp_nodelay: true,
			ws_ping_interval: Some(Duration::from_millis(30)),
			ws_ping_timeout: Duration::from_millis(500),
		};
		let connection = connect_to_wisp_with_options(&server, opts).await?;
		let (pool, mut drivers) = split_connections(vec![connection]);
		let mut reconnects = JoinSet::new();

		let work = async {
			// Wait through several ping/pong cycles while completely idle.
			tokio::time::sleep(Duration::from_millis(160)).await;
			let mux = pool.pick().expect("connection still alive after pings");
			let stream = mux
				.client_new_stream(StreamType::Tcp, "192.0.2.80".into(), 443)
				.await?;
			stream.write(b"after-pings".to_vec()).await?;
			assert_eq!(
				stream.read().await.expect("echo"),
				b"after-pings".as_slice()
			);
			let _ = stop_tx.send(true);
			Result::Ok(())
		};

		tokio::select! {
			result = work => result,
			result = drive_connections(&mut drivers, &mut reconnects, &pool, 1, None) => {
				Err(io::Error::other(format!("Connection died during pings: {result:?}")).into())
			}
		}
	};

	timeout(Duration::from_secs(5), async {
		tokio::try_join!(serve, client)
	})
	.await??;
	Ok(())
}

#[tokio::test]
async fn ws_keepalive_ping_times_out_on_unresponsive_peer() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let server =
		Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?.wisp;
	let (done_tx, done_rx) = oneshot::channel();

	let serve = async {
		// Complete the Wisp handshake, then intentionally stop polling the server driver
		// so the server never reads or responds to WebSocket Ping frames.
		let (_mux, _driver) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		let _ = done_rx.await;
		Result::Ok(())
	};

	let client = async {
		let opts = WispOptions {
			v2: false,
			tcp_nodelay: true,
			ws_ping_interval: Some(Duration::from_millis(30)),
			ws_ping_timeout: Duration::from_millis(80),
		};
		let connection = connect_to_wisp_with_options(&server, opts).await?;
		let err = timeout(Duration::from_secs(2), connection.driver)
			.await?
			.expect_err("unresponsive peer must time out on keepalive ping");
		assert!(
			err.to_string().contains("timed out"),
			"unexpected error: {err}"
		);
		let _ = done_tx.send(());
		Result::Ok(())
	};

	timeout(Duration::from_secs(5), async {
		tokio::try_join!(serve, client)
	})
	.await??;
	Ok(())
}

#[tokio::test]
async fn relay_tcp_stream_preserves_response_after_local_half_close() -> Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let peer = listener.local_addr()?;
	let authority = peer.to_string();
	let server =
		Cli::try_parse_from(["whisper", "--url", &format!("ws://{authority}/wisp/")])?.wisp;
	let (stop_tx, mut stop_rx) = watch::channel(false);

	let serve = async {
		let (mux, driver) =
			accept_wisp_server(&listener, false, "/wisp/".into(), authority.clone()).await?;
		tokio::pin!(driver);
		loop {
			tokio::select! {
				_ = stop_rx.changed() => {
					let _ = tokio::join!(mux.close(), &mut driver);
					break;
				}
				_ = &mut driver => break,
				accepted = mux.server_new_stream() => {
					let Some((_, stream)) = accepted else { break };
					tokio::spawn(async move {
						let req = stream.read().await.expect("request payload");
						assert_eq!(req, b"GET / HTTP/1.0\r\n\r\n".as_slice());
						// Simulate server delay after the client has already called SHUT_WR.
						tokio::time::sleep(Duration::from_millis(50)).await;
						let _ = stream.write(b"HTTP/1.0 200 OK\r\n\r\nhello".to_vec()).await;
						let _ = stream.close(CloseReason::Voluntary).await;
					});
				}
			}
		}
		Result::Ok(())
	};

	let client = async {
		let connection = connect_to_wisp(&server, false).await?;
		let (pool, mut drivers) = split_connections(vec![connection]);
		let mut reconnects = JoinSet::new();

		let work = async {
			let mux = pool.pick().expect("active connection");
			let remote = mux
				.client_new_stream(StreamType::Tcp, "192.0.2.90".into(), 80)
				.await?;
			let (mut app, local) = tokio::io::duplex(4096);
			let relay = tokio::spawn(async move { relay_tcp_stream(local, remote).await });

			app.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
			// Half-close write side before reading response.
			app.shutdown().await?;

			let mut response = Vec::new();
			app.read_to_end(&mut response).await?;
			assert_eq!(response, b"HTTP/1.0 200 OK\r\n\r\nhello");
			relay.await??;

			let _ = stop_tx.send(true);
			Result::Ok(())
		};

		tokio::select! {
			result = work => result,
			result = drive_connections(&mut drivers, &mut reconnects, &pool, 1, None) => {
				Err(io::Error::other(format!("Client closed early: {result:?}")).into())
			}
		}
	};

	timeout(Duration::from_secs(5), async {
		tokio::try_join!(serve, client)
	})
	.await??;
	Ok(())
}
