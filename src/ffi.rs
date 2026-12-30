use std::{
	ffi::{c_char, c_int, c_ushort, CStr, CString},
	io,
	net::SocketAddr,
	ptr,
	sync::{Arc, OnceLock},
	time::Duration,
};

use log::LevelFilter;
use tokio::{
	runtime::{Builder, Runtime},
	sync::{mpsc, Mutex},
	time::timeout,
};
use tun_rs::AsyncDevice;

use crate::{
	start_whisper_with_reconnect,
	util::{connect_to_wisp, connect_to_wisp_pool, WispConnection},
	ReconnectConfig, Reconnector, WhisperEvent, WispServer, DEFAULT_CONNECTIONS,
};

enum State {
	Initialized {
		connections: Vec<WispConnection>,
		server: WispServer,
		tun: AsyncDevice,
		mtu: u16,
	},
	Running {
		peer: SocketAddr,
		stop: Option<mpsc::UnboundedSender<WhisperEvent>>,
	},
}

static WHISPER: Mutex<Option<State>> = Mutex::const_new(None);
static RUNTIME: OnceLock<io::Result<Runtime>> = OnceLock::new();

fn runtime() -> Option<&'static Runtime> {
	RUNTIME
		.get_or_init(|| Builder::new_multi_thread().enable_all().build())
		.as_ref()
		.ok()
}

#[no_mangle]
pub extern "C" fn whisper_init_logging(app_name: *const c_char) -> bool {
	if app_name.is_null() {
		return false;
	}
	#[cfg(any(target_os = "android", target_os = "ios"))]
	let app_name = unsafe { CStr::from_ptr(app_name) }.to_string_lossy();
	#[cfg(target_os = "ios")]
	return oslog::OsLogger::new(&app_name)
		.level_filter(LevelFilter::Info)
		.init()
		.is_ok();
	#[cfg(target_os = "android")]
	{
		android_logger::init_once(
			android_logger::Config::default()
				.with_tag(app_name.as_bytes())
				.with_max_level(LevelFilter::Info),
		);
		true
	}
	#[cfg(not(any(target_os = "android", target_os = "ios")))]
	return simplelog::SimpleLogger::init(LevelFilter::Info, simplelog::Config::default()).is_ok();
}

#[no_mangle]
pub extern "C" fn whisper_init(fd: c_int, ws: *const c_char, mtu: c_ushort) -> bool {
	if ws.is_null() || mtu < 576 {
		return false;
	}
	let Ok(url) = unsafe { CStr::from_ptr(ws) }.to_string_lossy().parse() else {
		return false;
	};
	let Some(runtime) = runtime() else {
		return false;
	};
	runtime.block_on(async {
		let mut state = WHISPER.lock().await;
		if state.is_some() {
			return false;
		}
		let server = WispServer {
			url,
			connect_ip: None,
			http_host: None,
		};
		let Ok(Ok(connections)) = timeout(
			Duration::from_secs(20),
			connect_to_wisp_pool(&server, false, DEFAULT_CONNECTIONS),
		)
		.await
		else {
			return false;
		};
		let pinned = WispServer {
			url: server.url,
			connect_ip: Some(connections[0].peer_addr.ip()),
			http_host: server.http_host,
		};
		// The caller transfers ownership of the TUN descriptor to Whisper.
		let Ok(tun) = (unsafe { AsyncDevice::from_fd(fd) }) else {
			return false;
		};
		*state = Some(State::Initialized {
			connections,
			server: pinned,
			tun,
			mtu,
		});
		true
	})
}

#[no_mangle]
pub extern "C" fn whisper_get_ws_ip() -> *mut c_char {
	let Some(runtime) = runtime() else {
		return ptr::null_mut();
	};
	runtime.block_on(async {
		let state = WHISPER.lock().await;
		let peer = match &*state {
			Some(State::Initialized { connections, .. }) => connections[0].peer_addr,
			Some(State::Running { peer, .. }) => *peer,
			None => return ptr::null_mut(),
		};
		CString::new(peer.ip().to_string()).map_or(ptr::null_mut(), CString::into_raw)
	})
}

#[no_mangle]
pub extern "C" fn whisper_free(s: *mut c_char) {
	if !s.is_null() {
		drop(unsafe { CString::from_raw(s) });
	}
}

#[no_mangle]
pub extern "C" fn whisper_start() -> bool {
	let Some(runtime) = runtime() else {
		return false;
	};
	runtime.block_on(async {
		let mut state = WHISPER.lock().await;
		if !matches!(*state, Some(State::Initialized { .. })) {
			return false;
		}
		let Some(State::Initialized {
			connections,
			server,
			tun,
			mtu,
		}) = state.take()
		else {
			unreachable!()
		};
		let (tx, mut rx) = mpsc::unbounded_channel();
		*state = Some(State::Running {
			peer: connections[0].peer_addr,
			stop: Some(tx),
		});
		drop(state);
		let reconnect_server = Arc::new(server);
		let reconnector: Reconnector = Arc::new(move || {
			let server = reconnect_server.clone();
			Box::pin(async move { connect_to_wisp(&server, false).await })
		});
		let mut reconnect = ReconnectConfig::new(reconnector);
		reconnect.max_empty_failures = 0;
		let result =
			start_whisper_with_reconnect(connections, &tun, mtu, &mut rx, Some(reconnect)).await;
		drop(tun);
		*WHISPER.lock().await = None;
		if let Err(err) = &result {
			log::error!("Whisper tunnel ended: {err}");
		}
		result.is_ok()
	})
}

#[no_mangle]
pub extern "C" fn whisper_stop() -> bool {
	let Some(runtime) = runtime() else {
		return false;
	};
	runtime.block_on(async {
		let mut state = WHISPER.lock().await;
		if let Some(State::Running { stop, .. }) = &mut *state {
			return stop
				.take()
				.is_some_and(|tx| tx.send(WhisperEvent::EndFut).is_ok());
		}
		false
	})
}
