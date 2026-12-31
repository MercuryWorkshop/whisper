use std::{
	io,
	sync::{mpsc as ui_channel, Mutex as StdMutex, OnceLock},
};

use android_activity::AndroidApp;
use eframe::egui;
use jni::{
	jni_sig, jni_str,
	objects::{JClass, JObject, JString, JValue},
	sys::jint,
	EnvUnowned, JavaVM,
};
use log::LevelFilter;
use tokio::{
	runtime::{Builder, Runtime},
	sync::mpsc,
};
use tun_rs::AsyncDevice;

use crate::{
	gui::{GuiEvent, TunnelBackend, WhisperApp},
	run_client_on_tun, Cli, Result, WhisperEvent,
};

struct PendingSession {
	opts: Cli,
	tx: ui_channel::Sender<GuiEvent>,
	ctx: egui::Context,
}

struct RunningSession {
	stop: mpsc::UnboundedSender<WhisperEvent>,
}

enum AndroidVpnState {
	Idle,
	Pending(PendingSession),
	Running(RunningSession),
}

static VPN_STATE: StdMutex<AndroidVpnState> = StdMutex::new(AndroidVpnState::Idle);
static RUNTIME: OnceLock<io::Result<Runtime>> = OnceLock::new();

fn runtime() -> Result<&'static Runtime> {
	RUNTIME
		.get_or_init(|| Builder::new_multi_thread().enable_all().build())
		.as_ref()
		.map_err(|err| io::Error::new(err.kind(), err.to_string()).into())
}

struct AndroidBackend {
	app: AndroidApp,
}

impl AndroidBackend {
	fn new(app: AndroidApp) -> Self {
		Self { app }
	}
}

impl TunnelBackend for AndroidBackend {
	fn start(
		&mut self,
		opts: Cli,
		tx: ui_channel::Sender<GuiEvent>,
		ctx: egui::Context,
	) -> Result<()> {
		opts.wisp.uses_tls()?;
		if opts.connections == 0 {
			return Err(io::Error::new(
				io::ErrorKind::InvalidInput,
				"Connection count must be at least 1",
			)
			.into());
		}
		if opts.tun.mtu < 576 {
			return Err(io::Error::new(
				io::ErrorKind::InvalidInput,
				"TUN MTU must be at least 576 bytes",
			)
			.into());
		}

		let mtu = i32::from(opts.tun.mtu);
		let dns = opts.tun.dns.to_string();
		{
			let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
			if !matches!(*state, AndroidVpnState::Idle) {
				return Err(io::Error::other("VPN session is already active").into());
			}
			*state = AndroidVpnState::Pending(PendingSession { opts, tx, ctx });
		}

		if let Err(err) = call_request_vpn_start(&self.app, mtu, &dns) {
			let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
			*state = AndroidVpnState::Idle;
			return Err(err);
		}
		Ok(())
	}

	fn stop(&mut self) {
		let pending = {
			let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
			match std::mem::replace(&mut *state, AndroidVpnState::Idle) {
				AndroidVpnState::Running(running) => {
					let _ = running.stop.send(WhisperEvent::EndFut);
					*state = AndroidVpnState::Running(running);
					None
				}
				AndroidVpnState::Pending(pending) => Some(pending),
				AndroidVpnState::Idle => None,
			}
		};
		if let Some(pending) = pending {
			let _ = pending.tx.send(GuiEvent::Finished(Ok(())));
			pending.ctx.request_repaint();
		}
		if let Err(err) = call_request_vpn_stop(&self.app) {
			log::warn!("Could not notify Android VPN service to stop: {err}");
		}
	}
}

fn call_request_vpn_start(app: &AndroidApp, mtu: i32, dns: &str) -> Result<()> {
	let vm = JavaVM::singleton()?;
	vm.attach_current_thread(|env| -> std::result::Result<(), jni::errors::Error> {
		let activity = unsafe { JObject::from_raw(env, app.activity_as_ptr().cast()) };
		let j_dns = JString::from_str(env, dns)?;
		env.call_method(
			&activity,
			jni_str!("requestVpnStart"),
			jni_sig!("(ILjava/lang/String;)V"),
			&[JValue::Int(mtu), JValue::Object(&j_dns)],
		)?;
		Ok(())
	})?;
	Ok(())
}

fn call_request_vpn_stop(app: &AndroidApp) -> Result<()> {
	let vm = JavaVM::singleton()?;
	vm.attach_current_thread(|env| -> std::result::Result<(), jni::errors::Error> {
		let activity = unsafe { JObject::from_raw(env, app.activity_as_ptr().cast()) };
		env.call_method(&activity, jni_str!("requestVpnStop"), jni_sig!("()V"), &[])?;
		Ok(())
	})?;
	Ok(())
}

#[no_mangle]
pub extern "system" fn Java_org_mercuryworkshop_whisper_WhisperVpnService_nativeOnTunReady<
	'caller,
>(
	mut unowned_env: EnvUnowned<'caller>,
	_class: JClass<'caller>,
	fd: jint,
) {
	let outcome = unowned_env.with_env(|_env| -> std::result::Result<(), jni::errors::Error> {
		let pending = {
			let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
			match std::mem::replace(&mut *state, AndroidVpnState::Idle) {
				AndroidVpnState::Pending(pending) => Some(pending),
				other => {
					*state = other;
					None
				}
			}
		};

		let Some(pending) = pending else {
			if let Ok(rt) = runtime() {
				rt.spawn(async move {
					let _ = unsafe { AsyncDevice::from_fd(fd) };
				});
			}
			return Ok(());
		};

		let rt = match runtime() {
			Ok(rt) => rt,
			Err(err) => {
				let _ = pending.tx.send(GuiEvent::Finished(Err(err)));
				pending.ctx.request_repaint();
				return Ok(());
			}
		};

		let (stop_tx, stop_rx) = mpsc::unbounded_channel();
		{
			let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
			*state = AndroidVpnState::Running(RunningSession { stop: stop_tx });
		}

		rt.spawn(async move {
			let result = match unsafe { AsyncDevice::from_fd(fd) } {
				Ok(tun) => {
					let status_tx = pending.tx.clone();
					let status_ctx = pending.ctx.clone();
					run_client_on_tun(pending.opts, tun, stop_rx, move |status| {
						let _ = status_tx.send(GuiEvent::Status(status));
						status_ctx.request_repaint();
					})
					.await
				}
				Err(err) => Err(err.into()),
			};
			{
				let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
				*state = AndroidVpnState::Idle;
			}
			let _ = pending.tx.send(GuiEvent::Finished(result));
			pending.ctx.request_repaint();
		});
		Ok(())
	});
	outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>();
}

#[no_mangle]
pub extern "system" fn Java_org_mercuryworkshop_whisper_WhisperVpnService_nativeOnVpnDenied<
	'caller,
>(
	mut unowned_env: EnvUnowned<'caller>,
	_class: JClass<'caller>,
) {
	let outcome = unowned_env.with_env(|_env| -> std::result::Result<(), jni::errors::Error> {
		let pending = {
			let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
			match std::mem::replace(&mut *state, AndroidVpnState::Idle) {
				AndroidVpnState::Pending(pending) => Some(pending),
				other => {
					*state = other;
					None
				}
			}
		};
		if let Some(pending) = pending {
			let _ = pending
				.tx
				.send(GuiEvent::Finished(Err("VPN permission was denied".into())));
			pending.ctx.request_repaint();
		}
		Ok(())
	});
	outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>();
}

#[no_mangle]
pub extern "system" fn Java_org_mercuryworkshop_whisper_WhisperVpnService_nativeOnVpnError<
	'caller,
>(
	mut unowned_env: EnvUnowned<'caller>,
	_class: JClass<'caller>,
	message: JString<'caller>,
) {
	let outcome = unowned_env.with_env(|_env| -> std::result::Result<(), jni::errors::Error> {
		let msg = message.to_string();
		let pending = {
			let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
			match std::mem::replace(&mut *state, AndroidVpnState::Idle) {
				AndroidVpnState::Pending(pending) => Some(pending),
				other => {
					*state = other;
					None
				}
			}
		};
		if let Some(pending) = pending {
			let _ = pending.tx.send(GuiEvent::Finished(Err(msg.into())));
			pending.ctx.request_repaint();
		}
		Ok(())
	});
	outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>();
}

#[no_mangle]
pub extern "system" fn Java_org_mercuryworkshop_whisper_WhisperVpnService_nativeOnVpnRevoked<
	'caller,
>(
	mut unowned_env: EnvUnowned<'caller>,
	_class: JClass<'caller>,
) {
	let outcome = unowned_env.with_env(|_env| -> std::result::Result<(), jni::errors::Error> {
		let pending = {
			let mut state = VPN_STATE.lock().unwrap_or_else(|err| err.into_inner());
			match std::mem::replace(&mut *state, AndroidVpnState::Idle) {
				AndroidVpnState::Running(running) => {
					let _ = running.stop.send(WhisperEvent::EndFut);
					*state = AndroidVpnState::Running(running);
					None
				}
				AndroidVpnState::Pending(pending) => Some(pending),
				AndroidVpnState::Idle => None,
			}
		};
		if let Some(pending) = pending {
			let _ = pending.tx.send(GuiEvent::Finished(Ok(())));
			pending.ctx.request_repaint();
		}
		Ok(())
	});
	outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>();
}

#[no_mangle]
pub fn android_main(app: AndroidApp) {
	android_logger::init_once(
		android_logger::Config::default()
			.with_tag("Whisper")
			.with_max_level(LevelFilter::Info),
	);
	let settings_path = app
		.internal_data_path()
		.map(|dir| dir.join("settings.conf"));
	let mut options = eframe::NativeOptions::default();
	options.android_app = Some(app.clone());
	if let Err(err) = eframe::run_native(
		"Whisper",
		options,
		Box::new(move |_| {
			Ok(Box::new(WhisperApp::new(
				AndroidBackend::new(app),
				settings_path,
			)))
		}),
	) {
		log::error!("Could not run Whisper Android UI: {err}");
	}
}
