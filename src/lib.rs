#[cfg(all(target_os = "android", feature = "android"))]
mod android;
mod client;
#[cfg(unix)]
mod ffi;
#[cfg(any(feature = "gui", feature = "android"))]
pub mod gui;
pub mod settings;
mod tunnel;
pub mod util;
#[cfg(windows)]
mod windows;

#[cfg(not(target_os = "android"))]
pub use client::run_client;
pub use client::{
	run_client_on_tun, Cli, ClientStatus, TunOptions, WispServer, DEFAULT_CONNECTIONS,
	DEFAULT_WS_PING_INTERVAL_SECS,
};
pub use settings::SavedSettings;
pub use tunnel::{
	start_whisper, start_whisper_with_reconnect, BoxedConnectFuture, PoolChangeCallback,
	ReconnectConfig, Reconnector, DEFAULT_RECONNECT_INITIAL_DELAY, DEFAULT_RECONNECT_MAX_DELAY,
};
pub use util::{WispOptions, DEFAULT_WS_PING_INTERVAL, DEFAULT_WS_PING_TIMEOUT};
#[cfg(windows)]
pub use windows::elevate_if_needed;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug, Clone, Copy)]
pub enum WhisperEvent {
	EndFut,
}
