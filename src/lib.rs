mod client;
#[cfg(unix)]
mod ffi;
mod tunnel;
pub mod util;
#[cfg(windows)]
mod windows;

pub use client::{
	run_client, Cli, ClientStatus, TunOptions, WispServer, DEFAULT_CONNECTIONS,
	DEFAULT_WS_PING_INTERVAL_SECS,
};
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
