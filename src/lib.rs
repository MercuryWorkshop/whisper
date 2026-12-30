mod client;
#[cfg(unix)]
mod ffi;
mod tunnel;
pub mod util;
#[cfg(windows)]
mod windows;

pub use client::{run_client, Cli, TunOptions, WispServer, DEFAULT_CONNECTIONS};
pub use tunnel::start_whisper;
#[cfg(windows)]
pub use windows::elevate_if_needed;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug, Clone, Copy)]
pub enum WhisperEvent {
	EndFut,
}
