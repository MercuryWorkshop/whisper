#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui;
use whisper::gui::{DesktopBackend, WhisperApp};
use whisper::settings::default_settings_path;

fn main() {
	#[cfg(windows)]
	match whisper::elevate_if_needed(false) {
		Ok(None) => (),
		Ok(Some(_)) => return,
		Err(err) if err.kind() == std::io::ErrorKind::Interrupted => return,
		Err(err) => startup_error(&format!("Could not request administrator approval: {err}")),
	}
	let options = eframe::NativeOptions {
		viewport: egui::ViewportBuilder::default()
			.with_inner_size([560.0, 520.0])
			.with_min_inner_size([360.0, 350.0]),
		..Default::default()
	};
	if let Err(err) = eframe::run_native(
		"Whisper",
		options,
		Box::new(|_| {
			Ok(Box::new(WhisperApp::new(
				DesktopBackend::new()?,
				default_settings_path(),
			)))
		}),
	) {
		startup_error(&format!("Could not open Whisper: {err}"));
	}
}

fn startup_error(message: &str) -> ! {
	#[cfg(windows)]
	{
		use windows_sys::{
			core::w,
			Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR},
		};
		let text: Vec<_> = message.encode_utf16().chain([0]).collect();
		unsafe {
			MessageBoxW(
				std::ptr::null_mut(),
				text.as_ptr(),
				w!("Whisper"),
				MB_ICONERROR,
			)
		};
	}
	#[cfg(not(windows))]
	eprintln!("{message}");
	std::process::exit(1);
}
