#[cfg(not(target_os = "android"))]
use std::path::PathBuf;
use std::{fs, io, path::Path};

use crate::{TunOptions, DEFAULT_CONNECTIONS, DEFAULT_WS_PING_INTERVAL_SECS};

const DEFAULT_DNS_STR: &str = "1.1.1.1";

/// Last-used GUI connection settings persisted across launches on desktop and Android.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedSettings {
	pub url: String,
	pub override_ip: bool,
	pub connect_ip: String,
	pub wisp_v2: bool,
	pub connections: usize,
	pub tcp_nodelay: bool,
	pub ws_ping: bool,
	pub ws_ping_interval: u64,
	pub tun_name: String,
	pub mtu: u16,
	pub no_auto_route: bool,
	pub dns: String,
}

impl Default for SavedSettings {
	fn default() -> Self {
		let tun = TunOptions::default();
		Self {
			url: String::new(),
			override_ip: false,
			connect_ip: String::new(),
			wisp_v2: false,
			connections: DEFAULT_CONNECTIONS,
			tcp_nodelay: true,
			ws_ping: true,
			ws_ping_interval: DEFAULT_WS_PING_INTERVAL_SECS,
			tun_name: String::new(),
			mtu: tun.mtu,
			no_auto_route: false,
			dns: DEFAULT_DNS_STR.into(),
		}
	}
}

impl SavedSettings {
	pub fn encode(&self) -> String {
		let mut out = String::new();
		push_line(&mut out, "url", &self.url);
		push_line(
			&mut out,
			"override_ip",
			if self.override_ip { "true" } else { "false" },
		);
		push_line(&mut out, "connect_ip", &self.connect_ip);
		push_line(
			&mut out,
			"wisp_v2",
			if self.wisp_v2 { "true" } else { "false" },
		);
		push_line(&mut out, "connections", &self.connections.to_string());
		push_line(
			&mut out,
			"tcp_nodelay",
			if self.tcp_nodelay { "true" } else { "false" },
		);
		push_line(
			&mut out,
			"ws_ping",
			if self.ws_ping { "true" } else { "false" },
		);
		push_line(
			&mut out,
			"ws_ping_interval",
			&self.ws_ping_interval.to_string(),
		);
		push_line(&mut out, "tun_name", &self.tun_name);
		push_line(&mut out, "mtu", &self.mtu.to_string());
		push_line(
			&mut out,
			"no_auto_route",
			if self.no_auto_route { "true" } else { "false" },
		);
		push_line(&mut out, "dns", &self.dns);
		out
	}

	pub fn decode(text: &str) -> Self {
		let mut settings = Self::default();
		for line in text.lines() {
			let line = line.trim_end_matches('\r');
			let Some((key, value)) = line.split_once('=') else {
				continue;
			};
			match key.trim() {
				"url" => settings.url = value.to_owned(),
				"override_ip" => {
					if let Ok(v) = value.parse() {
						settings.override_ip = v;
					}
				}
				"connect_ip" => settings.connect_ip = value.to_owned(),
				"wisp_v2" => {
					if let Ok(v) = value.parse() {
						settings.wisp_v2 = v;
					}
				}
				"connections" => {
					if let Ok(v) = value.parse::<usize>() {
						if v >= 1 {
							settings.connections = v;
						}
					}
				}
				"tcp_nodelay" => {
					if let Ok(v) = value.parse() {
						settings.tcp_nodelay = v;
					}
				}
				"ws_ping" => {
					if let Ok(v) = value.parse() {
						settings.ws_ping = v;
					}
				}
				"ws_ping_interval" => {
					if let Ok(v) = value.parse::<u64>() {
						if v >= 1 {
							settings.ws_ping_interval = v;
						}
					}
				}
				"tun_name" => settings.tun_name = value.to_owned(),
				"mtu" => {
					if let Ok(v) = value.parse::<u16>() {
						if v >= 576 {
							settings.mtu = v;
						}
					}
				}
				"no_auto_route" => {
					if let Ok(v) = value.parse() {
						settings.no_auto_route = v;
					}
				}
				"dns" if !value.trim().is_empty() => settings.dns = value.to_owned(),
				_ => {}
			}
		}
		settings
	}

	pub fn load(path: &Path) -> Self {
		match fs::read_to_string(path) {
			Ok(contents) => Self::decode(&contents),
			Err(_) => Self::default(),
		}
	}

	pub fn save(&self, path: &Path) -> io::Result<()> {
		if let Some(parent) = path.parent() {
			fs::create_dir_all(parent)?;
		}
		fs::write(path, self.encode())
	}
}

fn push_line(out: &mut String, key: &str, value: &str) {
	out.push_str(key);
	out.push('=');
	for ch in value.chars() {
		if ch != '\r' && ch != '\n' {
			out.push(ch);
		}
	}
	out.push('\n');
}

/// Default settings file path for desktop platforms.
#[cfg(not(target_os = "android"))]
pub fn default_settings_path() -> Option<PathBuf> {
	#[cfg(windows)]
	{
		std::env::var_os("APPDATA")
			.or_else(|| std::env::var_os("LOCALAPPDATA"))
			.map(|dir| PathBuf::from(dir).join("Whisper").join("settings.conf"))
	}
	#[cfg(target_os = "macos")]
	{
		std::env::var_os("HOME").map(|home| {
			PathBuf::from(home)
				.join("Library")
				.join("Application Support")
				.join("Whisper")
				.join("settings.conf")
		})
	}
	#[cfg(all(unix, not(target_os = "macos")))]
	{
		std::env::var_os("XDG_CONFIG_HOME")
			.map(PathBuf::from)
			.or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
			.map(|dir| dir.join("whisper").join("settings.conf"))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn settings_encode_decode_round_trip() {
		let original = SavedSettings {
			url: "wss://wisp.example.org:8443/wisp/?token=abc=123".into(),
			override_ip: true,
			connect_ip: "203.0.113.10".into(),
			wisp_v2: true,
			connections: 3,
			tcp_nodelay: false,
			ws_ping: false,
			ws_ping_interval: 45,
			tun_name: "whisper0".into(),
			mtu: 1400,
			no_auto_route: true,
			dns: "9.9.9.9".into(),
		};
		let encoded = original.encode();
		let decoded = SavedSettings::decode(&encoded);
		assert_eq!(decoded, original);
	}

	#[test]
	fn settings_decode_ignores_invalid_and_unknown_values() {
		let text = "\
url=ws://example.org/wisp/
connections=0
mtu=100
ws_ping_interval=0
unknown_key=ignored
malformed_line
";
		let decoded = SavedSettings::decode(text);
		assert_eq!(decoded.url, "ws://example.org/wisp/");
		assert_eq!(decoded.connections, DEFAULT_CONNECTIONS);
		assert_eq!(decoded.mtu, 1500);
		assert_eq!(decoded.ws_ping_interval, DEFAULT_WS_PING_INTERVAL_SECS);
	}

	#[test]
	fn settings_save_and_load_file() {
		let dir =
			std::env::temp_dir().join(format!("whisper_settings_test_{}", std::process::id()));
		let path = dir.join("nested").join("settings.conf");
		let settings = SavedSettings {
			url: "wss://example.org/wisp/".into(),
			connections: 7,
			..SavedSettings::default()
		};
		settings.save(&path).unwrap();
		assert_eq!(SavedSettings::load(&path), settings);
		let _ = fs::remove_dir_all(&dir);
	}
}
