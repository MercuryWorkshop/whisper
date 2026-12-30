#![cfg_attr(windows, windows_subsystem = "windows")]

use std::{net::SocketAddr, sync::mpsc as ui_channel, time::Duration};

use eframe::egui;
use tokio::{runtime::Runtime, sync::mpsc};
use whisper::{run_client, Cli, Result, TunOptions, WhisperEvent, WispServer, DEFAULT_CONNECTIONS};

enum Event {
	Connected(SocketAddr, usize),
	Finished(Result<()>),
}

struct WhisperApp {
	runtime: Runtime,
	url: String,
	override_ip: bool,
	connect_ip: String,
	wisp_v2: bool,
	connections: usize,
	tun_name: String,
	tun: TunOptions,
	#[cfg(windows)]
	dns: String,
	stop: Option<mpsc::UnboundedSender<WhisperEvent>>,
	events: Option<ui_channel::Receiver<Event>>,
	status: String,
	failed: bool,
	closing: bool,
}

impl WhisperApp {
	fn new() -> std::io::Result<Self> {
		let tun = TunOptions::default();
		Ok(Self {
			runtime: Runtime::new()?,
			url: String::new(),
			override_ip: false,
			connect_ip: String::new(),
			wisp_v2: false,
			connections: DEFAULT_CONNECTIONS,
			tun_name: String::new(),
			#[cfg(windows)]
			dns: tun.dns.to_string(),
			tun,
			stop: None,
			events: None,
			status: "Disconnected".into(),
			failed: false,
			closing: false,
		})
	}

	fn options(&self) -> Result<Cli> {
		let url = self
			.url
			.trim()
			.parse()
			.map_err(|err| format!("Invalid Wisp URL: {err}"))?;
		let connect_ip = if self.override_ip {
			Some(
				self.connect_ip
					.trim()
					.parse()
					.map_err(|_| "Connect IP must be an IPv4 or IPv6 address")?,
			)
		} else {
			None
		};
		let name = self.tun_name.trim();
		Ok(Cli {
			wisp: WispServer {
				url,
				connect_ip,
				http_host: None,
			},
			wisp_v2: self.wisp_v2,
			connections: self.connections,
			cf: false,
			tun: TunOptions {
				tun: (!name.is_empty()).then(|| name.to_owned()),
				mtu: self.tun.mtu,
				#[cfg(windows)]
				no_auto_route: self.tun.no_auto_route,
				#[cfg(windows)]
				dns: if self.tun.no_auto_route {
					self.tun.dns
				} else {
					self.dns
						.trim()
						.parse()
						.map_err(|_| "DNS server must be an IPv4 address")?
				},
				..TunOptions::default()
			},
		})
	}

	fn connect(&mut self, ctx: &egui::Context) -> Result<()> {
		let opts = self.options()?;
		let connections = opts.connections;
		let (stop, rx) = mpsc::unbounded_channel();
		let (tx, events) = ui_channel::channel();
		let ctx = ctx.clone();
		self.runtime.spawn(async move {
			let result = run_client(opts, rx, |peer| {
				let _ = tx.send(Event::Connected(peer, connections));
				ctx.request_repaint();
			})
			.await;
			let _ = tx.send(Event::Finished(result));
			ctx.request_repaint();
		});
		self.events = Some(events);
		self.stop = Some(stop);
		self.failed = false;
		self.status = "Connecting…".into();
		Ok(())
	}

	fn disconnect(&mut self) {
		if let Some(stop) = self.stop.take() {
			let _ = stop.send(WhisperEvent::EndFut);
			self.status = "Disconnecting…".into();
		}
	}

	fn finish(&mut self, result: Result<()>, ctx: &egui::Context) {
		self.events = None;
		self.stop = None;
		self.failed = result.is_err();
		self.status = match result {
			Ok(()) => "Disconnected".into(),
			Err(err) => err.to_string(),
		};
		if self.closing {
			ctx.send_viewport_cmd(egui::ViewportCommand::Close);
		}
	}
}

impl eframe::App for WhisperApp {
	fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
		if self.events.is_some() && ctx.input(|input| input.viewport().close_requested()) {
			ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
			self.closing = true;
			self.disconnect();
		}
		while let Some(events) = &self.events {
			match events.try_recv() {
				Ok(Event::Connected(peer, 1)) if self.stop.is_some() => {
					self.status = format!("Connected to {peer}")
				}
				Ok(Event::Connected(peer, count)) if self.stop.is_some() => {
					self.status = format!("Connected to {peer} ({count} connections)")
				}
				Ok(Event::Connected(_, _)) => (),
				Ok(Event::Finished(result)) => self.finish(result, ctx),
				Err(ui_channel::TryRecvError::Empty) => break,
				Err(ui_channel::TryRecvError::Disconnected) => {
					self.finish(Err("Tunnel worker stopped unexpectedly".into()), ctx)
				}
			}
		}
		if self.events.is_some() {
			ctx.request_repaint_after(Duration::from_millis(250));
		}
	}

	fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
		egui::CentralPanel::default().show(ui, |ui| {
			egui::ScrollArea::vertical().show(ui, |ui| {
				ui.heading("Whisper");
				ui.label("Connect a TUN interface to a Wisp server.");
				ui.add_space(12.0);
				ui.add_enabled_ui(self.events.is_none(), |ui| {
					text_field(
						ui,
						"Wisp server URL",
						&mut self.url,
						"wss://example.org/wisp/",
					);
					ui.checkbox(&mut self.wisp_v2, "Wisp v2 (UDP extension)");
					ui.horizontal(|ui| {
						ui.label("Connections");
						ui.add(egui::DragValue::new(&mut self.connections).range(1..=u16::MAX));
					});
					ui.checkbox(&mut self.override_ip, "Override server IP");
					if self.override_ip {
						ui.indent("server_ip_override", |ui| {
							ui.small("Connect to this IP and keep the hostname in the URL.");
							text_field(ui, "Connect IP", &mut self.connect_ip, "203.0.113.10");
						});
					}
					ui.add_space(6.0);
					ui.collapsing("TUN settings", |ui| {
						text_field(ui, "Interface name", &mut self.tun_name, "Automatic");
						ui.horizontal(|ui| {
							ui.label("MTU");
							ui.add(egui::DragValue::new(&mut self.tun.mtu).range(576..=u16::MAX));
						});
						#[cfg(windows)]
						{
							let mut auto_route = !self.tun.no_auto_route;
							ui.checkbox(
								&mut auto_route,
								"Route default IPv4 traffic through Whisper",
							);
							self.tun.no_auto_route = !auto_route;
							if auto_route {
								text_field(ui, "DNS server", &mut self.dns, "1.1.1.1");
							}
						}
					});
				});
				ui.add_space(12.0);
				if self.events.is_none() {
					if ui.button("Connect").clicked() {
						if let Err(err) = self.connect(ui.ctx()) {
							self.finish(Err(err), ui.ctx());
						}
					}
				} else if ui
					.add_enabled(self.stop.is_some(), egui::Button::new("Disconnect"))
					.clicked()
				{
					self.disconnect();
				}
				if self.failed {
					ui.colored_label(ui.visuals().error_fg_color, &self.status);
				} else {
					ui.label(&self.status);
				}
				#[cfg(windows)]
				{
					ui.add_space(8.0);
					ui.hyperlink_to("Get Wintun for Windows", "https://www.wintun.net/");
					ui.small("Place the matching wintun.dll beside Whisper.");
				}
			});
		});
	}
}

fn text_field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
	ui.add_space(4.0);
	let label = ui.label(label);
	ui.add(
		egui::TextEdit::singleline(value)
			.hint_text(hint)
			.desired_width(f32::INFINITY),
	)
	.labelled_by(label.id);
}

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
		Box::new(|_| Ok(Box::new(WhisperApp::new()?))),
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
