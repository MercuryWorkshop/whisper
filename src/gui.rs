use std::{path::PathBuf, sync::mpsc as ui_channel, time::Duration};

use eframe::egui;

use crate::{settings::SavedSettings, Cli, ClientStatus, Result, TunOptions, WispServer};

pub enum GuiEvent {
	Status(ClientStatus),
	Finished(Result<()>),
}

pub trait TunnelBackend: Send {
	fn start(
		&mut self,
		opts: Cli,
		tx: ui_channel::Sender<GuiEvent>,
		ctx: egui::Context,
	) -> Result<()>;
	fn stop(&mut self);
}

#[cfg(not(target_os = "android"))]
pub struct DesktopBackend {
	runtime: tokio::runtime::Runtime,
	stop: Option<tokio::sync::mpsc::UnboundedSender<crate::WhisperEvent>>,
}

#[cfg(not(target_os = "android"))]
impl DesktopBackend {
	pub fn new() -> std::io::Result<Self> {
		Ok(Self {
			runtime: tokio::runtime::Runtime::new()?,
			stop: None,
		})
	}
}

#[cfg(not(target_os = "android"))]
impl TunnelBackend for DesktopBackend {
	fn start(
		&mut self,
		opts: Cli,
		tx: ui_channel::Sender<GuiEvent>,
		ctx: egui::Context,
	) -> Result<()> {
		let (stop, rx) = tokio::sync::mpsc::unbounded_channel();
		self.runtime.spawn(async move {
			let status_tx = tx.clone();
			let status_ctx = ctx.clone();
			let result = crate::run_client(opts, rx, move |status| {
				let _ = status_tx.send(GuiEvent::Status(status));
				status_ctx.request_repaint();
			})
			.await;
			let _ = tx.send(GuiEvent::Finished(result));
			ctx.request_repaint();
		});
		self.stop = Some(stop);
		Ok(())
	}

	fn stop(&mut self) {
		if let Some(stop) = self.stop.take() {
			let _ = stop.send(crate::WhisperEvent::EndFut);
		}
	}
}

pub struct WhisperApp<B: TunnelBackend> {
	backend: B,
	settings_path: Option<PathBuf>,
	url: String,
	override_ip: bool,
	connect_ip: String,
	wisp_v2: bool,
	connections: usize,
	tcp_nodelay: bool,
	ws_ping: bool,
	ws_ping_interval: u64,
	tun_name: String,
	tun: TunOptions,
	dns: String,
	active: bool,
	stopping: bool,
	events: Option<ui_channel::Receiver<GuiEvent>>,
	status: String,
	failed: bool,
	closing: bool,
}

impl<B: TunnelBackend> WhisperApp<B> {
	pub fn new(backend: B, settings_path: Option<PathBuf>) -> Self {
		let saved = settings_path
			.as_deref()
			.map(SavedSettings::load)
			.unwrap_or_default();
		#[cfg_attr(not(windows), allow(unused_mut))]
		let mut tun = TunOptions {
			mtu: saved.mtu,
			..TunOptions::default()
		};
		#[cfg(windows)]
		{
			tun.no_auto_route = saved.no_auto_route;
			if let Ok(dns) = saved.dns.trim().parse() {
				tun.dns = dns;
			}
		}
		Self {
			backend,
			settings_path,
			url: saved.url,
			override_ip: saved.override_ip,
			connect_ip: saved.connect_ip,
			wisp_v2: saved.wisp_v2,
			connections: saved.connections,
			tcp_nodelay: saved.tcp_nodelay,
			ws_ping: saved.ws_ping,
			ws_ping_interval: saved.ws_ping_interval,
			tun_name: saved.tun_name,
			tun,
			dns: saved.dns,
			active: false,
			stopping: false,
			events: None,
			status: "Disconnected".into(),
			failed: false,
			closing: false,
		}
	}

	fn snapshot_settings(&self) -> SavedSettings {
		SavedSettings {
			url: self.url.clone(),
			override_ip: self.override_ip,
			connect_ip: self.connect_ip.clone(),
			wisp_v2: self.wisp_v2,
			connections: self.connections,
			tcp_nodelay: self.tcp_nodelay,
			ws_ping: self.ws_ping,
			ws_ping_interval: self.ws_ping_interval,
			tun_name: self.tun_name.clone(),
			mtu: self.tun.mtu,
			#[cfg(windows)]
			no_auto_route: self.tun.no_auto_route,
			#[cfg(not(windows))]
			no_auto_route: false,
			dns: self.dns.clone(),
		}
	}

	fn save_settings(&self) {
		if let Some(path) = &self.settings_path {
			if let Err(err) = self.snapshot_settings().save(path) {
				log::warn!("Could not save Whisper settings: {err}");
			}
		}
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
		#[cfg(any(windows, target_os = "android"))]
		let dns_addr: std::net::Ipv4Addr = self
			.dns
			.trim()
			.parse()
			.map_err(|_| "DNS server must be an IPv4 address")?;
		Ok(Cli {
			wisp: WispServer {
				url,
				connect_ip,
				http_host: None,
			},
			wisp_v2: self.wisp_v2,
			connections: self.connections,
			no_tcp_nodelay: !self.tcp_nodelay,
			no_ws_ping: !self.ws_ping,
			ws_ping_interval: self.ws_ping_interval,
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
					dns_addr
				},
				#[cfg(target_os = "android")]
				dns: dns_addr,
				..TunOptions::default()
			},
		})
	}

	fn connect(&mut self, ctx: &egui::Context) -> Result<()> {
		let opts = self.options()?;
		self.save_settings();
		let (tx, events) = ui_channel::channel();
		self.backend.start(opts, tx, ctx.clone())?;
		self.events = Some(events);
		self.active = true;
		self.stopping = false;
		self.failed = false;
		self.status = "Connecting…".into();
		Ok(())
	}

	fn disconnect(&mut self) {
		if self.active && !self.stopping {
			self.stopping = true;
			self.backend.stop();
			self.status = "Disconnecting…".into();
		}
	}

	fn finish(&mut self, result: Result<()>, ctx: &egui::Context) {
		self.events = None;
		self.active = false;
		self.stopping = false;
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

impl<B: TunnelBackend> Drop for WhisperApp<B> {
	fn drop(&mut self) {
		self.save_settings();
	}
}

impl<B: TunnelBackend> eframe::App for WhisperApp<B> {
	fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
		if self.events.is_some() && ctx.input(|input| input.viewport().close_requested()) {
			ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
			self.closing = true;
			self.disconnect();
		}
		while let Some(events) = &self.events {
			match events.try_recv() {
				Ok(GuiEvent::Status(status)) if !self.stopping => match status {
					ClientStatus::Connecting => {
						self.failed = false;
						self.status = "Connecting…".into();
					}
					ClientStatus::Connected {
						peer,
						active: 1,
						total: 1,
					} => {
						self.failed = false;
						self.status = format!("Connected to {peer}");
					}
					ClientStatus::Connected {
						peer,
						active,
						total,
					} if active == total => {
						self.failed = false;
						self.status = format!("Connected to {peer} ({total} connections)");
					}
					ClientStatus::Connected {
						peer,
						active: 0,
						total,
					} => {
						self.failed = true;
						self.status = format!("Reconnecting to {peer} (0/{total} connections)…");
					}
					ClientStatus::Connected {
						peer,
						active,
						total,
					} => {
						self.failed = false;
						self.status = format!(
							"Connected to {peer} ({active}/{total} connections, reconnecting…)"
						);
					}
					ClientStatus::Reconnecting { error, delay } => {
						self.failed = true;
						self.status =
							format!("Reconnecting in {:.1}s ({error})", delay.as_secs_f32());
					}
				},
				Ok(GuiEvent::Status(_)) => (),
				Ok(GuiEvent::Finished(result)) => self.finish(result, ctx),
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
				#[cfg(target_os = "android")]
				ui.add_space(36.0);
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
						#[cfg(not(target_os = "android"))]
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
						#[cfg(target_os = "android")]
						{
							text_field(ui, "DNS server", &mut self.dns, "1.1.1.1");
						}
					});
					ui.collapsing("Advanced", |ui| {
						ui.checkbox(
							&mut self.tcp_nodelay,
							"TCP_NODELAY (disable Nagle's algorithm)",
						);
						ui.checkbox(&mut self.ws_ping, "WebSocket keepalive pings");
						if self.ws_ping {
							ui.indent("ws_ping_options", |ui| {
								ui.horizontal(|ui| {
									ui.label("Ping interval (seconds)");
									ui.add(
										egui::DragValue::new(&mut self.ws_ping_interval)
											.range(1..=3600),
									);
								});
							});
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
					.add_enabled(!self.stopping, egui::Button::new("Disconnect"))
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
