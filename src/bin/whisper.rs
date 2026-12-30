use clap::Parser;
use log::LevelFilter;
use simplelog::{Config, SimpleLogger};
use tokio::sync::mpsc::unbounded_channel;
use whisper::{run_client, Cli, Result};

fn main() {
	let opts = Cli::parse();
	#[cfg(windows)]
	match whisper::elevate_if_needed(true) {
		Ok(None) => (),
		Ok(Some(exit_code)) => std::process::exit(exit_code),
		Err(err) => {
			eprintln!("Whisper: {err}");
			std::process::exit(1);
		}
	}
	if let Err(err) = run(opts) {
		eprintln!("Whisper: {err}");
		std::process::exit(1);
	}
}

#[tokio::main]
async fn run(opts: Cli) -> Result<()> {
	SimpleLogger::init(LevelFilter::Info, Config::default())?;
	let (stop, rx) = unbounded_channel();
	let signal = tokio::spawn(async move {
		if let Err(err) = tokio::signal::ctrl_c().await {
			log::error!("Could not listen for Ctrl+C: {err}");
		}
		let _ = stop.send(whisper::WhisperEvent::EndFut);
	});
	let result = run_client(opts, rx, |_| {}).await;
	signal.abort();
	result
}
