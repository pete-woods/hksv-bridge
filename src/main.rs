use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use hksv_bridge::config::Config;

/// Bridges ONVIF/RTSP cameras to Apple HomeKit, with HomeKit Secure Video.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// The config file.
    #[arg(
        long,
        env = "HKSV_BRIDGE_CONFIG",
        default_value = "/etc/hksv-bridge/config.yml"
    )]
    config: PathBuf,
    /// Where pairing keys and other state are kept. Defaults to systemd's STATE_DIRECTORY, then
    /// the config's state_dir, then $XDG_STATE_HOME/hksv-bridge.
    #[arg(long, env = "HKSV_BRIDGE_STATE_DIR")]
    state_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        // Colour only for a terminal: journald and log files get plain text.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();

    let args = Args::parse();
    let config = Config::load(&args.config)?;
    let state_dir = state_dir(&args, &config)?;

    let shutdown = CancellationToken::new();
    tokio::spawn(stop_on_signal(shutdown.clone()));
    hksv_bridge::run(config, state_dir, shutdown).await
}

fn state_dir(args: &Args, config: &Config) -> anyhow::Result<PathBuf> {
    if let Some(dir) = &args.state_dir {
        return Ok(dir.clone());
    }
    // systemd's StateDirectory= may list several, separated by colons.
    if let Some(dir) = std::env::var_os("STATE_DIRECTORY")
        && let Some(first) = std::env::split_paths(&dir).next()
    {
        return Ok(first);
    }
    if let Some(dir) = &config.state_dir {
        return Ok(dir.clone());
    }
    let base = match std::env::var_os("XDG_STATE_HOME") {
        Some(d) => PathBuf::from(d),
        None => {
            PathBuf::from(std::env::var_os("HOME").context("HOME is not set; pass --state-dir")?)
                .join(".local/state")
        }
    };
    Ok(base.join("hksv-bridge"))
}

async fn stop_on_signal(shutdown: CancellationToken) {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
    shutdown.cancel();
}
