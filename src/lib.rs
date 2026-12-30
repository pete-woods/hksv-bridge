//! Bridges ONVIF/RTSP cameras to Apple HomeKit, with HomeKit Secure Video.

pub mod config;
pub mod redact;

use std::path::PathBuf;

use anyhow::Context;
use tokio_util::sync::CancellationToken;

use crate::config::Config;

/// Runs the bridge until `shutdown` is cancelled.
pub async fn run(
    config: Config,
    state_dir: PathBuf,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(&state_dir)
        .with_context(|| format!("creating state directory {}", state_dir.display()))?;
    restrict(&state_dir)?;

    for (i, camera) in config.cameras.iter().enumerate() {
        tracing::info!(
            camera = %camera.id,
            name = %camera.name,
            port = config.port(i),
            "camera configured"
        );
    }
    tracing::info!(cameras = config.cameras.len(), "ready");

    shutdown.cancelled().await;
    tracing::info!("shutting down");
    Ok(())
}

/// Keeps the state directory, which holds pairing keys, private to its owner.
fn restrict(dir: &std::path::Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    Ok(())
}
