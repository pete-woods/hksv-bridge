//! Bridges ONVIF/RTSP cameras to Apple HomeKit, with HomeKit Secure Video.

pub mod camera;
pub mod client;
pub mod config;
pub mod motion;
pub mod onvif;
pub mod random;
pub mod redact;
pub mod xml;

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

    let http = client::http::client();
    let mut cameras = Vec::new();
    for (i, camera) in config.cameras.iter().enumerate() {
        tracing::info!(
            camera = %camera.id,
            name = %camera.name,
            port = config.port(i),
            "camera configured"
        );
        cameras.push(camera::Camera::start(
            camera.clone(),
            http.clone(),
            shutdown.clone(),
        ));
    }
    tracing::info!(cameras = config.cameras.len(), "ready");

    shutdown.cancelled().await;
    tracing::info!("shutting down");
    let stopped = futures_join_all(cameras.into_iter().map(camera::Camera::stopped));
    if tokio::time::timeout(std::time::Duration::from_secs(5), stopped)
        .await
        .is_err()
    {
        tracing::warn!("cameras did not stop within 5s");
    }
    Ok(())
}

/// An error and its causes, `outer: inner: innermost`, for logs.
pub fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        let text = s.to_string();
        if !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        source = s.source();
    }
    out
}

/// Awaits every future, concurrently.
async fn futures_join_all(
    futures: impl IntoIterator<Item = impl Future<Output = ()> + Send + 'static>,
) {
    let mut set = tokio::task::JoinSet::new();
    for f in futures {
        set.spawn(f);
    }
    while set.join_next().await.is_some() {}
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
