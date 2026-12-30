//! Bridges ONVIF/RTSP cameras to Apple HomeKit, with HomeKit Secure Video.

pub mod camera;
pub mod client;
pub mod config;
pub mod dvrip;
pub mod hap;
pub mod hds;
pub mod media;
pub mod motion;
pub mod net;
pub mod onvif;
pub mod random;
pub mod redact;
pub mod xml;

use std::path::PathBuf;
use std::sync::Arc;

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

    let (code, setup_id) = hap::store::setup(&state_dir, config.homekit.setup_code.as_ref())
        .context("loading the setup code")?;
    tracing::info!(
        setup_code = code.as_str(),
        setup_uri = %hap::mdns::setup_uri(code.as_str(), &setup_id, hap::mdns::CATEGORY_CAMERA),
        "add the cameras in the Home app with this setup code"
    );
    let mdns = if config.homekit.mdns {
        Some(mdns_sd::ServiceDaemon::new().context("starting mDNS")?)
    } else {
        None
    };

    let http = client::http::client();
    let (rtcp, rtcp_socket) = camera::stream::Rtcp::bind(config.homekit.stream_address)
        .await
        .with_context(|| format!("listening on {} for streams", config.homekit.stream_address))?;
    // The data stream listens on the same port, over TCP.
    let data_stream_address =
        std::net::SocketAddr::new(config.homekit.stream_address.ip(), rtcp.port());
    let data_stream_listener = net::tcp_listener(data_stream_address)
        .with_context(|| format!("listening on {data_stream_address} for the data stream"))?;
    let data_stream = hds::Server::new(rtcp.port());
    tracing::info!(address = %config.homekit.stream_address, port = rtcp.port(), "listening for streams");
    let mut cameras = Vec::new();
    let mut streams = Vec::new();
    let mut recorders = Vec::new();
    let mut prebuffers = Vec::new();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(rtcp.clone().listen(rtcp_socket, shutdown.clone()));
    tasks.spawn(
        data_stream
            .clone()
            .listen(data_stream_listener, shutdown.clone()),
    );
    for (i, cfg) in config.cameras.iter().enumerate() {
        let camera = camera::Camera::start(cfg.clone(), http.clone(), shutdown.clone());
        let recording_path = state_dir.join(format!("{}-recording.json", cfg.id));
        let settings = camera::recording::Settings::load(&recording_path);
        let (settings_tx, settings_rx) = tokio::sync::watch::channel(settings.clone());
        // Recording needs the camera's motion events.
        let prebuffer = (cfg.events != config::Events::None).then(|| {
            camera::prebuffer::Prebuffer::start(
                cfg.clone(),
                config.ffmpeg.clone(),
                camera.sources.clone(),
                settings_rx.clone(),
                shutdown.clone(),
            )
        });
        let streaming = camera::stream::Streaming::new(
            cfg.clone(),
            config.ffmpeg.clone(),
            rtcp.clone(),
            camera.sources.clone(),
            prebuffer.clone(),
            settings_rx.clone(),
            shutdown.clone(),
        );
        let (connections, connected) = tokio::sync::mpsc::channel(4);
        let recording = camera::accessory::Recording {
            settings,
            data_stream: data_stream.clone(),
            connections,
        };
        let db = camera::accessory::database(&camera, &streaming, Some(recording));
        if let Some(prebuffer) = &prebuffer {
            recorders.extend(camera::recording::Recorder::start(
                cfg.clone(),
                config.ffmpeg.clone(),
                camera.sources.clone(),
                db.clone(),
                settings_tx,
                recording_path,
                prebuffer.clone(),
                connected,
                shutdown.clone(),
            ));
        }
        prebuffers.extend(prebuffer.clone());
        let mut store = hap::store::Store::open(&state_dir, &cfg.id)
            .with_context(|| format!("loading pairing state for camera {}", cfg.id))?;
        store.track_database(db.shape_hash())?;
        let identity = Arc::new(hap::pairing::Identity::new(store, code.clone()));
        let snapshots = camera::snapshot::Snapshots::new(
            cfg,
            http.clone(),
            config.ffmpeg.clone(),
            camera.sources.clone(),
            prebuffer.clone(),
        );
        let resource: hap::server::ResourceFn = Arc::new(move |request| {
            let snapshots = snapshots.clone();
            let allowed = camera::snapshot::allowed(&settings_rx.borrow(), &request);
            Box::pin(async move {
                if !allowed {
                    return None;
                }
                snapshots.get().await.map(|jpeg| jpeg.to_vec())
            })
        });
        let accessory = hap::server::Accessory::new(
            cfg.name.clone(),
            cfg.id.clone(),
            identity,
            db,
            Some(resource),
        );

        let listener = net::tcp_listener(std::net::SocketAddr::new(
            config.homekit.bind,
            config.port(i),
        ))
        .with_context(|| {
            format!(
                "listening on {}:{} for camera {}",
                config.homekit.bind,
                config.port(i),
                cfg.id
            )
        })?;
        let port = listener.local_addr()?.port();
        tracing::info!(camera = %cfg.id, name = %cfg.name, port, "camera configured");

        tasks.spawn(camera::accessory::forward_motion(
            accessory.db.clone(),
            camera.motion.clone(),
            shutdown.clone(),
        ));
        tasks.spawn(hap::server::serve(
            listener,
            accessory.clone(),
            shutdown.clone(),
        ));
        if let Some(daemon) = &mdns {
            tasks.spawn(hap::mdns::advertise(
                daemon.clone(),
                accessory,
                port,
                setup_id.clone(),
                shutdown.clone(),
            ));
        }
        cameras.push(camera);
        streams.push(streaming);
    }
    tracing::info!(cameras = config.cameras.len(), "ready");

    shutdown.cancelled().await;
    tracing::info!("shutting down");
    let stopped = async {
        futures_join_all(cameras.into_iter().map(camera::Camera::stopped)).await;
        futures_join_all(
            streams
                .into_iter()
                .map(|s| async move { s.stopped().await }),
        )
        .await;
        futures_join_all(
            recorders
                .into_iter()
                .map(|r| async move { r.stopped().await }),
        )
        .await;
        futures_join_all(
            prebuffers
                .into_iter()
                .map(|p| async move { p.stopped().await }),
        )
        .await;
        while tasks.join_next().await.is_some() {}
    };
    if tokio::time::timeout(std::time::Duration::from_secs(5), stopped)
        .await
        .is_err()
    {
        tracing::warn!("cameras did not stop within 5s");
    }
    if let Some(daemon) = mdns {
        let _ = daemon.shutdown();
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
