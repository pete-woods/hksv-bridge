//! One camera: finding its streams, and following its motion events.

pub mod accessory;
pub mod prebuffer;
pub mod recording;
pub mod snapshot;
pub mod stream;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::config::{self, Events};
use crate::dvrip;
use crate::motion;
use crate::onvif::events::Activity;
use crate::onvif::{self, DeviceInfo, Profile};
use crate::redact;

/// Why a camera's session ended.
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Onvif(#[from] onvif::Error),
    #[error(transparent)]
    Dvrip(#[from] dvrip::Error),
}

impl Error {
    fn is_unauthorized(&self) -> bool {
        match self {
            Error::Onvif(e) => e.is_unauthorized(),
            Error::Dvrip(e) => e.is_unauthorized(),
        }
    }

    /// Where to look when the login is refused.
    fn login_hint(&self) -> &'static str {
        match self {
            Error::Onvif(_) => {
                "camera refused the login; check username and password (for Hikvision, the ONVIF user)"
            }
            Error::Dvrip(_) => {
                "camera refused the DVRIP login; check username and password (the camera's own login, as in its app)"
            }
        }
    }
}

/// Where to get a camera's media from. URLs carry the camera's login, so log them only through
/// `redact::url`.
#[derive(Debug, Clone, PartialEq)]
pub struct Sources {
    pub info: DeviceInfo,
    pub main: Stream,
    pub sub: Option<Stream>,
    pub snapshot: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stream {
    pub url: String,
    pub width: u32,
    pub height: u32,
    pub fps: Option<u32>,
    pub codec: String,
    pub audio: Option<String>,
}

/// A running camera: what it has discovered, and its motion state.
pub struct Camera {
    pub config: config::Camera,
    pub sources: watch::Receiver<Option<Arc<Sources>>>,
    pub motion: watch::Receiver<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Camera {
    /// Starts discovering `config`'s streams and following its events, until `shutdown`.
    pub fn start(
        config: config::Camera,
        http: reqwest::Client,
        shutdown: CancellationToken,
    ) -> Self {
        let (sources_tx, sources) = watch::channel(None);
        let (reporter, motion) = motion::track(&config.id, config.motion_hold, shutdown.clone());
        let task = tokio::spawn(run(config.clone(), http, sources_tx, reporter, shutdown));
        Self {
            config,
            sources,
            motion,
            task,
        }
    }

    /// Waits for the camera to finish shutting down, after `shutdown` is cancelled.
    pub async fn stopped(self) {
        let _ = self.task.await;
    }
}

async fn run(
    config: config::Camera,
    http: reqwest::Client,
    sources: watch::Sender<Option<Arc<Sources>>>,
    motion: motion::Reporter,
    shutdown: CancellationToken,
) {
    let mut backoff = Backoff::default();
    while !shutdown.is_cancelled() {
        let session = async {
            let connect = async {
                if !config.onvif {
                    return Ok((None, configured(&config)));
                }
                let client = onvif::Client::connect(
                    http.clone(),
                    &config.onvif_url(),
                    &config.username,
                    &config.password,
                )
                .await?;
                let found = discover(&client, &config).await?;
                Ok::<_, onvif::Error>((Some(client), found))
            };
            let (client, found) = tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                r = connect => r.map_err(Error::from)?,
            };
            log_sources(&config.id, &found);
            sources.send_replace(Some(Arc::new(found)));
            backoff.reset();
            match (config.events, &client) {
                (Events::Onvif, Some(client)) => {
                    follow_events(&config, client, &motion, &mut backoff, &shutdown)
                        .await
                        .map_err(Error::from)
                }
                (Events::Dvrip, _) => follow_dvrip(&config, &motion, &mut backoff, &shutdown)
                    .await
                    .map_err(Error::from),
                // The config refuses ONVIF events without ONVIF.
                (Events::Onvif, None) | (Events::None, _) => {
                    shutdown.cancelled().await;
                    Ok(())
                }
            }
        };
        if let Err(e) = session.await {
            let wait = backoff.next();
            if e.is_unauthorized() {
                tracing::error!(camera = %config.id, error = %crate::chain(&e), retry_in = ?wait, "{}", e.login_hint());
            } else {
                tracing::warn!(camera = %config.id, error = %crate::chain(&e), retry_in = ?wait, "camera unavailable");
            }
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
        }
    }
}

/// Follows motion events until the subscription fails.
async fn follow_events(
    config: &config::Camera,
    client: &onvif::Client,
    motion: &motion::Reporter,
    backoff: &mut Backoff,
    shutdown: &CancellationToken,
) -> onvif::Result<()> {
    let mut sub = client.subscribe().await?;
    tracing::info!(camera = %config.id, "subscribed to events");
    loop {
        let pulled = tokio::select! {
            () = shutdown.cancelled() => {
                sub.unsubscribe().await;
                return Ok(());
            }
            r = sub.pull(Duration::from_secs(10)) => r,
        };
        let messages = match pulled {
            Ok(m) => m,
            Err(e) => {
                sub.unsubscribe().await;
                return Err(e);
            }
        };
        backoff.reset();
        for n in messages {
            tracing::trace!(camera = %config.id, topic = %n.topic, data = ?n.data, "event");
            match n.motion(&config.motion_topics) {
                Some(Activity::Started) => motion.report(&n.topic, true),
                Some(Activity::Ended) => motion.report(&n.topic, false),
                Some(Activity::Moment) => motion.pulse(&n.topic),
                None => {}
            }
        }
    }
}

/// Follows the camera's DVRIP alarms until the connection fails. Motion it reported ends with
/// the connection, as no stop can follow.
async fn follow_dvrip(
    config: &config::Camera,
    motion: &motion::Reporter,
    backoff: &mut Backoff,
    shutdown: &CancellationToken,
) -> dvrip::Result<()> {
    let addr = format!("{}:{}", config.host(), config.dvrip_port);
    let mut conn = tokio::select! {
        () = shutdown.cancelled() => return Ok(()),
        r = dvrip::Connection::connect(&addr, &config.username, &config.password) => r?,
    };
    tracing::info!(camera = %config.id, "subscribed to DVRIP alarms");
    backoff.reset();
    let mut active = std::collections::BTreeSet::new();
    let result = loop {
        let alarm = tokio::select! {
            () = shutdown.cancelled() => break Ok(()),
            r = conn.next_alarm() => r,
        };
        match alarm {
            Ok(alarm) => {
                tracing::trace!(camera = %config.id, event = %alarm.event, active = alarm.active, "alarm");
                if config.motion_topics.matches(&alarm.event) {
                    motion.report(&alarm.event, alarm.active);
                    if alarm.active {
                        active.insert(alarm.event);
                    } else {
                        active.remove(&alarm.event);
                    }
                }
            }
            Err(e) => break Err(e),
        }
    };
    for event in active {
        motion.report(&event, false);
    }
    result
}

/// Finds the main and sub streams and the snapshot URL, from ONVIF unless the config overrides
/// them.
pub async fn discover(client: &onvif::Client, config: &config::Camera) -> onvif::Result<Sources> {
    let info = client.device_info().await.unwrap_or_default();
    let mut profiles: Vec<Profile> = client
        .profiles()
        .await?
        .into_iter()
        .filter(|p| {
            p.video.as_ref().is_some_and(|v| {
                ["H264", "H265"]
                    .iter()
                    .any(|c| v.encoding.eq_ignore_ascii_case(c))
            })
        })
        .collect();
    profiles.sort_by_key(|p| {
        p.video
            .as_ref()
            .map(|v| u64::from(v.width) * u64::from(v.height))
    });
    let (Some(sub_profile), Some(main_profile)) = (profiles.first(), profiles.last()) else {
        return Err(onvif::Error::Missing {
            url: redact::url(&config.onvif_url()),
            what: "H.264 or H.265 media profile",
        });
    };

    let stream = async |p: &Profile, override_url: &Option<String>| -> onvif::Result<Stream> {
        let url = match override_url {
            Some(u) => u.clone(),
            None => client.stream_uri(p).await?,
        };
        let v = p.video.clone().unwrap_or_else(|| onvif::Video {
            encoding: "H264".into(),
            width: 0,
            height: 0,
            fps: None,
        });
        Ok(Stream {
            url: with_login(&url, config),
            width: v.width,
            height: v.height,
            fps: v.fps,
            codec: v.encoding,
            audio: p.audio.as_ref().map(|a| a.encoding.clone()),
        })
    };
    let main = stream(main_profile, &config.streams.main).await?;
    let sub = if sub_profile.token != main_profile.token || config.streams.sub.is_some() {
        Some(stream(sub_profile, &config.streams.sub).await?)
    } else {
        None
    };
    let snapshot = match &config.streams.snapshot {
        Some(u) => Some(u.clone()),
        None => client.snapshot_uri(main_profile).await.ok(),
    };
    Ok(Sources {
        info,
        main,
        sub,
        snapshot,
    })
}

/// The streams of a camera without ONVIF, from its config. Their size and frame rate are not
/// known: live view then uses the main stream for every size, and no frame rate is capped.
fn configured(config: &config::Camera) -> Sources {
    let stream = |url: &str| Stream {
        url: with_login(url, config),
        width: 0,
        height: 0,
        fps: None,
        codec: String::new(),
        audio: None,
    };
    Sources {
        info: DeviceInfo::default(),
        main: stream(config.streams.main.as_deref().unwrap_or_default()),
        sub: config.streams.sub.as_deref().map(stream),
        snapshot: config.streams.snapshot.clone(),
    }
}

/// Adds the camera's login to an RTSP URL that lacks one. HTTP URLs are left alone: they
/// authenticate with Digest instead.
fn with_login(url: &str, config: &config::Camera) -> String {
    let Ok(mut u) = url::Url::parse(url) else {
        return url.to_string();
    };
    if !u.scheme().starts_with("rtsp") || !u.username().is_empty() {
        return url.to_string();
    }
    if u.set_username(&config.username).is_err()
        || u.set_password(Some(config.password.expose())).is_err()
    {
        return url.to_string();
    }
    u.to_string()
}

fn log_sources(id: &str, s: &Sources) {
    tracing::info!(
        camera = %id,
        model = %s.info.model,
        main = %redact::url(&s.main.url),
        main_size = %if s.main.width == 0 { "unknown".to_string() } else { format!("{}x{}", s.main.width, s.main.height) },
        sub = %s.sub.as_ref().map(|s| redact::url(&s.url)).unwrap_or_default(),
        snapshot = %s.snapshot.as_deref().map(redact::url).unwrap_or_default(),
        "discovered streams"
    );
}

/// Exponential backoff from 1s to a minute.
#[derive(Default)]
struct Backoff {
    attempt: u32,
}

impl Backoff {
    fn next(&mut self) -> Duration {
        let secs = 1u64 << self.attempt.min(6);
        self.attempt += 1;
        Duration::from_secs(secs.min(60))
    }

    fn reset(&mut self) {
        self.attempt = 0;
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn adds_the_login_to_rtsp_urls() {
        let cfg = config::Camera {
            id: "a".into(),
            name: "A".into(),
            address: "h".into(),
            username: "admin".into(),
            password: config::Secret::new("p@ss:word"),
            port: None,
            onvif: true,
            streams: config::Streams::default(),
            events: Events::Onvif,
            dvrip_port: 34567,
            motion_topics: crate::motion::Topics::default(),
            audio: true,
            transcode: config::Transcode::Always,
            motion_hold: Duration::from_secs(10),
        };
        expect_that!(
            with_login(
                "rtsp://10.1.1.4:554/Streaming/Channels/101?transportmode=unicast",
                &cfg
            ),
            eq(
                "rtsp://admin:p%40ss%3Aword@10.1.1.4:554/Streaming/Channels/101?transportmode=unicast"
            )
        );
        expect_that!(with_login("rtsp://u:x@h/a", &cfg), eq("rtsp://u:x@h/a"));
        expect_that!(with_login("http://h/a.ts", &cfg), eq("http://h/a.ts"));
    }
}
