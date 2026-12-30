//! Snapshots for HomeKit's `/resource` requests: from the camera's snapshot URL, or, for a camera
//! without one, a picture taken from its video.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Method;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;

use super::Sources;
use super::prebuffer::Prebuffer;
use super::recording::Settings;
use crate::client::http::{self, Login};
use crate::config;
use crate::media::ffmpeg::{self, Input, Pipes, Process};
use crate::redact;

/// How long a snapshot is reused. HomeKit asks for several in quick succession when the Home app
/// opens, and cameras are slow to make them.
const FRESH: Duration = Duration::from_secs(5);

/// How long a snapshot may take.
const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Snapshots {
    camera: String,
    http: reqwest::Client,
    ffmpeg: config::Ffmpeg,
    login: Login,
    sources: watch::Receiver<Option<Arc<Sources>>>,
    prebuffer: Option<Arc<Prebuffer>>,
    cache: Mutex<Option<(Instant, Arc<Vec<u8>>)>>,
}

impl Snapshots {
    pub fn new(
        config: &config::Camera,
        http: reqwest::Client,
        ffmpeg: config::Ffmpeg,
        sources: watch::Receiver<Option<Arc<Sources>>>,
        prebuffer: Option<Arc<Prebuffer>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            camera: config.id.clone(),
            http,
            ffmpeg,
            login: Login {
                username: config.username.clone(),
                password: config.password.clone(),
            },
            sources,
            prebuffer,
            cache: Mutex::new(None),
        })
    }

    /// A JPEG of the camera's current view, or `None` if it cannot be had.
    pub async fn get(&self) -> Option<Arc<Vec<u8>>> {
        if let Some((at, jpeg)) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            && at.elapsed() < FRESH
        {
            return Some(jpeg.clone());
        }
        let sources = self.sources.borrow().clone()?;
        let jpeg = match &sources.snapshot {
            Some(url) => self.fetch(url).await,
            None => self.take_from_video(&sources).await,
        }?;
        let jpeg = Arc::new(jpeg);
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), jpeg.clone()));
        Some(jpeg)
    }

    /// The JPEG at the camera's snapshot URL.
    async fn fetch(&self, url: &str) -> Option<Vec<u8>> {
        let result = async {
            let resp =
                http::send_ok(&self.http, Method::GET, url, Some(&self.login), None, None).await?;
            Ok::<_, http::Error>(resp.bytes().await.map_err(http::Error::from)?.to_vec())
        };
        match tokio::time::timeout(TIMEOUT, result).await {
            Ok(Ok(jpeg)) => Some(jpeg),
            Ok(Err(e)) => {
                tracing::warn!(camera = %self.camera, url = %redact::url(url), error = %crate::chain(&e), "snapshot failed");
                None
            }
            Err(_) => {
                tracing::warn!(camera = %self.camera, url = %redact::url(url), "snapshot timed out");
                None
            }
        }
    }

    /// A picture taken from the video: the newest keyframe in the prebuffer, which is at hand
    /// at once, or else the first picture of the sub stream (or the main one).
    async fn take_from_video(&self, sources: &Sources) -> Option<Vec<u8>> {
        let keyframe = self
            .prebuffer
            .as_ref()
            .and_then(|p| p.live())
            .and_then(|f| {
                let first = f.backlog.first()?;
                Some([f.init.as_slice(), first].concat())
            });
        let input = match keyframe {
            Some(_) => Input::Prebuffer {
                skip: Duration::ZERO,
            },
            None => Input::Camera(sources.sub.as_ref().unwrap_or(&sources.main).url.clone()),
        };
        let args = ffmpeg::snapshot_args(&input);
        let pipes = Pipes {
            stdin: keyframe.is_some(),
            stdout: true,
        };
        let secrets = [self.login.password.expose()];
        let mut process = match Process::spawn(
            &self.ffmpeg,
            &args,
            pipes,
            &secrets,
            &self.camera,
            "snapshot",
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(camera = %self.camera, error = %e, "snapshot: ffmpeg did not start");
                return None;
            }
        };
        let (stdin, stdout) = (process.stdin(), process.stdout());
        let take = async {
            let write = async {
                if let (Some(mut stdin), Some(video)) = (stdin, &keyframe) {
                    // Closing stdin afterwards tells ffmpeg that is all.
                    let _ = stdin.write_all(video).await;
                }
            };
            let read = async {
                let mut jpeg = Vec::new();
                if let Some(mut stdout) = stdout {
                    let _ = stdout.read_to_end(&mut jpeg).await;
                }
                jpeg
            };
            let ((), jpeg, status) = tokio::join!(write, read, process.wait());
            (jpeg, status)
        };
        match tokio::time::timeout(TIMEOUT, take).await {
            Ok((jpeg, Ok(status))) if status.success() && jpeg.starts_with(&[0xff, 0xd8]) => {
                Some(jpeg)
            }
            Ok(_) => {
                tracing::warn!(camera = %self.camera, "snapshot from the video failed");
                None
            }
            Err(_) => {
                tracing::warn!(camera = %self.camera, "snapshot from the video timed out");
                None
            }
        }
    }
}

/// Whether a `/resource` request may have a snapshot: not while the camera is off in Home, and
/// not for a periodic or event snapshot (`reason` 0 or 1) while Home has those turned off.
pub fn allowed(settings: &Settings, request: &serde_json::Value) -> bool {
    if settings.camera_active == 0 {
        return false;
    }
    match request.get("reason").and_then(serde_json::Value::as_u64) {
        Some(0) => settings.periodic_snapshots != 0,
        Some(1) => settings.event_snapshots != 0,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn refuses_snapshots_home_turned_off() {
        let on = Settings::default();
        let periodic = serde_json::json!({"resource-type": "image", "reason": 0});
        let event = serde_json::json!({"resource-type": "image", "reason": 1});
        let asked = serde_json::json!({"resource-type": "image"});
        expect_true!(allowed(&on, &periodic));
        expect_true!(allowed(&on, &asked));
        let off = Settings {
            camera_active: 0,
            ..on.clone()
        };
        expect_false!(allowed(&off, &asked), "camera off");
        let no_periodic = Settings {
            periodic_snapshots: 0,
            ..on.clone()
        };
        expect_false!(allowed(&no_periodic, &periodic));
        expect_true!(allowed(&no_periodic, &event));
        let no_event = Settings {
            event_snapshots: 0,
            ..on
        };
        expect_false!(allowed(&no_event, &event));
    }
}
