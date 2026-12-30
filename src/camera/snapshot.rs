//! Snapshots for HomeKit's `/resource` requests, from the camera's snapshot URL.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Method;
use tokio::sync::watch;
use tokio::time::Instant;

use super::Sources;
use super::recording::Settings;
use crate::client::http::{self, Login};
use crate::config;
use crate::redact;

/// How long a snapshot is reused. HomeKit asks for several in quick succession when the Home app
/// opens, and cameras are slow to make them.
const FRESH: Duration = Duration::from_secs(5);

pub struct Snapshots {
    camera: String,
    http: reqwest::Client,
    login: Login,
    sources: watch::Receiver<Option<Arc<Sources>>>,
    cache: Mutex<Option<(Instant, Arc<Vec<u8>>)>>,
}

impl Snapshots {
    pub fn new(
        config: &config::Camera,
        http: reqwest::Client,
        sources: watch::Receiver<Option<Arc<Sources>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            camera: config.id.clone(),
            http,
            login: Login {
                username: config.username.clone(),
                password: config.password.clone(),
            },
            sources,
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
        let url = self
            .sources
            .borrow()
            .as_ref()
            .and_then(|s| s.snapshot.clone())?;
        let result = async {
            let resp =
                http::send_ok(&self.http, Method::GET, &url, Some(&self.login), None, None).await?;
            Ok::<_, http::Error>(resp.bytes().await.map_err(http::Error::from)?.to_vec())
        };
        match tokio::time::timeout(Duration::from_secs(10), result).await {
            Ok(Ok(jpeg)) => {
                let jpeg = Arc::new(jpeg);
                *self.cache.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((Instant::now(), jpeg.clone()));
                Some(jpeg)
            }
            Ok(Err(e)) => {
                tracing::warn!(camera = %self.camera, url = %redact::url(&url), error = %crate::chain(&e), "snapshot failed");
                None
            }
            Err(_) => {
                tracing::warn!(camera = %self.camera, url = %redact::url(&url), "snapshot timed out");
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
