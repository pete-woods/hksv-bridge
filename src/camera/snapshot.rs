//! Snapshots for HomeKit's `/resource` requests, from the camera's snapshot URL.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Method;
use tokio::sync::watch;
use tokio::time::Instant;

use super::Sources;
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
