//! The last few seconds of a camera's main stream, kept while recording is on.
//!
//! An ffmpeg copies the stream, untouched, into fragmented MP4, one fragment per frame. A
//! recording starts from the oldest keyframe kept, a few seconds before the motion; a live stream
//! starts from the newest keyframe, so the first picture needs no wait for the camera.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::ChildStdin;
use tokio::sync::{broadcast, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::Sources;
use super::recording::{PREBUFFER, Settings};
use crate::config;
use crate::media::ffmpeg::{self, Pipes, Process};
use crate::media::mp4::{self, Segment, Splitter};

pub type Fragment = Arc<Vec<u8>>;

/// Video to give an ffmpeg on its stdin: the init segment, what is kept, and what follows.
pub struct Feed {
    pub init: Fragment,
    pub backlog: Vec<Fragment>,
    pub live: broadcast::Receiver<Fragment>,
    /// How long ago the first fragment of the backlog arrived.
    pub age: Duration,
    /// Whether the video has the camera's audio beside it.
    pub audio: bool,
}

struct Frame {
    /// When it arrived.
    at: Instant,
    data: Fragment,
    keyframe: bool,
}

struct State {
    init: Option<Fragment>,
    tracks: mp4::Tracks,
    frames: VecDeque<Frame>,
    /// New fragments, for feeds in progress. Replaced when the prebuffer restarts, which ends
    /// them: what follows needs a new init.
    live: broadcast::Sender<Fragment>,
    full: bool,
}

impl State {
    fn new() -> Self {
        Self {
            init: None,
            tracks: mp4::Tracks::default(),
            frames: VecDeque::new(),
            // Enough frames for a feed to fall a few seconds behind before it ends.
            live: broadcast::channel(256).0,
            full: false,
        }
    }

    fn feed(&self, from: usize) -> Option<Feed> {
        let init = self.init.clone()?;
        let first = self.frames.get(from)?;
        Some(Feed {
            init,
            age: first.at.elapsed(),
            backlog: self.frames.range(from..).map(|f| f.data.clone()).collect(),
            live: self.live.subscribe(),
            audio: self.tracks.audio.is_some(),
        })
    }
}

pub struct Prebuffer {
    camera: config::Camera,
    ffmpeg: config::Ffmpeg,
    sources: watch::Receiver<Option<Arc<Sources>>>,
    settings: watch::Receiver<Settings>,
    state: Mutex<State>,
    tasks: TaskTracker,
    shutdown: CancellationToken,
}

impl Prebuffer {
    /// Starts keeping the prebuffer whenever `settings` have recording on, until `shutdown`.
    pub fn start(
        camera: config::Camera,
        ffmpeg: config::Ffmpeg,
        sources: watch::Receiver<Option<Arc<Sources>>>,
        settings: watch::Receiver<Settings>,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let prebuffer = Arc::new(Self {
            camera,
            ffmpeg,
            sources,
            settings,
            state: Mutex::new(State::new()),
            tasks: TaskTracker::new(),
            shutdown,
        });
        prebuffer.tasks.spawn(prebuffer.clone().keep());
        prebuffer
    }

    pub async fn stopped(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }

    /// Everything kept, from the oldest keyframe: for a recording.
    pub fn recording(&self) -> Option<Feed> {
        self.lock().feed(0)
    }

    /// From the newest keyframe: for a live stream.
    pub fn live(&self) -> Option<Feed> {
        let state = self.lock();
        let newest = state.frames.iter().rposition(|f| f.keyframe)?;
        state.feed(newest)
    }

    /// Runs the prebuffer while recording is on.
    async fn keep(self: Arc<Self>) {
        let mut settings = self.settings.clone();
        let mut sources = self.sources.clone();
        let mut backoff = Duration::from_secs(1);
        loop {
            let ready = async {
                let _ = settings.wait_for(Settings::enabled).await;
                sources
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|s| s.clone())
            };
            let found = tokio::select! {
                () = self.shutdown.cancelled() => return,
                s = ready => s,
            };
            let Some(found) = found else { return };
            let started = Instant::now();
            tokio::select! {
                () = self.shutdown.cancelled() => {}
                _ = settings.wait_for(|s| !s.enabled()) => {
                    tracing::info!(camera = %self.camera.id, "recording off: prebuffer stopped");
                }
                r = self.run(&found) => match r {
                    Ok(()) => tracing::warn!(camera = %self.camera.id, "prebuffer stream ended"),
                    Err(e) => tracing::warn!(camera = %self.camera.id, error = %e, "prebuffer failed"),
                },
            }
            *self.lock() = State::new();
            if started.elapsed() > Duration::from_secs(30) {
                backoff = Duration::from_secs(1);
            }
            tokio::select! {
                () = self.shutdown.cancelled() => return,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    /// Whether to keep the camera's audio: when ONVIF lists audio on the main stream, or, for a
    /// camera without ONVIF, which says nothing about it, in case it has some.
    fn wants_audio(&self, sources: &Sources) -> bool {
        self.camera.audio && (!self.camera.onvif || sources.main.audio.is_some())
    }

    /// Copies the camera's main stream into the prebuffer until it ends.
    async fn run(&self, sources: &Sources) -> Result<(), Error> {
        let args = ffmpeg::prebuffer_args(&sources.main.url, self.wants_audio(sources));
        let secrets = [self.camera.password.expose()];
        let pipes = Pipes {
            stdin: false,
            stdout: true,
        };
        let mut process = Process::spawn(
            &self.ffmpeg,
            &args,
            pipes,
            &secrets,
            &self.camera.id,
            "prebuffer",
        )?;
        let mut stdout = process.stdout().ok_or(Error::Pipe)?;
        tracing::info!(camera = %self.camera.id, "prebuffering");
        let mut splitter = Splitter::default();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = tokio::select! {
                r = stdout.read(&mut buf) => r?,
                status = process.wait() => {
                    tracing::debug!(camera = %self.camera.id, status = ?status, "prebuffer ffmpeg exited");
                    return Ok(());
                }
            };
            if n == 0 {
                return Ok(());
            }
            for segment in splitter.push(&buf[..n])? {
                self.add(segment);
            }
        }
    }

    fn add(&self, segment: Segment) {
        let keep_for = self
            .settings
            .borrow()
            .chosen()
            .map_or(PREBUFFER, |s| s.prebuffer.max(PREBUFFER));
        let mut state = self.lock();
        match segment {
            Segment::Init(init) => {
                *state = State::new();
                state.tracks = mp4::tracks(&init);
                state.init = Some(Arc::new(init));
            }
            Segment::Fragment(data) => {
                // ffmpeg numbers the tracks from 1 in the order mapped, video first.
                let keyframe = mp4::is_keyframe(&data, state.tracks.video.unwrap_or(1));
                // Video starts at a keyframe.
                if state.init.is_none() || (state.frames.is_empty() && !keyframe) {
                    return;
                }
                let now = Instant::now();
                let data = Arc::new(data);
                state.frames.push_back(Frame {
                    at: now,
                    data: data.clone(),
                    keyframe,
                });
                // Keep from the newest keyframe that is at least `keep_for` old.
                let cutoff = now.checked_sub(keep_for);
                let start = cutoff.and_then(|cutoff| {
                    state
                        .frames
                        .iter()
                        .rposition(|f| f.keyframe && f.at <= cutoff)
                });
                if let Some(start) = start.filter(|s| *s > 0) {
                    state.frames.drain(..start);
                }
                if start.is_some() && !state.full {
                    state.full = true;
                    tracing::info!(camera = %self.camera.id, seconds = keep_for.as_secs(), "prebuffer full");
                }
                let _ = state.live.send(data);
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ffmpeg: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Mp4(#[from] mp4::Error),
    #[error("ffmpeg's pipes are missing")]
    Pipe,
}

/// Writes `feed` to an ffmpeg's stdin until the camera's video stops, the feed falls behind, or
/// `stop`. Closing stdin then tells ffmpeg to finish.
pub async fn feed(mut stdin: ChildStdin, mut feed: Feed, stop: CancellationToken) {
    let write = async {
        stdin.write_all(&feed.init).await?;
        for f in &feed.backlog {
            stdin.write_all(f).await?;
        }
        while let Ok(f) = feed.live.recv().await {
            stdin.write_all(&f).await?;
        }
        std::io::Result::Ok(())
    };
    tokio::select! {
        () = stop.cancelled() => {}
        _ = write => {}
    }
}
