//! HomeKit Secure Video: Camera Recording Management, and the recordings a home hub reads over
//! the HomeKit Data Stream.
//!
//! While recording is on, a prebuffer ffmpeg copies the camera's main stream, untouched, into
//! fragmented MP4, a fragment per camera keyframe, and the last few seconds of it are kept. When
//! the hub opens a recording (after motion), a second ffmpeg encodes the prebuffer and what
//! follows it to the configuration the hub chose, and its fragments go to the hub as they come.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::ChildStdin;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::Sources;
use crate::config;
use crate::hap::accessory::Database;
use crate::hap::tlv8::{Items, Writer};
use crate::hap::types::{characteristic as ch, service as svc};
use crate::hds::opack::Value as Opack;
use crate::hds::{Connection, Kind, Message};
use crate::media::ffmpeg::{self, Level, Pipes, Process, Profile};
use crate::media::mp4::{Segment, Splitter};

/// How much video before the motion a recording starts with.
pub const PREBUFFER: Duration = Duration::from_secs(4);

/// How long each fragment of a recording is.
pub const FRAGMENT: Duration = Duration::from_secs(4);

/// A recording the hub never ends stops here.
const MAX_RECORDING: Duration = Duration::from_secs(5 * 60);

/// The sizes offered, all at 30fps; the recording is scaled to the one chosen.
const RESOLUTIONS: [(u16, u16); 3] = [(1920, 1080), (1280, 720), (640, 360)];

/// The AAC sample rates offered, as HomeKit numbers them: 16 and 24 kHz.
const SAMPLE_RATES: [(u8, u32); 2] = [(1, 16_000), (2, 24_000)];

/// The largest piece of a fragment one data stream message carries.
const CHUNK: usize = 256 * 1024;

/// Why a recording is refused or ends, as the data stream numbers them.
mod reason {
    pub const NORMAL: i64 = 0;
    pub const NOT_ALLOWED: i64 = 1;
    pub const BUSY: i64 = 2;
    pub const CANCELLED: i64 = 3;
    pub const UNSUPPORTED: i64 = 4;
    pub const UNEXPECTED_FAILURE: i64 = 5;
}

/// A response status: the reason is in the body.
const PROTOCOL_SPECIFIC_ERROR: i64 = 6;

/// A response status: no such protocol.
const MISSING_PROTOCOL: i64 = 5;

/// What the hub configured, kept across restarts: a hub does not always write it again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Camera Recording Management's Active.
    pub active: u8,
    /// The Selected Camera Recording Configuration, base64 TLV8; empty until the hub writes one.
    pub selected: String,
    pub audio: u8,
    pub camera_active: u8,
    pub event_snapshots: u8,
    pub periodic_snapshots: u8,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            active: 0,
            selected: String::new(),
            audio: 0,
            camera_active: 1,
            event_snapshots: 1,
            periodic_snapshots: 1,
        }
    }
}

impl Settings {
    /// Loads `path`, or the defaults if there is none or it is unreadable.
    pub fn load(path: &std::path::Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, path: &std::path::Path) -> Result<(), crate::hap::store::Error> {
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|source| crate::hap::store::Error::Json {
                path: path.to_path_buf(),
                source,
            })?;
        crate::hap::store::write_private(path, &bytes)
    }

    /// Whether the hub wants recordings, and has said how.
    fn enabled(&self) -> bool {
        self.active == 1 && self.camera_active == 1 && self.chosen().is_some()
    }

    fn chosen(&self) -> Option<Selected> {
        B64.decode(&self.selected)
            .ok()
            .and_then(|b| Selected::parse(&b))
    }
}

/// The recording configuration the hub chose.
#[derive(Debug, Clone, PartialEq)]
pub struct Selected {
    pub prebuffer: Duration,
    pub width: u16,
    pub height: u16,
    pub fps: u8,
    pub profile: Profile,
    pub level: Level,
    pub bitrate_kbps: u32,
    pub keyframe_interval: Duration,
    pub sample_rate: u32,
    pub audio_kbps: u32,
}

impl Selected {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let top = Items::parse(raw).ok()?;
        let recording = top.tlv(1)?;
        let video = top.tlv(2)?;
        let audio = top.tlv(3)?;
        let video_params = video.tlv(2)?;
        let attributes = video.tlv(3)?;
        let audio_params = audio.tlv(2);
        let sample_rate = audio_params
            .as_ref()
            .and_then(|p| p.u8(3))
            .and_then(|r| SAMPLE_RATES.iter().find(|(n, _)| *n == r))
            .map_or(16_000, |(_, hz)| *hz);
        Some(Self {
            prebuffer: Duration::from_millis(recording.uint(1)?),
            width: attributes.uint(1)? as u16,
            height: attributes.uint(2)? as u16,
            fps: attributes.u8(3)?,
            profile: Profile::from_hap(video_params.u8(1)?),
            level: Level::from_hap(video_params.u8(2)?),
            bitrate_kbps: video_params.uint(3)? as u32,
            keyframe_interval: Duration::from_millis(video_params.uint(4)?),
            sample_rate,
            audio_kbps: audio_params.and_then(|p| p.uint(4)).unwrap_or(32) as u32,
        })
    }
}

/// Supported Camera Recording Configuration: a prebuffer, motion as the trigger, and
/// fragmented MP4.
pub fn supported_camera() -> Value {
    let container = Writer::new()
        .u8(1, 0)
        .tlv(2, Writer::new().u32(1, FRAGMENT.as_millis() as u32));
    b64(Writer::new()
        .u32(1, PREBUFFER.as_millis() as u32)
        // Bit 0: motion.
        .u64(2, 1)
        .tlv(3, container)
        .finish())
}

/// Supported Video Recording Configuration: H.264, Main or High, at the offered sizes.
pub fn supported_video() -> Value {
    let params = Writer::new()
        .list(1, [1u8, 2].map(|profile| vec![profile]))
        .list(2, [0u8, 1, 2].map(|level| vec![level]));
    let attributes = RESOLUTIONS.map(|(w, h)| Writer::new().u16(1, w).u16(2, h).u8(3, 30).finish());
    let codec = Writer::new().u8(1, 0).tlv(2, params).list(3, attributes);
    b64(Writer::new().tlv(1, codec).finish())
}

/// Supported Audio Recording Configuration: AAC-LC, mono, variable bitrate. The camera has no
/// microphone; a recording with audio on gets silence.
pub fn supported_audio() -> Value {
    let params = Writer::new()
        .u8(1, 1)
        .u8(2, 0)
        .list(3, SAMPLE_RATES.map(|(n, _)| vec![n]));
    let codec = Writer::new().u8(1, 0).tlv(2, params);
    b64(Writer::new().tlv(1, codec).finish())
}

/// The iids of the characteristics the recorder follows.
#[derive(Debug, Clone, Copy)]
struct Iids {
    active: u64,
    selected: u64,
    audio: u64,
    camera_active: u64,
    event_snapshots: u64,
    periodic_snapshots: u64,
}

impl Iids {
    fn find(db: &Database) -> Option<Self> {
        let rec = |kind| db.find(svc::CAMERA_RECORDING_MANAGEMENT, kind);
        let mode = |kind| db.find(svc::CAMERA_OPERATING_MODE, kind);
        Some(Self {
            active: rec(ch::ACTIVE)?,
            selected: rec(ch::SELECTED_CAMERA_RECORDING_CONFIGURATION)?,
            audio: rec(ch::RECORDING_AUDIO_ACTIVE)?,
            camera_active: mode(ch::HOMEKIT_CAMERA_ACTIVE)?,
            event_snapshots: mode(ch::EVENT_SNAPSHOTS_ACTIVE)?,
            periodic_snapshots: mode(ch::PERIODIC_SNAPSHOTS_ACTIVE)?,
        })
    }

    fn contains(&self, iid: u64) -> bool {
        [
            self.active,
            self.selected,
            self.audio,
            self.camera_active,
            self.event_snapshots,
            self.periodic_snapshots,
        ]
        .contains(&iid)
    }

    fn settings(&self, db: &Database) -> Settings {
        let num = |iid| db.value(iid).as_u64().unwrap_or_default() as u8;
        Settings {
            active: num(self.active),
            selected: db
                .value(self.selected)
                .as_str()
                .unwrap_or_default()
                .to_string(),
            audio: num(self.audio),
            camera_active: num(self.camera_active),
            event_snapshots: num(self.event_snapshots),
            periodic_snapshots: num(self.periodic_snapshots),
        }
    }
}

type Fragment = Arc<Vec<u8>>;

/// The last few seconds of the camera's video.
struct Prebuffer {
    init: Option<Fragment>,
    /// Fragments with when each was complete.
    fragments: VecDeque<(Instant, Fragment)>,
    /// New fragments, for recordings in progress. Replaced when the prebuffer restarts, which
    /// ends them: what follows needs a new init.
    live: broadcast::Sender<Fragment>,
    full: bool,
}

impl Prebuffer {
    fn new() -> Self {
        Self {
            init: None,
            fragments: VecDeque::new(),
            live: broadcast::channel(16).0,
            full: false,
        }
    }
}

/// One camera's recordings.
pub struct Recorder {
    camera: config::Camera,
    ffmpeg: config::Ffmpeg,
    sources: watch::Receiver<Option<Arc<Sources>>>,
    db: Arc<Database>,
    iids: Iids,
    settings: watch::Sender<Settings>,
    path: PathBuf,
    prebuffer: Mutex<Prebuffer>,
    recording: AtomicBool,
    tasks: TaskTracker,
    shutdown: CancellationToken,
}

impl Recorder {
    /// Starts following the hub's settings, keeping the prebuffer while recording is on, and
    /// serving the data stream `connections`. Settings are kept in `path`.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        camera: config::Camera,
        ffmpeg: config::Ffmpeg,
        sources: watch::Receiver<Option<Arc<Sources>>>,
        db: Arc<Database>,
        path: PathBuf,
        connections: mpsc::Receiver<Connection>,
        shutdown: CancellationToken,
    ) -> Option<Arc<Self>> {
        let iids = Iids::find(&db)?;
        let settings = iids.settings(&db);
        let recorder = Arc::new(Self {
            camera,
            ffmpeg,
            sources,
            db,
            iids,
            settings: watch::channel(settings).0,
            path,
            prebuffer: Mutex::new(Prebuffer::new()),
            recording: AtomicBool::new(false),
            tasks: TaskTracker::new(),
            shutdown,
        });
        recorder.tasks.spawn(recorder.clone().follow_settings());
        recorder.tasks.spawn(recorder.clone().keep_prebuffer());
        recorder.tasks.spawn(recorder.clone().accept(connections));
        Some(recorder)
    }

    /// Waits for every task to end, once shutdown has begun.
    pub async fn stopped(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }

    /// Keeps the settings in step with what controllers write, and saves them.
    async fn follow_settings(self: Arc<Self>) {
        let mut changes = self.db.subscribe();
        loop {
            let r = tokio::select! {
                () = self.shutdown.cancelled() => return,
                r = changes.recv() => r,
            };
            match r {
                Ok(c) if !self.iids.contains(c.iid) => continue,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            }
            let settings = self.iids.settings(&self.db);
            if *self.settings.borrow() == settings {
                continue;
            }
            tracing::info!(
                camera = %self.camera.id,
                active = settings.active,
                camera_active = settings.camera_active,
                audio = settings.audio,
                selected = ?settings.chosen(),
                "recording settings changed"
            );
            if let Err(e) = settings.save(&self.path) {
                tracing::warn!(camera = %self.camera.id, error = %e, "could not save the recording settings");
            }
            self.settings.send_replace(settings);
        }
    }

    /// Runs the prebuffer while recording is on.
    async fn keep_prebuffer(self: Arc<Self>) {
        let mut settings = self.settings.subscribe();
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
            let ran_for = Instant::now();
            tokio::select! {
                () = self.shutdown.cancelled() => {}
                _ = settings.wait_for(|s| !s.enabled()) => {
                    tracing::info!(camera = %self.camera.id, "recording off: prebuffer stopped");
                }
                r = self.prebuffer(&found) => match r {
                    Ok(()) => tracing::warn!(camera = %self.camera.id, "prebuffer stream ended"),
                    Err(e) => tracing::warn!(camera = %self.camera.id, error = %e, "prebuffer failed"),
                },
            }
            *self.lock() = Prebuffer::new();
            if ran_for.elapsed() > Duration::from_secs(30) {
                backoff = Duration::from_secs(1);
            }
            tokio::select! {
                () = self.shutdown.cancelled() => return,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    /// Copies the camera's main stream into the prebuffer until it ends.
    async fn prebuffer(&self, sources: &Sources) -> Result<(), Error> {
        let args = ffmpeg::prebuffer_args(&sources.main.url);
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
                self.keep(segment);
            }
        }
    }

    fn keep(&self, segment: Segment) {
        let keep_for = self
            .settings
            .borrow()
            .chosen()
            .map_or(PREBUFFER, |s| s.prebuffer.max(PREBUFFER));
        let mut p = self.lock();
        match segment {
            Segment::Init(init) => {
                *p = Prebuffer::new();
                p.init = Some(Arc::new(init));
            }
            Segment::Fragment(fragment) => {
                if p.init.is_none() {
                    return;
                }
                let now = Instant::now();
                let fragment = Arc::new(fragment);
                p.fragments.push_back((now, fragment.clone()));
                // A fragment ends when the next starts: drop the first while the second starts
                // early enough.
                while p.fragments.len() > 1 && p.fragments[0].0 + keep_for <= now {
                    p.fragments.pop_front();
                    if !p.full {
                        p.full = true;
                        tracing::info!(camera = %self.camera.id, seconds = keep_for.as_secs(), "prebuffer full");
                    }
                }
                let _ = p.live.send(fragment);
            }
        }
    }

    /// Hands each data stream connection to its own task.
    async fn accept(self: Arc<Self>, mut connections: mpsc::Receiver<Connection>) {
        loop {
            let conn = tokio::select! {
                () = self.shutdown.cancelled() => return,
                c = connections.recv() => match c {
                    Some(c) => c,
                    None => return,
                },
            };
            self.tasks.spawn(self.clone().serve(conn));
        }
    }

    /// Answers a data stream connection's messages until it closes.
    async fn serve(self: Arc<Self>, mut conn: Connection) {
        let peer = conn.peer;
        let result = async {
            loop {
                let msg = tokio::select! {
                    () = self.shutdown.cancelled() => return Ok(()),
                    m = conn.next() => m?,
                };
                self.answer(&mut conn, msg).await?;
            }
        };
        match result.await {
            Ok(()) | Err(Error::Stream(crate::hds::Error::Closed)) => {
                tracing::debug!(camera = %self.camera.id, %peer, "data stream closed");
            }
            Err(e) => {
                tracing::warn!(camera = %self.camera.id, %peer, error = %e, "data stream failed")
            }
        }
    }

    async fn answer(&self, conn: &mut Connection, msg: Message) -> Result<(), Error> {
        if let Some(open) = reply(conn, msg).await? {
            self.open(conn, &open).await?;
        }
        Ok(())
    }

    /// A hub asks for a recording.
    async fn open(&self, conn: &mut Connection, msg: &Message) -> Result<(), Error> {
        let stream_id = msg.body.get("streamId").and_then(Opack::as_int);
        let kind = msg.body.get("type").and_then(Opack::as_str);
        let target = msg.body.get("target").and_then(Opack::as_str);
        let reason = msg
            .body
            .get("reason")
            .and_then(Opack::as_str)
            .unwrap_or_default();
        let Some(stream_id) = stream_id
            .filter(|_| kind == Some("ipcamera.recording") && target == Some("controller"))
        else {
            return refuse(conn, msg, reason::UNSUPPORTED).await;
        };
        let settings = self.settings.borrow().clone();
        let selected = settings.chosen().filter(|_| settings.enabled());
        let Some(selected) = selected else {
            tracing::info!(camera = %self.camera.id, "recording refused: recording is off");
            return refuse(conn, msg, reason::NOT_ALLOWED).await;
        };
        if self.lock().init.is_none() {
            tracing::warn!(camera = %self.camera.id, "recording refused: no video yet");
            return refuse(conn, msg, reason::UNEXPECTED_FAILURE).await;
        }
        if self.recording.swap(true, Ordering::AcqRel) {
            return refuse(conn, msg, reason::BUSY).await;
        }
        struct Done<'a>(&'a AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _done = Done(&self.recording);
        conn.respond(msg, 0, Opack::dict([("status", Opack::Int(0))]))
            .await?;
        tracing::info!(camera = %self.camera.id, stream_id, reason, width = selected.width, height = selected.height, kbps = selected.bitrate_kbps, "recording started");
        let started = Instant::now();
        let ended = self
            .record(conn, stream_id, &selected, settings.audio == 1)
            .await;
        match &ended {
            Ok(how) => {
                tracing::info!(camera = %self.camera.id, stream_id, seconds = started.elapsed().as_secs(), how, "recording ended")
            }
            Err(e) => {
                tracing::warn!(camera = %self.camera.id, stream_id, error = %e, "recording failed")
            }
        }
        ended.map(|_| ())
    }

    /// Sends the recording until the hub closes it, or it ends here. Says how it ended.
    async fn record(
        &self,
        conn: &mut Connection,
        stream_id: i64,
        selected: &Selected,
        audio: bool,
    ) -> Result<&'static str, Error> {
        let (init, backlog, live) = {
            let p = self.lock();
            let init = p.init.clone().ok_or(Error::Pipe)?;
            let backlog: Vec<Fragment> = p.fragments.iter().map(|(_, f)| f.clone()).collect();
            (init, backlog, p.live.subscribe())
        };
        let source_fps = self
            .sources
            .borrow()
            .as_ref()
            .and_then(|s| s.main.fps)
            .unwrap_or(30);
        let job = ffmpeg::Recording {
            width: selected.width,
            height: selected.height,
            fps: selected.fps.min(source_fps.clamp(1, 255) as u8),
            bitrate_kbps: selected.bitrate_kbps,
            profile: selected.profile,
            level: selected.level,
            keyframe_interval: selected.keyframe_interval,
            silent_audio: audio
                .then_some((selected.sample_rate, selected.audio_kbps.clamp(16, 64))),
        };
        let args = ffmpeg::recording_args(self.ffmpeg.hwaccel, &job);
        let pipes = Pipes {
            stdin: true,
            stdout: true,
        };
        let mut process = Process::spawn(
            &self.ffmpeg,
            &args,
            pipes,
            &[],
            &self.camera.id,
            "recording",
        )?;
        let stdin = process.stdin().ok_or(Error::Pipe)?;
        let mut stdout = process.stdout().ok_or(Error::Pipe)?;

        let stop = CancellationToken::new();
        let mut feeding = std::pin::pin!(feed(stdin, init, backlog, live, stop.clone()));
        let mut fed = false;
        let deadline = tokio::time::sleep(MAX_RECORDING);
        let mut deadline = std::pin::pin!(deadline);
        let mut sender = Sender {
            stream_id,
            sequence: 1,
        };
        let mut splitter = Splitter::default();
        let mut buf = vec![0u8; 64 * 1024];
        // Once the recording is ending here, the last fragment waits, to carry endOfStream.
        let mut held: Option<Vec<u8>> = None;
        let mut ending = false;
        loop {
            tokio::select! {
                () = self.shutdown.cancelled() => {
                    close(conn, stream_id, reason::CANCELLED).await?;
                    return Ok("bridge stopping");
                }
                () = &mut feeding, if !fed => {
                    // The camera's video stopped: what ffmpeg has left ends the recording.
                    fed = true;
                    ending = true;
                }
                () = &mut deadline, if !ending => {
                    stop.cancel();
                    ending = true;
                }
                r = stdout.read(&mut buf) => {
                    let n = r?;
                    if n == 0 {
                        match held.take() {
                            Some(last) => sender.send(conn, "mediaFragment", &last, true).await?,
                            None => close(conn, stream_id, reason::NORMAL).await?,
                        }
                        return Ok("video ended");
                    }
                    for segment in splitter.push(&buf[..n])? {
                        match segment {
                            Segment::Init(init) => {
                                sender.send(conn, "mediaInitialization", &init, false).await?;
                            }
                            Segment::Fragment(f) if ending => {
                                if let Some(previous) = held.replace(f) {
                                    sender.send(conn, "mediaFragment", &previous, false).await?;
                                }
                            }
                            Segment::Fragment(f) => {
                                sender.send(conn, "mediaFragment", &f, false).await?;
                            }
                        }
                    }
                }
                m = conn.next() => {
                    let m = m?;
                    if m.is(Kind::Event, "dataSend", "close")
                        && m.body.get("streamId").and_then(Opack::as_int) == Some(stream_id)
                    {
                        return Ok("hub closed it");
                    }
                    if let Some(open) = reply(conn, m).await? {
                        refuse(conn, &open, reason::BUSY).await?;
                    }
                }
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Prebuffer> {
        self.prebuffer.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Stream(#[from] crate::hds::Error),
    #[error("ffmpeg: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Mp4(#[from] crate::media::mp4::Error),
    #[error("ffmpeg's pipes are missing")]
    Pipe,
}

/// Numbers a recording's segments as it sends them.
struct Sender {
    stream_id: i64,
    sequence: i64,
}

impl Sender {
    /// Sends a segment in chunks the data stream can carry.
    async fn send(
        &mut self,
        conn: &mut Connection,
        data_type: &str,
        data: &[u8],
        end_of_stream: bool,
    ) -> Result<(), Error> {
        let chunks: Vec<&[u8]> = data.chunks(CHUNK).collect();
        let last = chunks.len().saturating_sub(1);
        for (i, chunk) in chunks.into_iter().enumerate() {
            let mut metadata = vec![
                ("dataType".to_string(), Opack::text(data_type)),
                ("dataSequenceNumber".to_string(), Opack::Int(self.sequence)),
                (
                    "dataChunkSequenceNumber".to_string(),
                    Opack::Int(i as i64 + 1),
                ),
                ("isLastDataChunk".to_string(), Opack::Bool(i == last)),
            ];
            if i == 0 {
                metadata.push(("dataTotalSize".to_string(), Opack::Int(data.len() as i64)));
            }
            let packet = Opack::dict([
                ("data", Opack::Data(chunk.to_vec())),
                ("metadata", Opack::Dict(metadata)),
            ]);
            let mut body = vec![
                ("streamId".to_string(), Opack::Int(self.stream_id)),
                ("packets".to_string(), Opack::Array(vec![packet])),
            ];
            if end_of_stream && i == last {
                body.push(("endOfStream".to_string(), Opack::Bool(true)));
            }
            conn.event("dataSend", "data", Opack::Dict(body)).await?;
        }
        self.sequence += 1;
        Ok(())
    }
}

/// Writes the prebuffer, then each new fragment, to the recording's ffmpeg, until the camera's
/// video stops or `stop`. Closing stdin then tells ffmpeg to finish.
async fn feed(
    mut stdin: ChildStdin,
    init: Fragment,
    backlog: Vec<Fragment>,
    mut live: broadcast::Receiver<Fragment>,
    stop: CancellationToken,
) {
    let write = async {
        stdin.write_all(&init).await?;
        for f in &backlog {
            stdin.write_all(f).await?;
        }
        // A recording that falls behind the camera, or outlives its prebuffer, ends.
        while let Ok(f) = live.recv().await {
            stdin.write_all(&f).await?;
        }
        std::io::Result::Ok(())
    };
    tokio::select! {
        () = stop.cancelled() => {}
        _ = write => {}
    }
}

/// Answers what needs no recording, handing back a request to open one.
async fn reply(conn: &mut Connection, msg: Message) -> Result<Option<Message>, Error> {
    tracing::trace!(kind = ?msg.kind, protocol = %msg.protocol, topic = %msg.topic, "data stream message");
    if msg.is(Kind::Request, "dataSend", "open") {
        return Ok(Some(msg));
    }
    if msg.is(Kind::Request, "control", "hello") {
        conn.respond(&msg, 0, Opack::dict([])).await?;
    } else if msg.kind == Kind::Request {
        conn.respond(&msg, MISSING_PROTOCOL, Opack::dict([]))
            .await?;
    }
    Ok(None)
}

async fn refuse(conn: &mut Connection, msg: &Message, why: i64) -> Result<(), Error> {
    conn.respond(
        msg,
        PROTOCOL_SPECIFIC_ERROR,
        Opack::dict([("status", Opack::Int(why))]),
    )
    .await?;
    Ok(())
}

async fn close(conn: &mut Connection, stream_id: i64, why: i64) -> Result<(), Error> {
    let body = Opack::dict([
        ("streamId", Opack::Int(stream_id)),
        ("reason", Opack::Int(why)),
    ]);
    conn.event("dataSend", "close", body).await?;
    Ok(())
}

fn b64(bytes: Vec<u8>) -> Value {
    Value::String(B64.encode(bytes))
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    fn selected(width: u16, prebuffer_ms: u32, sample_rate: u8) -> Vec<u8> {
        let recording = Writer::new()
            .u32(1, prebuffer_ms)
            .u64(2, 1)
            .tlv(3, Writer::new().u8(1, 0).tlv(2, Writer::new().u32(1, 4000)));
        let video = Writer::new()
            .u8(1, 0)
            .tlv(2, Writer::new().u8(1, 2).u8(2, 2).u32(3, 2000).u32(4, 4000))
            .tlv(3, Writer::new().u16(1, width).u16(2, 1080).u8(3, 30));
        let audio = Writer::new().u8(1, 0).tlv(
            2,
            Writer::new()
                .u8(1, 1)
                .u8(2, 0)
                .u8(3, sample_rate)
                .u32(4, 24),
        );
        Writer::new()
            .tlv(1, recording)
            .tlv(2, video)
            .tlv(3, audio)
            .finish()
    }

    #[gtest]
    fn reads_the_chosen_configuration() -> Result<()> {
        let s = Selected::parse(&selected(1920, 8000, 2)).or_fail()?;
        expect_that!(
            s,
            eq(&Selected {
                prebuffer: Duration::from_secs(8),
                width: 1920,
                height: 1080,
                fps: 30,
                profile: Profile::High,
                level: Level::L4,
                bitrate_kbps: 2000,
                keyframe_interval: Duration::from_secs(4),
                sample_rate: 24_000,
                audio_kbps: 24,
            })
        );
        expect_that!(Selected::parse(&[1, 0]), none());
        Ok(())
    }

    #[gtest]
    fn records_only_when_on_and_configured() {
        let on = Settings {
            active: 1,
            selected: B64.encode(selected(1280, 4000, 1)),
            ..Settings::default()
        };
        expect_true!(on.enabled());
        expect_false!(
            Settings {
                active: 0,
                ..on.clone()
            }
            .enabled()
        );
        expect_false!(
            Settings {
                camera_active: 0,
                ..on.clone()
            }
            .enabled()
        );
        expect_false!(
            Settings {
                selected: String::new(),
                ..on
            }
            .enabled()
        );
    }

    #[gtest]
    fn keeps_settings_across_restarts() -> Result<()> {
        let dir = tempfile::tempdir().or_fail()?;
        let path = dir.path().join("front-recording.json");
        expect_that!(Settings::load(&path), eq(&Settings::default()));
        let s = Settings {
            active: 1,
            selected: "AQ==".into(),
            audio: 1,
            ..Settings::default()
        };
        s.save(&path).or_fail()?;
        expect_that!(Settings::load(&path), eq(&s));
        Ok(())
    }
}
