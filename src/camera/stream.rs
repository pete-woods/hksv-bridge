//! Live view: HomeKit's Camera RTP Stream Management. A controller sets up endpoints (where to
//! send, and the SRTP keys), then starts, reconfigures and ends streams. For each stream an
//! ffmpeg transcodes to H.264 (and Opus) in fragmented MP4 on a pipe, and the bridge sends it
//! over SRTP from its stream socket, watched by the RTCP the controller sends back.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::Sources;
use super::prebuffer::{self, Feed, Prebuffer};
use super::recording::Settings;
use crate::config;
use crate::hap::accessory::{Context, Status};
use crate::hap::tlv8::{Items, Writer};
use crate::media::ffmpeg::{self, Input, Level, Live, LiveAudio, Pipes, Process, Profile};
use crate::media::mp4::{Segment, Splitter};
use crate::media::rtp::{self, Output};
use crate::media::srtp::MasterKey;

/// How many controllers can watch at once.
pub const MAX_STREAMS: usize = 2;

/// A stream ends when the controller has sent no RTCP for this long: it went away without
/// saying so.
const RTCP_TIMEOUT: Duration = Duration::from_secs(30);

/// The resolutions offered, all at 30fps; ffmpeg scales the camera's stream to the one chosen.
const RESOLUTIONS: [(u16, u16); 12] = [
    (1920, 1080),
    (1280, 960),
    (1280, 720),
    (1024, 768),
    (640, 480),
    (640, 360),
    (480, 360),
    (480, 270),
    (320, 240),
    (320, 180),
    (240, 180),
    (160, 120),
];

pub struct Streaming {
    camera: config::Camera,
    ffmpeg: config::Ffmpeg,
    rtcp: Arc<Rtcp>,
    sources: watch::Receiver<Option<Arc<Sources>>>,
    /// While recording is on: the camera's last few seconds, for an instant start.
    prebuffer: Option<Arc<Prebuffer>>,
    /// Whether the camera is on in Home.
    settings: watch::Receiver<Settings>,
    state: Mutex<State>,
    tasks: TaskTracker,
    shutdown: CancellationToken,
}

#[derive(Default)]
struct State {
    sessions: HashMap<[u8; 16], Session>,
    /// The answer to each connection's last SetupEndpoints write, which it reads back.
    setups: HashMap<u64, Vec<u8>>,
    /// The last SelectedRTPStreamConfiguration written.
    selected: Vec<u8>,
}

struct Session {
    connection: u64,
    controller: SocketAddr,
    srtp_key: MasterKey,
    ssrc: u32,
    /// Where the audio goes, if the controller set it up.
    audio: Option<AudioEndpoint>,
    /// The last parameters started, for resume.
    video: Option<Video>,
    selected_audio: Option<Audio>,
    running: Option<CancellationToken>,
    /// Counts starts, so a stream that ends after a restart leaves its successor alone.
    generation: u64,
}

/// Where a controller wants the audio, and its SRTP key.
#[derive(Debug, Clone)]
struct AudioEndpoint {
    target: SocketAddr,
    srtp_key: MasterKey,
    ssrc: u32,
}

/// The audio a controller asked for.
#[derive(Debug, Clone, Copy)]
struct Audio {
    sample_rate: u32,
    packet_ms: u8,
    payload_type: u8,
    bitrate_kbps: u16,
}

/// The video a controller asked for.
#[derive(Debug, Clone, Copy)]
struct Video {
    profile: Profile,
    level: Level,
    width: u16,
    height: u16,
    fps: u8,
    payload_type: u8,
    bitrate_kbps: u16,
    mtu: u16,
}

impl Streaming {
    pub fn new(
        camera: config::Camera,
        ffmpeg: config::Ffmpeg,
        rtcp: Arc<Rtcp>,
        sources: watch::Receiver<Option<Arc<Sources>>>,
        prebuffer: Option<Arc<Prebuffer>>,
        settings: watch::Receiver<Settings>,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let streaming = Arc::new(Self {
            camera,
            ffmpeg,
            rtcp,
            sources,
            prebuffer,
            settings,
            state: Mutex::new(State::default()),
            tasks: TaskTracker::new(),
            shutdown,
        });
        streaming
            .tasks
            .spawn(streaming.clone().follow_camera_active());
        streaming
    }

    /// Ends every stream when the camera is turned off in Home.
    async fn follow_camera_active(self: Arc<Self>) {
        let mut settings = self.settings.clone();
        loop {
            tokio::select! {
                () = self.shutdown.cancelled() => return,
                r = settings.wait_for(|s| s.camera_active == 0) => if r.is_err() { return },
            }
            let ended = self
                .lock()
                .sessions
                .values_mut()
                .filter_map(|s| s.running.take())
                .map(|running| running.cancel())
                .count();
            if ended > 0 {
                tracing::info!(camera = %self.camera.id, streams = ended, "camera turned off: live streams ended");
            }
            tokio::select! {
                () = self.shutdown.cancelled() => return,
                r = settings.wait_for(|s| s.camera_active != 0) => if r.is_err() { return },
            }
        }
    }

    fn camera_on(&self) -> bool {
        self.settings.borrow().camera_active != 0
    }

    /// Waits for every stream to end, once shutdown has begun.
    pub async fn stopped(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }

    /// StreamingStatus: available, in use when every stream is taken, or unavailable while the
    /// camera is off.
    pub fn status(&self) -> Value {
        let running = self
            .lock()
            .sessions
            .values()
            .filter(|s| s.running.is_some())
            .count();
        let status = if !self.camera_on() {
            2
        } else {
            u8::from(running >= MAX_STREAMS)
        };
        b64(Writer::new().u8(1, status).finish())
    }

    pub fn setup_response(&self, ctx: &Context) -> Value {
        b64(self
            .lock()
            .setups
            .get(&ctx.connection)
            .cloned()
            .unwrap_or_default())
    }

    pub fn selected(&self) -> Value {
        b64(self.lock().selected.clone())
    }

    /// A SetupEndpoints write: where the controller wants the stream, and its SRTP keys.
    pub async fn setup_endpoints(
        &self,
        value: Value,
        ctx: Context,
    ) -> Result<Option<Value>, Status> {
        let items = decode(&value)?;
        let id: [u8; 16] = items
            .get(1)
            .and_then(|b| b.try_into().ok())
            .ok_or(Status::InvalidValue)?;
        let address = items.tlv(3).ok_or(Status::InvalidValue)?;
        let ip: IpAddr = address
            .get(2)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.parse().ok())
            .ok_or(Status::InvalidValue)?;
        let video_port = address.uint(3).ok_or(Status::InvalidValue)? as u16;
        let video_srtp = items.tlv(4).ok_or(Status::InvalidValue)?;
        let audio_srtp = items.tlv(5);
        if video_srtp.u8(1) != Some(0) {
            tracing::warn!(camera = %self.camera.id, suite = ?video_srtp.u8(1), "controller asked for an SRTP suite other than AES_CM_128_HMAC_SHA1_80");
            return Err(Status::InvalidValue);
        }
        let key = video_srtp.get(2).ok_or(Status::InvalidValue)?;
        let salt = video_srtp.get(3).ok_or(Status::InvalidValue)?;
        if key.len() != 16 || salt.len() != 14 {
            return Err(Status::InvalidValue);
        }
        let srtp_key =
            MasterKey::from_concatenated(&[key, salt].concat()).ok_or(Status::InvalidValue)?;
        let audio_port = address.uint(4).map(|p| p as u16);
        let audio_key = audio_srtp.as_ref().and_then(|a| {
            let (key, salt) = (a.get(2)?, a.get(3)?);
            (a.u8(1) == Some(0) && key.len() == 16 && salt.len() == 14)
                .then(|| MasterKey::from_concatenated(&[key, salt].concat()))
                .flatten()
        });

        let local = ctx.local.ip().to_canonical();
        let port = self.rtcp.port;
        let ssrc = ssrc();

        let mut state = self.lock();
        // A controller that sets up again without starting has given up on the earlier setup.
        state
            .sessions
            .retain(|_, s| s.connection != ctx.connection || s.running.is_some());
        let busy = state
            .sessions
            .values()
            .filter(|s| s.running.is_some())
            .count()
            >= MAX_STREAMS;
        let mut response = Writer::new().bytes(1, &id).u8(2, u8::from(busy));
        if !busy {
            let mut audio = Writer::new().u8(1, 0);
            if let Some(a) = &audio_srtp {
                audio = audio
                    .bytes(2, a.get(2).unwrap_or_default())
                    .bytes(3, a.get(3).unwrap_or_default());
            }
            response = response
                .tlv(
                    3,
                    Writer::new()
                        .u8(1, u8::from(local.is_ipv6()))
                        .bytes(2, local.to_string().as_bytes())
                        .u16(3, port)
                        .u16(4, port),
                )
                .tlv(4, Writer::new().u8(1, 0).bytes(2, key).bytes(3, salt))
                .tlv(5, audio)
                .u32(6, ssrc)
                .u32(7, audio_ssrc(ssrc));
            let audio = match (audio_port, audio_key) {
                (Some(port), Some(srtp_key)) if port != 0 => Some(AudioEndpoint {
                    target: SocketAddr::new(ip, port),
                    srtp_key,
                    ssrc: audio_ssrc(ssrc),
                }),
                _ => None,
            };
            state.sessions.insert(
                id,
                Session {
                    connection: ctx.connection,
                    controller: SocketAddr::new(ip, video_port),
                    srtp_key,
                    ssrc,
                    audio,
                    video: None,
                    selected_audio: None,
                    running: None,
                    generation: 0,
                },
            );
        }
        state.setups.insert(ctx.connection, response.finish());
        tracing::debug!(camera = %self.camera.id, session = %hex(&id), busy, "stream endpoints set up");
        Ok(None)
    }

    /// A SelectedRTPStreamConfiguration write: start, suspend, resume, reconfigure or end.
    pub async fn select(self: &Arc<Self>, value: Value) -> Result<Option<Value>, Status> {
        let raw = match &value {
            Value::String(s) => B64.decode(s).map_err(|_| Status::InvalidValue)?,
            _ => return Err(Status::InvalidValue),
        };
        let items = Items::parse(&raw).map_err(|_| Status::InvalidValue)?;
        let control = items.tlv(1).ok_or(Status::InvalidValue)?;
        let id: [u8; 16] = control
            .get(1)
            .and_then(|b| b.try_into().ok())
            .ok_or(Status::InvalidValue)?;
        let command = control.u8(2).ok_or(Status::InvalidValue)?;
        let video = items.tlv(2).map(|v| parse_video(&v)).transpose()?;
        let audio = items.tlv(3).and_then(|a| parse_audio(&a));
        self.lock().selected = raw;
        match command {
            0 => {
                if let Some(s) = self.lock().sessions.remove(&id)
                    && let Some(running) = s.running
                {
                    running.cancel();
                }
                tracing::info!(camera = %self.camera.id, session = %hex(&id), "live stream ended by the controller");
                Ok(None)
            }
            1 | 4 => {
                let video = video.ok_or(Status::InvalidValue)?;
                self.start(id, video, audio)
            }
            2 => {
                if let Some(s) = self.lock().sessions.get_mut(&id)
                    && let Some(running) = s.running.take()
                {
                    running.cancel();
                }
                Ok(None)
            }
            3 => {
                let (video, audio) = self
                    .lock()
                    .sessions
                    .get(&id)
                    .map_or((None, None), |s| (s.video, s.selected_audio));
                self.start(id, video.ok_or(Status::InvalidValue)?, audio)
            }
            _ => Err(Status::InvalidValue),
        }
    }

    fn start(
        self: &Arc<Self>,
        id: [u8; 16],
        video: Video,
        audio: Option<Audio>,
    ) -> Result<Option<Value>, Status> {
        if !self.camera_on() {
            tracing::info!(camera = %self.camera.id, "cannot stream: the camera is off in Home");
            return Err(Status::InsufficientPrivileges);
        }
        let Some(sources) = self.sources.borrow().clone() else {
            tracing::warn!(camera = %self.camera.id, "cannot stream: the camera's streams are not known yet");
            return Err(Status::Communication);
        };
        let feed = self.prebuffer.as_ref().and_then(|p| p.live());
        let copy = self.passes_through(&video, &sources);
        let (name, stream, input) = match (&feed, &sources.sub) {
            // The prebuffer's newest keyframe starts the stream at once; the frames since it
            // are decoded but not sent (or, passed through, sent quickly), so the stream is
            // not behind.
            (Some(feed), _) => (
                "prebuffer",
                &sources.main,
                Input::Prebuffer {
                    skip: feed.age.saturating_sub(Duration::from_millis(100)),
                },
            ),
            (None, Some(sub))
                if !copy
                    && sub.width >= u32::from(video.width)
                    && sub.height >= u32::from(video.height) =>
            {
                ("sub", sub, Input::Camera(sub.url.clone()))
            }
            _ => (
                "main",
                &sources.main,
                Input::Camera(sources.main.url.clone()),
            ),
        };
        let has_audio = match &feed {
            Some(feed) => feed.audio,
            None => stream.audio.is_some(),
        };
        let fps = stream.fps.map_or(video.fps, |f| {
            video.fps.min(u8::try_from(f).unwrap_or(u8::MAX))
        });

        let mut state = self.lock();
        let session = state.sessions.get_mut(&id).ok_or(Status::InvalidValue)?;
        if let Some(earlier) = session.running.take() {
            earlier.cancel();
        }
        let audio_output = match (&session.audio, audio) {
            (Some(endpoint), Some(audio)) if has_audio && self.camera.audio => Some((
                Output {
                    target: endpoint.target,
                    payload_type: audio.payload_type,
                    ssrc: endpoint.ssrc,
                    key: endpoint.srtp_key.clone(),
                    mtu: video.mtu,
                },
                LiveAudio {
                    sample_rate: audio.sample_rate,
                    bitrate_kbps: audio.bitrate_kbps,
                    packet_ms: audio.packet_ms,
                },
            )),
            _ => None,
        };
        let outputs = Outputs {
            video: Output {
                target: session.controller,
                payload_type: video.payload_type,
                ssrc: session.ssrc,
                key: session.srtp_key.clone(),
                mtu: video.mtu,
            },
            audio: audio_output.as_ref().map(|(o, _)| o.clone()),
        };
        let live = Live {
            input,
            width: video.width,
            height: video.height,
            fps,
            bitrate_kbps: video.bitrate_kbps,
            profile: video.profile,
            level: video.level,
            copy,
            audio: audio_output.map(|(_, a)| a),
        };
        // Copied video from the prebuffer needs no ffmpeg unless there is audio to convert.
        let pipeline = if copy && feed.is_some() && live.audio.is_none() {
            Pipeline::Direct
        } else {
            Pipeline::Ffmpeg(live)
        };
        let catch_up = match (&feed, copy) {
            (Some(feed), true) => feed.age,
            _ => Duration::ZERO,
        };
        let has_live_audio = outputs.audio.is_some();
        let cancel = self.shutdown.child_token();
        session.video = Some(video);
        session.selected_audio = audio;
        session.running = Some(cancel.clone());
        session.generation += 1;
        let generation = session.generation;
        let controller = session.controller.ip();
        drop(state);

        tracing::info!(
            camera = %self.camera.id,
            session = %hex(&id),
            source = name,
            width = video.width,
            height = video.height,
            fps,
            kbps = video.bitrate_kbps,
            audio = has_live_audio,
            video = if copy { "copy" } else { "transcode" },
            ffmpeg = matches!(pipeline, Pipeline::Ffmpeg(_)),
            "live stream started"
        );
        let this = self.clone();
        let stream = Stream {
            id,
            generation,
            pipeline,
            outputs,
            feed,
            catch_up,
            controller,
            cancel,
        };
        self.tasks.spawn(async move { this.stream(stream).await });
        Ok(None)
    }

    /// Whether a stream passes the camera's H.264 through rather than re-encoding it.
    fn passes_through(&self, video: &Video, sources: &Sources) -> bool {
        let codec = &sources.main.codec;
        // Without ONVIF the codec is not known; the stream ends if it is not H.264.
        let h264 = codec.is_empty() || codec.eq_ignore_ascii_case("h264");
        h264 && match self.camera.transcode {
            config::Transcode::Always => false,
            config::Transcode::Never => true,
            config::Transcode::Auto => video.height >= AUTO_PASSTHROUGH_HEIGHT,
        }
    }

    /// Runs one stream until it is cancelled, its source ends, or the controller goes quiet.
    async fn stream(self: Arc<Self>, stream: Stream) {
        let Stream {
            id,
            generation,
            pipeline,
            outputs,
            feed,
            catch_up,
            controller,
            cancel,
        } = stream;
        let run = async {
            match pipeline {
                Pipeline::Ffmpeg(live) => {
                    self.run_ffmpeg(live, &outputs, feed, catch_up, &cancel)
                        .await
                }
                Pipeline::Direct => match feed {
                    Some(feed) => self.run_direct(feed, &outputs, catch_up, &cancel).await,
                    None => Ended::Failed("no prebuffer to pass through".into()),
                },
            }
        };
        let camera = self.camera.id.as_str();
        let session = hex(&id);
        tokio::select! {
            ended = run => match ended {
                Ended::Stopped => tracing::debug!(camera, session, "live stream stopped"),
                Ended::Exited(status) => tracing::warn!(camera, session, %status, "ffmpeg ended the live stream"),
                Ended::PrebufferRestarted => tracing::info!(camera, session, "live stream ended: the prebuffer restarted"),
                Ended::Failed(e) => tracing::warn!(camera, session, error = %e, "live stream failed"),
            },
            () = self.rtcp.quiet(controller) => {
                tracing::info!(camera, session, "live stream timed out: no RTCP from the controller");
                cancel.cancel();
            }
        }
        let mut state = self.lock();
        if let Some(s) = state.sessions.get_mut(&id)
            && s.generation == generation
        {
            s.running = None;
        }
    }

    /// An ffmpeg transcodes (or copies) to fragmented MP4, which the bridge sends.
    async fn run_ffmpeg(
        &self,
        live: Live,
        outputs: &Outputs,
        feed: Option<Feed>,
        catch_up: Duration,
        cancel: &CancellationToken,
    ) -> Ended {
        let args = ffmpeg::live_args(self.ffmpeg.hwaccel, &live);
        let secrets = [self.camera.password.expose()];
        let pipes = Pipes {
            stdin: feed.is_some(),
            stdout: true,
        };
        let mut process = match Process::spawn(
            &self.ffmpeg,
            &args,
            pipes,
            &secrets,
            &self.camera.id,
            "live",
        ) {
            Ok(p) => p,
            Err(e) => {
                return Ended::Failed(format!("could not run {}: {e}", self.ffmpeg.path.display()));
            }
        };
        let stdin = process.stdin();
        let Some(stdout) = process.stdout() else {
            return Ended::Failed("ffmpeg's stdout is missing".into());
        };
        let mut feeding = std::pin::pin!(async {
            match (feed, stdin) {
                (Some(feed), Some(stdin)) => prebuffer::feed(stdin, feed, cancel.clone()).await,
                _ => std::future::pending().await,
            }
        });
        let mut sending = std::pin::pin!(send(stdout, &self.rtcp.socket, outputs, catch_up));
        // When the prebuffer stops, stdin closes and ffmpeg finishes.
        let mut fed = false;
        loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    process.kill().await;
                    return Ended::Stopped;
                }
                r = &mut sending => {
                    if let Err(e) = r {
                        process.kill().await;
                        return Ended::Failed(e.to_string());
                    }
                    return match process.wait().await {
                        Ok(status) => Ended::Exited(status),
                        Err(e) => Ended::Failed(e.to_string()),
                    };
                }
                () = &mut feeding, if !fed => fed = true,
            }
        }
    }

    /// The prebuffer's fragments, passed through as they are: no ffmpeg at all.
    async fn run_direct(
        &self,
        mut feed: Feed,
        outputs: &Outputs,
        catch_up: Duration,
        cancel: &CancellationToken,
    ) -> Ended {
        let mut live = rtp::Live::new(
            self.rtcp.socket.clone(),
            &outputs.video,
            outputs.audio.as_ref(),
            catch_up,
        );
        if let Err(e) = live.init(&feed.init) {
            return Ended::Failed(e.to_string());
        }
        let mut reports = tokio::time::interval(Duration::from_secs(1));
        let mut backlog = std::mem::take(&mut feed.backlog).into_iter();
        loop {
            let fragment = match backlog.next() {
                Some(f) => f,
                None => tokio::select! {
                    () = cancel.cancelled() => return Ended::Stopped,
                    _ = reports.tick() => {
                        live.report().await;
                        continue;
                    }
                    f = feed.live.recv() => match f {
                        Ok(f) => f,
                        // Fell too far behind, or the prebuffer restarted and needs a new init.
                        Err(_) => return Ended::PrebufferRestarted,
                    },
                },
            };
            tokio::select! {
                () = cancel.cancelled() => return Ended::Stopped,
                () = live.fragment(&fragment) => {}
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The one UDP socket that takes the RTCP controllers send during live view, shared by every
/// stream of every camera, and when each controller was last heard from.
pub struct Rtcp {
    port: u16,
    /// Live view's RTP and RTCP leave from here too, so the controller hears from the port it
    /// was told.
    socket: Arc<UdpSocket>,
    heard: Mutex<HashMap<IpAddr, Instant>>,
}

impl Rtcp {
    /// Binds `address`; port 0 lets the kernel choose.
    pub async fn bind(address: SocketAddr) -> std::io::Result<Arc<Self>> {
        let socket = crate::net::udp_socket(address)?;
        let port = socket.local_addr()?.port();
        Ok(Arc::new(Self {
            port,
            socket: Arc::new(socket),
            heard: Mutex::new(HashMap::new()),
        }))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Notes who sends RTCP to the socket, until `shutdown`. The packets themselves are not
    /// needed: that they arrive says the controller is still watching.
    pub async fn listen(self: Arc<Self>, shutdown: CancellationToken) {
        let socket = self.socket.clone();
        let mut buf = [0u8; 1500];
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                r = socket.recv_from(&mut buf) => match r {
                    Ok((_, from)) => {
                        self.lock().insert(from.ip().to_canonical(), Instant::now());
                    }
                    // An ICMP error from an earlier send, say: not the controller going away.
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
            }
        }
    }

    /// Resolves once `controller` has sent nothing for `RTCP_TIMEOUT`, counting from now.
    async fn quiet(&self, controller: IpAddr) {
        let controller = controller.to_canonical();
        let since = Instant::now();
        loop {
            let last = self
                .lock()
                .get(&controller)
                .copied()
                .map_or(since, |t| t.max(since));
            let silent = last.elapsed();
            if silent >= RTCP_TIMEOUT {
                return;
            }
            tokio::time::sleep(RTCP_TIMEOUT - silent).await;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Instant>> {
        self.heard.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// `transcode: auto` passes through views at least this tall: what Home asks for on the home
/// network; away from home it asks for much less.
const AUTO_PASSTHROUGH_HEIGHT: u16 = 720;

/// A live stream about to run.
struct Stream {
    id: [u8; 16],
    generation: u64,
    pipeline: Pipeline,
    outputs: Outputs,
    feed: Option<Feed>,
    /// How much of the start is old and to be sent quickly.
    catch_up: Duration,
    controller: IpAddr,
    cancel: CancellationToken,
}

/// What makes a stream's media.
enum Pipeline {
    /// An ffmpeg, transcoding or copying.
    Ffmpeg(Live),
    /// The prebuffer's fragments, straight to RTP.
    Direct,
}

/// How a stream ended.
enum Ended {
    Stopped,
    Exited(std::process::ExitStatus),
    PrebufferRestarted,
    Failed(String),
}

/// A picture size and frame rate to offer HomeKit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    pub width: u16,
    pub height: u16,
    pub fps: u8,
}

/// Video attributes for `offered` at 30fps, with `native` first if it is not among them.
pub fn sizes(offered: &[(u16, u16)], native: Option<Size>) -> Vec<Vec<u8>> {
    let extra = native.filter(|n| !offered.contains(&(n.width, n.height)));
    extra
        .into_iter()
        .chain(offered.iter().map(|&(width, height)| Size {
            width,
            height,
            fps: 30,
        }))
        .map(|s| {
            Writer::new()
                .u16(1, s.width)
                .u16(2, s.height)
                .u8(3, s.fps)
                .finish()
        })
        .collect()
}

/// Where a stream's RTP goes.
struct Outputs {
    video: Output,
    audio: Option<Output>,
}

/// Sends the fragmented MP4 ffmpeg writes to `stdout` over RTP, with a sender report each second,
/// until ffmpeg closes it.
async fn send(
    mut stdout: impl tokio::io::AsyncRead + Unpin,
    socket: &Arc<UdpSocket>,
    outputs: &Outputs,
    catch_up: Duration,
) -> Result<(), SendError> {
    let mut live = rtp::Live::new(
        socket.clone(),
        &outputs.video,
        outputs.audio.as_ref(),
        catch_up,
    );
    let mut splitter = Splitter::default();
    let mut reports = tokio::time::interval(Duration::from_secs(1));
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = tokio::select! {
            r = stdout.read(&mut buf) => r?,
            _ = reports.tick() => {
                live.report().await;
                continue;
            }
        };
        if n == 0 {
            return Ok(());
        }
        for segment in splitter.push(&buf[..n])? {
            match segment {
                Segment::Init(init) => live.init(&init)?,
                Segment::Fragment(fragment) => live.fragment(&fragment).await,
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum SendError {
    #[error("reading ffmpeg: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Mp4(#[from] crate::media::mp4::Error),
    #[error(transparent)]
    Unsendable(#[from] rtp::Unsendable),
}

/// The SupportedVideoStreamConfiguration value: H.264 at every offered size, and at the camera's
/// own, `native`, when its video is passed through.
pub fn supported_video(native: Option<Size>) -> Value {
    let codec_params = Writer::new()
        .list(1, [0u8, 1, 2].map(|profile| vec![profile]))
        .list(2, [0u8, 1, 2].map(|level| vec![level]))
        .u8(3, 0);
    let attributes = sizes(&RESOLUTIONS, native);
    let config = Writer::new()
        .u8(1, 0)
        .tlv(2, codec_params)
        .list(3, attributes);
    b64(Writer::new().tlv(1, config).finish())
}

/// The SupportedAudioStreamConfiguration value: the camera's audio as Opus, mono, at 16 kHz.
pub fn supported_audio() -> Value {
    let params = Writer::new().u8(1, 1).u8(2, 0).u8(3, 1);
    let opus = Writer::new().u8(1, 3).tlv(2, params);
    b64(Writer::new().tlv(1, opus).u8(2, 0).finish())
}

/// The SupportedRTPConfiguration value: AES_CM_128_HMAC_SHA1_80 only.
pub fn supported_rtp() -> Value {
    b64(Writer::new().u8(2, 0).finish())
}

fn parse_video(v: &Items) -> Result<Video, Status> {
    let params = v.tlv(2).ok_or(Status::InvalidValue)?;
    let attrs = v.tlv(3).ok_or(Status::InvalidValue)?;
    let rtp = v.tlv(4).ok_or(Status::InvalidValue)?;
    Ok(Video {
        profile: Profile::from_hap(params.u8(1).unwrap_or(1)),
        level: Level::from_hap(params.u8(2).unwrap_or(0)),
        width: attrs.uint(1).ok_or(Status::InvalidValue)? as u16,
        height: attrs.uint(2).ok_or(Status::InvalidValue)? as u16,
        fps: attrs.u8(3).unwrap_or(30),
        payload_type: rtp.u8(1).unwrap_or(99),
        bitrate_kbps: rtp.uint(3).unwrap_or(300) as u16,
        mtu: rtp.uint(5).map_or(1378, |m| m as u16),
    })
}

/// The selected audio: Opus only, as that is all the bridge offers.
fn parse_audio(a: &Items) -> Option<Audio> {
    if a.u8(1) != Some(3) {
        return None;
    }
    let params = a.tlv(2)?;
    let rtp = a.tlv(3)?;
    let sample_rate = match params.u8(3) {
        Some(0) => 8_000,
        Some(2) => 24_000,
        _ => 16_000,
    };
    Some(Audio {
        sample_rate,
        packet_ms: params.u8(4).unwrap_or(20),
        payload_type: rtp.u8(1).unwrap_or(110),
        bitrate_kbps: rtp.uint(3).map_or(24, |k| k.clamp(8, 64) as u16),
    })
}

/// The audio's SSRC: one after the video's.
fn audio_ssrc(video: u32) -> u32 {
    video.wrapping_add(1) & 0x7fff_ffff
}

fn decode(value: &Value) -> Result<Items, Status> {
    let Value::String(s) = value else {
        return Err(Status::InvalidValue);
    };
    let raw = B64.decode(s).map_err(|_| Status::InvalidValue)?;
    Items::parse(&raw).map_err(|_| Status::InvalidValue)
}

/// A random SSRC that fits ffmpeg's signed option.
fn ssrc() -> u32 {
    (u32::from_be_bytes(crate::random::bytes::<4>()) & 0x7fff_ffff).max(1)
}

fn b64(bytes: Vec<u8>) -> Value {
    Value::String(B64.encode(bytes))
}

fn hex(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn offers_the_cameras_own_size_first_when_it_is_not_offered_already() {
        let native = Size {
            width: 2688,
            height: 1520,
            fps: 20,
        };
        let offered = [(1920, 1080), (1280, 720)];
        let attrs = |v: Vec<Vec<u8>>| -> Vec<(u64, u64, u64)> {
            v.iter()
                .filter_map(|a| {
                    let items = Items::parse(a).ok()?;
                    Some((items.uint(1)?, items.uint(2)?, items.uint(3)?))
                })
                .collect()
        };
        expect_that!(
            attrs(sizes(&offered, Some(native))),
            elements_are![
                eq(&(2688, 1520, 20)),
                eq(&(1920, 1080, 30)),
                eq(&(1280, 720, 30))
            ]
        );
        expect_that!(
            attrs(sizes(&offered, None)),
            elements_are![eq(&(1920, 1080, 30)), eq(&(1280, 720, 30))]
        );
        let already = Size {
            width: 1280,
            height: 720,
            fps: 20,
        };
        expect_that!(
            attrs(sizes(&offered, Some(already))),
            len(eq(2)),
            "no duplicate"
        );
    }
}
