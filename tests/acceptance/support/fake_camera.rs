//! A fake ONVIF camera: device, media and event services on loopback, modelled on what the
//! Hikvision DS-2CD2342WD-I answers. It checks WS-Security password digests like a real camera,
//! and the test fires motion events at it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha1::{Digest, Sha1};
use tokio::sync::Notify;

pub const USERNAME: &str = "admin";
pub const PASSWORD: &str = "fake-camera-pa55";

pub struct FakeCamera {
    addr: SocketAddr,
    state: Arc<Shared>,
    _server: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Shared {
    inner: Mutex<Inner>,
    queued: Notify,
    /// The main stream is H.265 rather than H.264, and, as on newer cameras, only Media2
    /// lists it.
    h265: bool,
    /// The camera has a Media2 service.
    media2: bool,
    /// The main stream carries G.711 audio, as cameras with a microphone send.
    audio: bool,
}

#[derive(Default)]
struct Inner {
    /// Pull points by id, each with the notifications waiting for it.
    pull_points: BTreeMap<u32, Vec<String>>,
    next_id: u32,
    /// Requests by action name.
    calls: BTreeMap<String, u32>,
    refused: u32,
    /// Video streams being read now.
    viewers: usize,
}

impl FakeCamera {
    pub async fn start() -> Self {
        Self::serve(false, true, false).await
    }

    /// A camera with a microphone, whose main stream carries G.711 audio.
    pub async fn start_with_audio() -> Self {
        Self::serve(false, true, true).await
    }

    /// A camera whose main stream is H.265, as many cameras send by default, listed only in
    /// Media2.
    pub async fn start_h265() -> Self {
        Self::serve(true, true, false).await
    }

    /// An older camera, with only the Media service.
    pub async fn start_without_media2() -> Self {
        Self::serve(false, false, false).await
    }

    async fn serve(h265: bool, media2: bool, audio: bool) -> Self {
        let state = Arc::new(Shared {
            h265,
            media2,
            audio,
            ..Shared::default()
        });
        let app = Router::new()
            .route("/onvif/device_service", post(device))
            .route("/onvif/Media", post(media))
            .route("/onvif/Media2", post(media2_service))
            .route("/onvif/Events", post(events))
            .route("/onvif/Events/pull/{id}", post(pull_point))
            .route("/snapshot.jpg", get(snapshot))
            .route("/main.ts", get(main_stream))
            .route("/sub.ts", get(sub_stream))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake camera");
        let addr = listener.local_addr().expect("fake camera address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            addr,
            state,
            _server: server,
        }
    }

    /// The camera's address as the config gives it: `host:port`.
    pub fn address(&self) -> String {
        self.addr.to_string()
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// Fires a `CellMotionDetector/Motion` event at every subscriber.
    pub fn motion(&self, active: bool) {
        self.event("RuleEngine/CellMotionDetector/Motion", "IsMotion", active);
    }

    /// Fires a change of `topic` (without its `tns1:` prefix) at every subscriber, with one data
    /// item.
    pub fn event(&self, topic: &str, item: &str, value: impl std::fmt::Display) {
        let msg = notification(&format!("tns1:{topic}"), "Changed", item, value);
        let mut inner = self.state.inner.lock().expect("lock");
        for queue in inner.pull_points.values_mut() {
            queue.push(msg.clone());
        }
        drop(inner);
        self.state.queued.notify_waiters();
    }

    /// How many pull-point subscriptions are open.
    pub fn subscriptions(&self) -> usize {
        self.state.inner.lock().expect("lock").pull_points.len()
    }

    /// How many requests were refused for a bad login.
    pub fn refused(&self) -> u32 {
        self.state.inner.lock().expect("lock").refused
    }

    /// How many times `action` was called with a good login.
    pub fn calls(&self, action: &str) -> u32 {
        self.state
            .inner
            .lock()
            .expect("lock")
            .calls
            .get(action)
            .copied()
            .unwrap_or_default()
    }

    /// How many of the camera's video streams are being read now.
    pub fn viewers(&self) -> usize {
        self.state.inner.lock().expect("lock").viewers
    }

    /// Waits until `n` video streams are being read.
    pub async fn wait_for_viewers(&self, n: usize, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while self.viewers() != n {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    /// Waits until at least `n` pull-point subscriptions are open.
    pub async fn wait_for_subscriptions(&self, n: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while self.subscriptions() < n {
            assert!(
                tokio::time::Instant::now() < deadline,
                "no {n} subscriptions within 20s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

async fn device(State(state): State<Arc<Shared>>, body: String) -> Response {
    if body.contains("GetSystemDateAndTime") {
        // Needs no login, as on real cameras.
        let now = jiff::Timestamp::now().in_tz("UTC").expect("UTC");
        return soap(&format!(
            "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:DateTimeType>NTP</tt:DateTimeType><tt:UTCDateTime><tt:Time><tt:Hour>{}</tt:Hour><tt:Minute>{}</tt:Minute><tt:Second>{}</tt:Second></tt:Time><tt:Date><tt:Year>{}</tt:Year><tt:Month>{}</tt:Month><tt:Day>{}</tt:Day></tt:Date></tt:UTCDateTime></tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>",
            now.hour(),
            now.minute(),
            now.second(),
            now.year(),
            now.month(),
            now.day()
        ));
    }
    if let Err(r) = authorize(&state, &body) {
        return r;
    }
    if body.contains("GetServices") {
        count(&state, "GetServices");
        // Advertise the camera's own LAN address, as cameras do; the bridge must keep using the
        // address it reached the device service on.
        let media2 = if state.media2 {
            "<tds:Service><tds:Namespace>http://www.onvif.org/ver20/media/wsdl</tds:Namespace><tds:XAddr>http://192.0.2.1/onvif/Media2</tds:XAddr></tds:Service>"
        } else {
            ""
        };
        return soap(&format!(
            "<tds:GetServicesResponse>\
             <tds:Service><tds:Namespace>http://www.onvif.org/ver10/device/wsdl</tds:Namespace><tds:XAddr>http://192.0.2.1/onvif/device_service</tds:XAddr></tds:Service>\
             <tds:Service><tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace><tds:XAddr>http://192.0.2.1/onvif/Media</tds:XAddr></tds:Service>\
             {media2}\
             <tds:Service><tds:Namespace>http://www.onvif.org/ver10/events/wsdl</tds:Namespace><tds:XAddr>http://192.0.2.1/onvif/Events</tds:XAddr></tds:Service>\
             </tds:GetServicesResponse>"
        ));
    }
    if body.contains("GetDeviceInformation") {
        count(&state, "GetDeviceInformation");
        return soap(
            "<tds:GetDeviceInformationResponse><tds:Manufacturer>HIKVISION</tds:Manufacturer><tds:Model>DS-2CD2342WD-I</tds:Model><tds:FirmwareVersion>V5.5.82 build 190909</tds:FirmwareVersion><tds:SerialNumber>FAKE0001</tds:SerialNumber><tds:HardwareId>88</tds:HardwareId></tds:GetDeviceInformationResponse>",
        );
    }
    fault("ter:ActionNotSupported", "unsupported device action")
}

async fn media(State(state): State<Arc<Shared>>, headers: HeaderMap, body: String) -> Response {
    if let Err(r) = authorize(&state, &body) {
        return r;
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    if body.contains("GetProfiles") {
        count(&state, "GetProfiles");
        // Newer cameras list their H.265 profiles only in Media2.
        let main = if state.h265 {
            String::new()
        } else {
            let audio = if state.audio { AUDIO_ENCODER } else { "" };
            profile("Profile_1", "mainStream", "H264", 1280, 720, 10, audio)
        };
        return soap(&format!(
            "<trt:GetProfilesResponse>{main}{}</trt:GetProfilesResponse>",
            profile("Profile_2", "subStream", "H264", 320, 180, 15, "")
        ));
    }
    if body.contains("GetStreamUri") {
        count(&state, "GetStreamUri");
        let stream = if body.contains("Profile_2") {
            "sub"
        } else {
            "main"
        };
        return soap(&format!(
            "<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>http://{host}/{stream}.ts</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT60S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse>"
        ));
    }
    if body.contains("GetSnapshotUri") {
        count(&state, "GetSnapshotUri");
        return soap(&format!(
            "<trt:GetSnapshotUriResponse><trt:MediaUri><tt:Uri>http://{host}/snapshot.jpg</tt:Uri></trt:MediaUri></trt:GetSnapshotUriResponse>"
        ));
    }
    fault("ter:ActionNotSupported", "unsupported media action")
}

/// Media2, as the Hikvision DS-2CD2342WD-I answers it.
async fn media2_service(
    State(state): State<Arc<Shared>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !state.media2 {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Err(r) = authorize(&state, &body) {
        return r;
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    if body.contains("GetProfiles") {
        count(&state, "Media2 GetProfiles");
        let encoding = if state.h265 { "H265" } else { "H264" };
        let audio = if state.audio { AUDIO_ENCODER2 } else { "" };
        return soap(&format!(
            "<tr2:GetProfilesResponse>{}{}</tr2:GetProfilesResponse>",
            profile2("Profile_1", "mainStream", encoding, 1280, 720, 10, audio),
            profile2("Profile_2", "subStream", "H264", 320, 180, 15, "")
        ));
    }
    if body.contains("GetStreamUri") {
        count(&state, "Media2 GetStreamUri");
        let stream = if body.contains("Profile_2") {
            "sub"
        } else {
            "main"
        };
        return soap(&format!(
            "<tr2:GetStreamUriResponse><tr2:Uri>http://{host}/{stream}.ts</tr2:Uri></tr2:GetStreamUriResponse>"
        ));
    }
    if body.contains("GetSnapshotUri") {
        count(&state, "Media2 GetSnapshotUri");
        return soap(&format!(
            "<tr2:GetSnapshotUriResponse><tr2:Uri>http://{host}/snapshot.jpg</tr2:Uri></tr2:GetSnapshotUriResponse>"
        ));
    }
    fault("ter:ActionNotSupported", "unsupported Media2 action")
}

async fn events(State(state): State<Arc<Shared>>, headers: HeaderMap, body: String) -> Response {
    if let Err(r) = authorize(&state, &body) {
        return r;
    }
    if !body.contains("CreatePullPointSubscription") {
        return fault("ter:ActionNotSupported", "unsupported events action");
    }
    count(&state, "CreatePullPointSubscription");
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let id = {
        let mut inner = state.inner.lock().expect("lock");
        inner.next_id += 1;
        let id = inner.next_id;
        // Like real cameras, a new subscription first gets the current state.
        let initial = notification(
            "tns1:RuleEngine/CellMotionDetector/Motion",
            "Initialized",
            "IsMotion",
            false,
        );
        inner.pull_points.insert(id, vec![initial]);
        id
    };
    soap(&format!(
        "<tev:CreatePullPointSubscriptionResponse><tev:SubscriptionReference><wsa:Address>http://{host}/onvif/Events/pull/{id}</wsa:Address></tev:SubscriptionReference><wsnt:CurrentTime>2026-12-30T11:40:09Z</wsnt:CurrentTime><wsnt:TerminationTime>2026-12-30T11:42:09Z</wsnt:TerminationTime></tev:CreatePullPointSubscriptionResponse>"
    ))
}

async fn pull_point(
    State(state): State<Arc<Shared>>,
    Path(id): Path<u32>,
    body: String,
) -> Response {
    if let Err(r) = authorize(&state, &body) {
        return r;
    }
    if !state
        .inner
        .lock()
        .expect("lock")
        .pull_points
        .contains_key(&id)
    {
        return fault("wsrf-rw:ResourceUnknownFault", "no such subscription");
    }
    if body.contains("Unsubscribe") {
        count(&state, "Unsubscribe");
        state.inner.lock().expect("lock").pull_points.remove(&id);
        return soap("<wsnt:UnsubscribeResponse/>");
    }
    if body.contains("Renew") {
        count(&state, "Renew");
        return soap(
            "<wsnt:RenewResponse><wsnt:TerminationTime>2026-12-30T11:44:09Z</wsnt:TerminationTime></wsnt:RenewResponse>",
        );
    }
    if !body.contains("PullMessages") {
        return fault("ter:ActionNotSupported", "unsupported pull point action");
    }
    count(&state, "PullMessages");
    // Long-poll, but for at most two seconds whatever the bridge asks, to keep tests quick.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let queued = state.queued.notified();
        let messages = state
            .inner
            .lock()
            .expect("lock")
            .pull_points
            .get_mut(&id)
            .map(std::mem::take)
            .unwrap_or_default();
        if !messages.is_empty() || tokio::time::Instant::now() >= deadline {
            return soap(&format!(
                "<tev:PullMessagesResponse><tev:CurrentTime>2026-12-30T11:40:10Z</tev:CurrentTime><tev:TerminationTime>2026-12-30T11:42:10Z</tev:TerminationTime>{}</tev:PullMessagesResponse>",
                messages.concat()
            ));
        }
        let _ = tokio::time::timeout_at(deadline, queued).await;
    }
}

/// The JPEG the fake camera serves as its snapshot.
pub const SNAPSHOT: &[u8] = b"\xff\xd8\xff\xe0fake snapshot\xff\xd9";

const REALM: &str = "IP Camera(FAKE)";
const NONCE: &str = "4e6a6b324e6a4e6b4d6a51364e7a4d33";

/// Serves the snapshot behind HTTP Digest authentication, as Hikvision cameras do.
async fn snapshot(State(state): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| digest_ok(h, "GET"));
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                format!(
                    "Digest qop=\"auth\", realm=\"{REALM}\", nonce=\"{NONCE}\", stale=\"FALSE\""
                ),
            )],
        )
            .into_response();
    }
    count(&state, "snapshot");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/jpeg")],
        Bytes::from_static(SNAPSHOT),
    )
        .into_response()
}

/// Checks an RFC 2617 Digest response with qop=auth.
fn digest_ok(header: &str, method: &str) -> bool {
    let Some(params) = header.strip_prefix("Digest ") else {
        return false;
    };
    let get = |name: &str| {
        params.split(", ").find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k.trim() == name).then(|| v.trim().trim_matches('"').to_string())
        })
    };
    let (Some(user), Some(uri), Some(nc), Some(cnonce), Some(response)) = (
        get("username"),
        get("uri"),
        get("nc"),
        get("cnonce"),
        get("response"),
    ) else {
        return false;
    };
    let md5 = |s: String| {
        use md5::Digest as _;
        md5::Md5::digest(s.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let ha1 = md5(format!("{user}:{REALM}:{PASSWORD}"));
    let ha2 = md5(format!("{method}:{uri}"));
    user == USERNAME && response == md5(format!("{ha1}:{NONCE}:{nc}:{cnonce}:auth:{ha2}"))
}

/// Checks the WS-Security `UsernameToken`: the right user, and a password digest of
/// nonce + created + password.
fn authorize(state: &Shared, body: &str) -> Result<(), Response> {
    let ok = (|| {
        let user = between(body, "<Username>", "</Username>")?;
        let digest = between(body, "#PasswordDigest\">", "</Password>")?;
        let nonce = B64
            .decode(between(body, "#Base64Binary\">", "</Nonce>")?)
            .ok()?;
        let created_end = body.find("</Created>")?;
        let created = &body[body[..created_end].rfind('>')? + 1..created_end];
        let mut sha = Sha1::new();
        sha.update(&nonce);
        sha.update(created.as_bytes());
        sha.update(PASSWORD.as_bytes());
        Some(user == USERNAME && B64.encode(sha.finalize()) == digest)
    })()
    .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        state.inner.lock().expect("lock").refused += 1;
        Err(fault(
            "ter:NotAuthorized",
            "The action requested requires authorization and the sender is not authorized",
        ))
    }
}

async fn main_stream(State(state): State<Arc<Shared>>) -> Response {
    count(&state, "main.ts");
    let (h265, audio) = (state.h265, state.audio);
    let video = tokio::task::spawn_blocking(move || {
        if h265 {
            h265_video().clone()
        } else if audio {
            audio_video().clone()
        } else {
            video().main.clone()
        }
    })
    .await
    .expect("make video");
    live(state, &video)
}

async fn sub_stream(State(state): State<Arc<Shared>>) -> Response {
    count(&state, "sub.ts");
    let video = tokio::task::spawn_blocking(|| video().sub.clone())
        .await
        .expect("make video");
    live(state, &video)
}

/// Test videos, made once per test run.
struct Videos {
    main: Arc<Vec<u8>>,
    sub: Arc<Vec<u8>>,
}

const VIDEO_SECONDS: usize = 30;

fn video() -> &'static Videos {
    static VIDEOS: std::sync::OnceLock<Videos> = std::sync::OnceLock::new();
    VIDEOS.get_or_init(|| Videos {
        main: make_video("main.ts", "1280x720", "libx264"),
        sub: make_video("sub.ts", "320x180", "libx264"),
    })
}

/// The main stream of a camera sending H.265, made once per test run.
fn h265_video() -> &'static Arc<Vec<u8>> {
    static VIDEO: std::sync::OnceLock<Arc<Vec<u8>>> = std::sync::OnceLock::new();
    VIDEO.get_or_init(|| make_video("main.ts", "1280x720", "libx265"))
}

/// The main stream of a camera with a microphone, made once per test run.
fn audio_video() -> &'static Arc<Vec<u8>> {
    static VIDEO: std::sync::OnceLock<Arc<Vec<u8>>> = std::sync::OnceLock::new();
    VIDEO.get_or_init(|| make_video_with("main.mkv", "1280x720", "libx264", true))
}

fn make_video(name: &str, size: &str, encoder: &str) -> Arc<Vec<u8>> {
    make_video_with(name, size, encoder, false)
}

/// With `audio`, a tone as G.711 µ-law at 8 kHz beside the video, in Matroska, which holds
/// G.711 where MPEG-TS cannot.
fn make_video_with(name: &str, size: &str, encoder: &str, audio: bool) -> Arc<Vec<u8>> {
    let dir = tempfile::tempdir().expect("video dir");
    let path = dir.path().join(name);
    let seconds = VIDEO_SECONDS.to_string();
    let mut ffmpeg = std::process::Command::new("ffmpeg");
    ffmpeg
        .args(["-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i"])
        .arg(format!("testsrc2=size={size}:rate=10"));
    if audio {
        ffmpeg.args(["-f", "lavfi", "-i", "sine=frequency=440:sample_rate=8000"]);
    }
    ffmpeg
        .args(["-t", &seconds])
        .args(["-c:v", encoder, "-preset", "ultrafast", "-g", "10"])
        .args(["-pix_fmt", "yuv420p"]);
    if audio {
        ffmpeg.args(["-c:a", "pcm_mulaw", "-ac", "1", "-f", "matroska"]);
    } else {
        ffmpeg.args(["-f", "mpegts"]);
    }
    let status = ffmpeg
        .arg(&path)
        .status()
        .expect("run ffmpeg to make the test video");
    assert!(status.success(), "ffmpeg failed to make {name}");
    Arc::new(std::fs::read(&path).expect("read test video"))
}

/// Serves `video` at the pace it plays, like a camera's live stream, after a second's head start.
fn live(state: Arc<Shared>, video: &Arc<Vec<u8>>) -> Response {
    struct Viewer(Arc<Shared>);
    impl Drop for Viewer {
        fn drop(&mut self) {
            self.0.inner.lock().expect("lock").viewers -= 1;
        }
    }
    state.inner.lock().expect("lock").viewers += 1;
    let viewer = Viewer(state);
    let video = video.clone();
    let tick = Duration::from_millis(100);
    let per_tick = video.len().div_ceil(VIDEO_SECONDS * 10);
    let first = (per_tick * 10).min(video.len());
    let stream = futures_util::stream::unfold((0usize, viewer), move |(at, viewer)| {
        let video = video.clone();
        async move {
            if at >= video.len() {
                return None;
            }
            let end = if at == 0 {
                first
            } else {
                (at + per_tick).min(video.len())
            };
            if at > 0 {
                tokio::time::sleep(tick).await;
            }
            let chunk = Bytes::copy_from_slice(&video[at..end]);
            Some((Ok::<_, std::io::Error>(chunk), (end, viewer)))
        }
    });
    (
        [(header::CONTENT_TYPE, "video/mp2t")],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

fn count(state: &Shared, action: &str) {
    *state
        .inner
        .lock()
        .expect("lock")
        .calls
        .entry(action.to_string())
        .or_default() += 1;
}

/// A Media profile's G.711 audio encoder, as Hikvision lists it.
const AUDIO_ENCODER: &str = "<tt:AudioEncoderConfiguration token=\"AE_1\"><tt:Name>AudioEncoder</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>G711</tt:Encoding><tt:Bitrate>64</tt:Bitrate><tt:SampleRate>8</tt:SampleRate></tt:AudioEncoderConfiguration>";

/// The same in Media2, which names G.711 µ-law `PCMU`.
const AUDIO_ENCODER2: &str = "<tr2:AudioEncoder token=\"AE_1\"><tt:Name>AudioEncoder</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>PCMU</tt:Encoding><tt:Bitrate>64</tt:Bitrate><tt:SampleRate>8</tt:SampleRate></tr2:AudioEncoder>";

fn profile(
    token: &str,
    name: &str,
    encoding: &str,
    width: u32,
    height: u32,
    fps: u32,
    audio: &str,
) -> String {
    format!(
        "<trt:Profiles token=\"{token}\" fixed=\"true\"><tt:Name>{name}</tt:Name><tt:VideoEncoderConfiguration token=\"VE_{token}\"><tt:Name>VideoEncoder</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>{encoding}</tt:Encoding><tt:Resolution><tt:Width>{width}</tt:Width><tt:Height>{height}</tt:Height></tt:Resolution><tt:Quality>3</tt:Quality><tt:RateControl><tt:FrameRateLimit>{fps}</tt:FrameRateLimit><tt:EncodingInterval>1</tt:EncodingInterval><tt:BitrateLimit>1024</tt:BitrateLimit></tt:RateControl></tt:VideoEncoderConfiguration>{audio}</trt:Profiles>"
    )
}

/// A Media2 profile: configurations under `Configurations`, the frame rate a decimal.
fn profile2(
    token: &str,
    name: &str,
    encoding: &str,
    width: u32,
    height: u32,
    fps: u32,
    audio: &str,
) -> String {
    format!(
        "<tr2:Profiles token=\"{token}\" fixed=\"true\"><tr2:Name>{name}</tr2:Name><tr2:Configurations><tr2:VideoSource token=\"VideoSourceToken\"><tt:Name>VideoSourceConfig</tt:Name><tt:UseCount>2</tt:UseCount><tt:SourceToken>VideoSource_1</tt:SourceToken><tt:Bounds x=\"0\" y=\"0\" width=\"{width}\" height=\"{height}\"></tt:Bounds></tr2:VideoSource><tr2:VideoEncoder token=\"VE_{token}\" GovLength=\"10\" Profile=\"Main\"><tt:Name>VideoEncoder</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>{encoding}</tt:Encoding><tt:Resolution><tt:Width>{width}</tt:Width><tt:Height>{height}</tt:Height></tt:Resolution><tt:RateControl ConstantBitRate=\"false\"><tt:FrameRateLimit>{fps}.000000</tt:FrameRateLimit><tt:BitrateLimit>1024</tt:BitrateLimit></tt:RateControl></tr2:VideoEncoder>{audio}</tr2:Configurations></tr2:Profiles>"
    )
}

fn notification(topic: &str, operation: &str, item: &str, value: impl std::fmt::Display) -> String {
    format!(
        "<wsnt:NotificationMessage><wsnt:Topic Dialect=\"http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet\">{topic}</wsnt:Topic><wsnt:Message><tt:Message UtcTime=\"2026-12-30T11:40:10Z\" PropertyOperation=\"{operation}\"><tt:Source><tt:SimpleItem Name=\"VideoSourceConfigurationToken\" Value=\"VideoSourceToken\"/><tt:SimpleItem Name=\"Rule\" Value=\"MyMotionDetectorRule\"/></tt:Source><tt:Data><tt:SimpleItem Name=\"{item}\" Value=\"{value}\"/></tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage>"
    )
}

fn soap(body: &str) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")],
        envelope(body),
    )
        .into_response()
}

fn fault(code: &str, reason: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")],
        envelope(&format!(
            "<env:Fault><env:Code><env:Value>env:Sender</env:Value><env:Subcode><env:Value>{code}</env:Value></env:Subcode></env:Code><env:Reason><env:Text xml:lang=\"en\">{reason}</env:Text></env:Reason></env:Fault>"
        )),
    )
        .into_response()
}

fn envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tt=\"http://www.onvif.org/ver10/schema\" xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\" xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\" xmlns:tr2=\"http://www.onvif.org/ver20/media/wsdl\" xmlns:tev=\"http://www.onvif.org/ver10/events/wsdl\" xmlns:ter=\"http://www.onvif.org/ver10/error\" xmlns:tns1=\"http://www.onvif.org/ver10/topics\" xmlns:wsnt=\"http://docs.oasis-open.org/wsn/b-2\" xmlns:wsa=\"http://www.w3.org/2005/08/addressing\" xmlns:wsrf-rw=\"http://docs.oasis-open.org/wsrf/rw-2\"><env:Body>{body}</env:Body></env:Envelope>"
    )
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let i = s.find(start)? + start.len();
    let j = s[i..].find(end)? + i;
    Some(&s[i..j])
}
