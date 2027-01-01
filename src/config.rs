//! The bridge's YAML config: the HomeKit side and the cameras.
//!
//! ```yaml
//! homekit:
//!   setup_code: "031-45-154"   # optional: generated and kept in the state directory
//! cameras:
//!   - front:
//!       address: 10.1.1.4
//!       username: admin
//!       password: secret
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("parsing {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Clone)]
pub struct Config {
    pub state_dir: Option<PathBuf>,
    pub homekit: HomeKit,
    pub ffmpeg: Ffmpeg,
    pub cameras: Vec<Camera>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HomeKit {
    /// The pairing code, `DDD-DD-DDD`. Without one, a code is generated on first start.
    pub setup_code: Option<SetupCode>,
    /// The address the accessories listen on: `::`, the default, is every address, IPv6 and IPv4.
    pub bind: IpAddr,
    /// Camera `i` (from 0) listens on `base_port + i`, unless it sets `port`.
    pub base_port: u16,
    /// Where streams listen, shared by every camera: UDP for the RTCP controllers send back
    /// during live view, and TCP for the HomeKit Data Stream that recordings go over. A firewall
    /// must let both in.
    pub stream_address: SocketAddr,
    /// Advertise the accessories over mDNS. Only tests turn this off.
    pub mdns: bool,
}

impl Default for HomeKit {
    fn default() -> Self {
        Self {
            setup_code: None,
            bind: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            base_port: 51830,
            stream_address: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 51900),
            mdns: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ffmpeg {
    /// The ffmpeg binary, found on `PATH` unless a path is given.
    pub path: PathBuf,
    /// Hardware encoding: `none` uses libx264; `vaapi` uses the Intel GPU.
    pub hwaccel: HwAccel,
}

impl Default for Ffmpeg {
    fn default() -> Self {
        Self {
            path: PathBuf::from("ffmpeg"),
            hwaccel: HwAccel::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HwAccel {
    None,
    Vaapi,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Camera {
    /// The key the camera is listed under: stable, and used for its state file.
    pub id: String,
    /// The name HomeKit shows.
    pub name: String,
    /// The camera's ONVIF endpoint: `host`, `host:port` or an `http(s)://` URL. Without ONVIF,
    /// its host.
    pub address: String,
    pub username: String,
    pub password: Secret,
    /// The HAP port; defaults to `base_port` + the camera's position.
    pub port: Option<u16>,
    /// Whether the camera speaks ONVIF. Without it, the streams come from `streams` alone.
    pub onvif: bool,
    /// Overrides for what ONVIF would discover, or, without ONVIF, the streams themselves.
    pub streams: Streams,
    pub events: Events,
    /// The DVRIP port, for `events: dvrip`.
    pub dvrip_port: u16,
    /// Which events count as motion.
    pub motion_topics: crate::motion::Topics,
    /// Whether the camera's audio goes to live view and recordings.
    pub audio: bool,
    /// Whether the camera's H.264 is re-encoded for HomeKit, or passed through as it is.
    pub transcode: Transcode,
    /// How long `MotionDetected` stays on after the camera's last motion event.
    pub motion_hold: Duration,
}

impl Camera {
    /// The camera's host, from `address`, for protocols on their own ports. An IPv6 address
    /// keeps its brackets.
    pub fn host(&self) -> String {
        let authority = match self.address.split_once("://") {
            Some((_, rest)) => rest.split(['/', '?', '#']).next().unwrap_or(rest),
            None => &self.address,
        };
        let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
        if authority.starts_with('[') {
            return authority
                .split_once(']')
                .map_or(authority.to_string(), |(h, _)| format!("{h}]"));
        }
        match authority.split_once(':') {
            Some((host, port)) if !port.contains(':') => host.to_string(),
            _ => authority.to_string(),
        }
    }

    /// The ONVIF device service URL.
    pub fn onvif_url(&self) -> String {
        if self.address.contains("://") {
            let base = self.address.trim_end_matches('/');
            if base.contains("/onvif/") {
                base.to_string()
            } else {
                format!("{base}/onvif/device_service")
            }
        } else {
            format!("http://{}/onvif/device_service", self.address)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Streams {
    /// The high-quality stream, used for recordings.
    pub main: Option<String>,
    /// The low-quality stream, used for live view on slow links.
    pub sub: Option<String>,
    /// A URL that returns a JPEG.
    pub snapshot: Option<String>,
}

/// Whether the camera's video is re-encoded to what HomeKit asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transcode {
    /// Always re-encoded, to the size and bitrate HomeKit asks for.
    #[default]
    Always,
    /// Passed through for full-size views (720p and up, as Home asks on the home network),
    /// re-encoded for the small ones it asks for away from home.
    Auto,
    /// Passed through whatever HomeKit asks for.
    Never,
}

/// Where motion events come from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Events {
    /// An ONVIF pull-point subscription.
    #[default]
    Onvif,
    /// Alarms over DVRIP, the protocol of Xiongmai (iCSee, XMEye) cameras.
    Dvrip,
    /// No motion events: no motion sensor, and no event-triggered recordings.
    None,
}

/// A credential: `Debug` and `Display` never show it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// A HomeKit setup code, `DDD-DD-DDD`.
#[derive(Clone, PartialEq, Eq)]
pub struct SetupCode(String);

impl SetupCode {
    /// Codes HAP forbids: one digit repeated, and the two runs.
    const FORBIDDEN: [&str; 2] = ["12345678", "87654321"];

    pub fn parse(s: &str) -> Result<Self, Error> {
        let digits: String = s.chars().filter(|c| *c != '-').collect();
        let shaped = s.len() == 10
            && s.chars().enumerate().all(|(i, c)| {
                if i == 3 || i == 6 {
                    c == '-'
                } else {
                    c.is_ascii_digit()
                }
            });
        if !shaped {
            return Err(Error::Invalid(format!(
                "setup_code {s:?} must look like 123-45-678"
            )));
        }
        let repeated = digits.chars().all(|c| digits.starts_with(c));
        if repeated || Self::FORBIDDEN.contains(&digits.as_str()) {
            return Err(Error::Invalid(format!(
                "setup_code {s:?} is one HomeKit does not allow"
            )));
        }
        Ok(Self(s.to_string()))
    }

    /// The code as HAP uses it in SRP: with dashes.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SetupCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SetupCode({})", self.0)
    }
}

impl<'de> Deserialize<'de> for SetupCode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text).map_err(|e| match e {
            Error::Parse { message, .. } => Error::Parse {
                path: path.to_path_buf(),
                message,
            },
            other => other,
        })
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        let raw: RawConfig = serde_saphyr::from_str(text).map_err(|e| Error::Parse {
            path: PathBuf::new(),
            message: e.to_string(),
        })?;
        let mut cameras = Vec::new();
        for entry in raw.cameras {
            if entry.len() != 1 {
                return Err(Error::Invalid(
                    "each camera is a single key, its id, holding its settings".into(),
                ));
            }
            for (id, spec) in entry {
                cameras.push(camera(id, spec)?);
            }
        }
        if cameras.is_empty() {
            return Err(Error::Invalid("no cameras configured".into()));
        }
        for (i, c) in cameras.iter().enumerate() {
            if cameras[..i].iter().any(|o| o.id == c.id) {
                return Err(Error::Invalid(format!("camera {:?} is listed twice", c.id)));
            }
        }
        Ok(Self {
            state_dir: raw.state_dir,
            homekit: raw.homekit,
            ffmpeg: raw.ffmpeg,
            cameras,
        })
    }

    /// The HAP port of camera `index`.
    pub fn port(&self, index: usize) -> u16 {
        self.cameras[index].port.unwrap_or_else(|| {
            let offset = u16::try_from(index).unwrap_or(u16::MAX);
            self.homekit.base_port.saturating_add(offset)
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    state_dir: Option<PathBuf>,
    #[serde(default)]
    homekit: HomeKit,
    #[serde(default)]
    ffmpeg: Ffmpeg,
    #[serde(default)]
    cameras: Vec<BTreeMap<String, CameraSpec>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CameraSpec {
    name: Option<String>,
    address: String,
    username: String,
    password: Secret,
    port: Option<u16>,
    onvif: Option<bool>,
    #[serde(default)]
    streams: Streams,
    /// Defaults to ONVIF's events, or none without ONVIF.
    events: Option<Events>,
    dvrip_port: Option<u16>,
    /// Words, one of which an event's topic must contain to count as motion. Replaces the
    /// default list.
    motion_topics: Option<Vec<String>>,
    audio: Option<bool>,
    #[serde(default)]
    transcode: Transcode,
    /// Seconds.
    motion_hold: Option<u64>,
}

fn camera(id: String, spec: CameraSpec) -> Result<Camera, Error> {
    let valid_id = !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !valid_id {
        return Err(Error::Invalid(format!(
            "camera id {id:?} may only use a-z, 0-9, - and _"
        )));
    }
    let name = spec.name.unwrap_or_else(|| title_case(&id));
    let onvif = spec.onvif.unwrap_or(true);
    if !onvif && spec.streams.main.is_none() {
        return Err(Error::Invalid(format!(
            "camera {id:?} has no ONVIF, so it needs streams.main"
        )));
    }
    let events = spec
        .events
        .unwrap_or(if onvif { Events::Onvif } else { Events::None });
    if !onvif && events == Events::Onvif {
        return Err(Error::Invalid(format!(
            "camera {id:?} has no ONVIF, so it cannot have ONVIF events"
        )));
    }
    Ok(Camera {
        id,
        name,
        address: spec.address,
        username: spec.username,
        password: spec.password,
        port: spec.port,
        onvif,
        streams: spec.streams,
        events,
        dvrip_port: spec.dvrip_port.unwrap_or(crate::dvrip::DEFAULT_PORT),
        motion_topics: spec
            .motion_topics
            .map(crate::motion::Topics::new)
            .unwrap_or_default(),
        audio: spec.audio.unwrap_or(true),
        transcode: spec.transcode,
        motion_hold: Duration::from_secs(spec.motion_hold.unwrap_or(10)),
    })
}

/// `front-door` → `Front Door`.
fn title_case(id: &str) -> String {
    id.split(['-', '_'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn parses_a_minimal_camera() -> Result<()> {
        let cfg = Config::parse(
            "cameras:\n  - front-door:\n      address: 10.0.0.2\n      username: admin\n      password: hunter2\n",
        )
        .or_fail()?;

        assert_that!(cfg.cameras, len(eq(1)));
        let cam = &cfg.cameras[0];
        expect_that!(cam.id, eq("front-door"));
        expect_that!(cam.name, eq("Front Door"));
        expect_that!(cam.password.expose(), eq("hunter2"));
        expect_true!(cam.onvif);
        expect_true!(cam.audio, "audio is on by default");
        expect_that!(
            cam.transcode,
            eq(Transcode::Always),
            "transcoding is the default"
        );
        expect_that!(cam.events, eq(Events::Onvif));
        expect_that!(cam.onvif_url(), eq("http://10.0.0.2/onvif/device_service"));
        expect_that!(cfg.port(0), eq(51830));
        expect_that!(cfg.homekit.setup_code, none());
        expect_that!(cfg.homekit.stream_address.to_string(), eq("[::]:51900"));
        Ok(())
    }

    #[gtest]
    fn parses_a_camera_without_onvif() -> Result<()> {
        let cfg = Config::parse(
            "cameras:\n  - a:\n      address: h\n      username: u\n      password: p\n      onvif: false\n      audio: false\n      transcode: never\n      streams:\n        main: rtsp://h/0\n",
        )
        .or_fail()?;
        let cam = &cfg.cameras[0];
        expect_false!(cam.onvif);
        expect_false!(cam.audio);
        expect_that!(cam.transcode, eq(Transcode::Never));
        expect_that!(cam.events, eq(Events::None), "no ONVIF, so no ONVIF events");
        expect_that!(cam.dvrip_port, eq(34567));
        expect_that!(cam.streams.main, some(eq("rtsp://h/0")));
        Ok(())
    }

    #[gtest]
    fn parses_motion_topics() -> Result<()> {
        let cfg = Config::parse(
            "cameras:\n  - a:\n      address: h\n      username: u\n      password: p\n      motion_topics: [PeopleDetect, VehicleDetect]\n",
        )
        .or_fail()?;
        expect_that!(
            cfg.cameras[0].motion_topics,
            eq(&crate::motion::Topics::new([
                "PeopleDetect",
                "VehicleDetect"
            ]))
        );
        Ok(())
    }

    #[gtest]
    fn parses_a_stream_address() -> Result<()> {
        let cfg = Config::parse(
            "homekit:\n  stream_address: 127.0.0.1:0\ncameras:\n  - a:\n      address: h\n      username: u\n      password: p\n",
        )
        .or_fail()?;
        expect_that!(cfg.homekit.stream_address.to_string(), eq("127.0.0.1:0"));
        Ok(())
    }

    #[gtest]
    fn never_shows_the_password() -> Result<()> {
        let cfg = Config::parse(
            "cameras:\n  - a:\n      address: h\n      username: u\n      password: hunter2\n",
        )
        .or_fail()?;

        expect_that!(format!("{cfg:?}"), not(contains_substring("hunter2")));
        Ok(())
    }

    #[gtest]
    fn rejects_bad_configs() {
        let cases = [
            ("cameras: []\n", "no cameras"),
            (
                "cameras:\n  - Front:\n      address: h\n      username: u\n      password: p\n",
                "may only use",
            ),
            (
                "cameras:\n  - a:\n      address: h\n      username: u\n      password: p\n  - a:\n      address: h\n      username: u\n      password: p\n",
                "listed twice",
            ),
            (
                "homekit:\n  setup_code: 111-11-111\ncameras:\n  - a:\n      address: h\n      username: u\n      password: p\n",
                "does not allow",
            ),
            (
                "homekit:\n  setup_code: '12345678'\ncameras:\n  - a:\n      address: h\n      username: u\n      password: p\n",
                "must look like",
            ),
            (
                "cameras:\n  - a:\n      address: h\n      username: u\n      password: p\n      colour: red\n",
                "colour",
            ),
            (
                "cameras:\n  - a:\n      address: h\n      username: u\n      password: p\n      onvif: false\n",
                "needs streams.main",
            ),
            (
                "cameras:\n  - a:\n      address: h\n      username: u\n      password: p\n      onvif: false\n      events: onvif\n      streams:\n        main: rtsp://h/0\n",
                "cannot have ONVIF events",
            ),
        ];
        for (text, want) in cases {
            expect_that!(
                Config::parse(text),
                err(displays_as(contains_substring(want))),
                "config {text:?}"
            );
        }
    }

    #[gtest]
    fn onvif_url_accepts_ports_and_urls() {
        let mut cam = Camera {
            id: "a".into(),
            name: "A".into(),
            address: "10.0.0.2:8080".into(),
            username: "u".into(),
            password: Secret::new("p"),
            port: None,
            onvif: true,
            streams: Streams::default(),
            events: Events::Onvif,
            dvrip_port: 34567,
            motion_topics: crate::motion::Topics::default(),
            audio: true,
            transcode: Transcode::Always,
            motion_hold: Duration::from_secs(10),
        };
        expect_that!(
            cam.onvif_url(),
            eq("http://10.0.0.2:8080/onvif/device_service")
        );
        cam.address = "https://cam.local/".into();
        expect_that!(
            cam.onvif_url(),
            eq("https://cam.local/onvif/device_service")
        );
        cam.address = "http://127.0.0.1:9000/onvif/device_service".into();
        expect_that!(
            cam.onvif_url(),
            eq("http://127.0.0.1:9000/onvif/device_service")
        );
    }

    #[gtest]
    fn finds_the_host_in_the_address() {
        let host = |address: &str| {
            Camera {
                address: address.into(),
                ..Config::parse(
                    "cameras:\n  - a:\n      address: h\n      username: u\n      password: p\n",
                )
                .map(|c| c.cameras[0].clone())
                .expect("a config")
            }
            .host()
        };
        expect_that!(host("10.0.0.2"), eq("10.0.0.2"));
        expect_that!(host("10.0.0.2:8899"), eq("10.0.0.2"));
        expect_that!(
            host("http://cam.local:8080/onvif/device_service"),
            eq("cam.local")
        );
        expect_that!(host("[fd00::5]:8899"), eq("[fd00::5]"));
        expect_that!(
            host("fd00::5"),
            eq("fd00::5"),
            "a bare IPv6 address has no port"
        );
    }
}
