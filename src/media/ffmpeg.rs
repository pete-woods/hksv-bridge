//! Running ffmpeg: the command lines for each job, and a runner that owns the process, logs what
//! it writes with credentials masked, and kills it when cancelled.

use std::net::SocketAddr;
use std::process::{ExitStatus, Stdio};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

use crate::config::{self, HwAccel};
use crate::redact;

/// H.264 profiles, as HomeKit numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Baseline,
    Main,
    High,
}

impl Profile {
    pub fn from_hap(v: u8) -> Self {
        match v {
            0 => Profile::Baseline,
            1 => Profile::Main,
            _ => Profile::High,
        }
    }
}

/// H.264 levels, as HomeKit numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    L3_1,
    L3_2,
    L4,
}

impl Level {
    pub fn from_hap(v: u8) -> Self {
        match v {
            0 => Level::L3_1,
            1 => Level::L3_2,
            _ => Level::L4,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::L3_1 => "3.1",
            Level::L3_2 => "3.2",
            // Not "4.0": h264_vaapi knows levels by name, has no "4.0", and takes it as level 4
            // (`level_idc` 4), which the driver rejects. "4" works for libx264 too.
            Level::L4 => "4",
        }
    }
}

/// A live stream to a HomeKit controller: H.264 over SRTP.
#[derive(Debug, Clone, PartialEq)]
pub struct Live {
    pub input: Input,
    pub width: u16,
    pub height: u16,
    pub fps: u8,
    pub bitrate_kbps: u16,
    pub profile: Profile,
    pub level: Level,
    pub payload_type: u8,
    pub ssrc: u32,
    pub mtu: u16,
    /// The SRTP master key and salt, 16 and 14 bytes, concatenated.
    pub srtp_key: Vec<u8>,
    pub target: SocketAddr,
    /// The camera's audio, sent beside the video, if the input has it and HomeKit asked.
    pub audio: Option<LiveAudio>,
}

/// A live stream's audio: Opus over SRTP, its own stream beside the video's.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveAudio {
    pub payload_type: u8,
    pub ssrc: u32,
    /// The SRTP master key and salt for the audio, 16 and 14 bytes, concatenated.
    pub srtp_key: Vec<u8>,
    pub target: SocketAddr,
    pub sample_rate: u32,
    pub bitrate_kbps: u16,
    /// How much audio each packet carries.
    pub packet_ms: u8,
}

/// Where a live stream's video comes from.
#[derive(Debug, Clone, PartialEq)]
pub enum Input {
    /// A camera stream, with its login.
    Camera(String),
    /// Fragmented MP4 from the prebuffer on stdin, from a keyframe `skip` before now: decoded,
    /// but only what follows sent, so the stream starts now and at once.
    Prebuffer { skip: std::time::Duration },
}

/// A recording for HomeKit Secure Video: H.264 in fragmented MP4, read from fragmented MP4.
#[derive(Debug, Clone, PartialEq)]
pub struct Recording {
    pub width: u16,
    pub height: u16,
    pub fps: u8,
    pub bitrate_kbps: u32,
    pub profile: Profile,
    pub level: Level,
    /// How often a keyframe starts a new fragment.
    pub keyframe_interval: std::time::Duration,
    /// AAC-LC, if HomeKit asked for audio.
    pub audio: Option<RecordingAudio>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RecordingAudio {
    pub sample_rate: u32,
    pub bitrate_kbps: u32,
    /// Whether the input has the camera's audio; without it, the recording gets silence.
    pub from_camera: bool,
}

/// The ffmpeg arguments for `live`.
pub fn live_args(hwaccel: HwAccel, live: &Live) -> Vec<String> {
    use base64::Engine;
    let mut a = quiet(matches!(live.input, Input::Camera(_)));
    match &live.input {
        Input::Camera(url) => {
            a.extend(input_flags(url));
            a.extend(["-fflags", "nobuffer", "-flags", "low_delay"].map(String::from));
            a.extend(decode_flags(hwaccel));
            a.extend(["-i".to_string(), url.clone()]);
        }
        Input::Prebuffer { skip } => {
            // `low_delay` stops the decoder's threads holding frames back, which would delay
            // the first picture by as many frames as there are threads.
            a.extend(["-flags", "low_delay"].map(String::from));
            a.extend(decode_flags(hwaccel));
            a.extend(["-f", "mp4", "-i", "pipe:0"].map(String::from));
            a.extend(["-ss".to_string(), format!("{:.3}", skip.as_secs_f64())]);
        }
    }
    let skip_again = skip_option(&live.input);
    a.extend(["-map", "0:v:0", "-an", "-sn", "-dn"].map(String::from));
    a.extend(encode(
        hwaccel,
        live.width,
        live.height,
        Fit::Within,
        live.profile,
    ));
    let fps = live.fps.max(1);
    let kbps = u32::from(live.bitrate_kbps.max(100));
    a.extend(rate(live.level, fps, u32::from(fps) * 2, kbps));
    a.extend([
        "-payload_type".into(),
        live.payload_type.to_string(),
        "-ssrc".into(),
        // ffmpeg takes the SSRC as a signed 32-bit number.
        (live.ssrc as i32).to_string(),
        "-f".into(),
        "rtp".into(),
        "-srtp_out_suite".into(),
        "AES_CM_128_HMAC_SHA1_80".into(),
        "-srtp_out_params".into(),
        base64::engine::general_purpose::STANDARD.encode(&live.srtp_key),
        format!(
            "srtp://{}?rtcpport={}&pkt_size={}",
            live.target,
            live.target.port(),
            live.mtu
        ),
    ]);
    if let Some(audio) = &live.audio {
        a.extend(skip_again);
        a.extend(["-map", "0:a:0", "-vn", "-sn", "-dn"].map(String::from));
        a.extend([
            "-c:a".into(),
            "libopus".into(),
            "-application".into(),
            "lowdelay".into(),
            "-frame_duration".into(),
            audio.packet_ms.to_string(),
            "-ar".into(),
            audio.sample_rate.to_string(),
            "-ac".into(),
            "1".into(),
            "-b:a".into(),
            format!("{}k", audio.bitrate_kbps.max(8)),
            "-payload_type".into(),
            audio.payload_type.to_string(),
            "-ssrc".into(),
            (audio.ssrc as i32).to_string(),
            "-f".into(),
            "rtp".into(),
            "-srtp_out_suite".into(),
            "AES_CM_128_HMAC_SHA1_80".into(),
            "-srtp_out_params".into(),
            base64::engine::general_purpose::STANDARD.encode(&audio.srtp_key),
            format!(
                "srtp://{}?rtcpport={}&pkt_size={}",
                audio.target,
                audio.target.port(),
                live.mtu
            ),
        ]);
    }
    a
}

/// `-ss` for an output of a stream from the prebuffer, which starts that far before now.
fn skip_option(input: &Input) -> Vec<String> {
    match input {
        Input::Prebuffer { skip } => vec!["-ss".to_string(), format!("{:.3}", skip.as_secs_f64())],
        Input::Camera(_) => Vec::new(),
    }
}

/// The ffmpeg arguments for the prebuffer: the camera's video, untouched, as fragmented MP4 on
/// stdout, a fragment for each frame.
///
/// With `audio`, the camera's audio, if it has any, goes beside the video as AAC: cameras often
/// send G.711, which MP4 cannot hold.
pub fn prebuffer_args(input: &str, audio: bool) -> Vec<String> {
    let mut a = quiet(true);
    a.extend(input_flags(input));
    // Cameras' RTSP leaves some timestamps out, which the MP4 muxer warns about.
    a.extend(["-fflags", "+genpts", "-i", input].map(String::from));
    a.extend(["-map", "0:v:0", "-sn", "-dn", "-c:v", "copy"].map(String::from));
    if audio {
        // `?`: a camera without audio has none to map.
        a.extend(["-map", "0:a:0?", "-c:a", "aac", "-ac", "1", "-b:a", "32k"].map(String::from));
    } else {
        a.push("-an".into());
    }
    // Fragments of 50ms: a live view starts from the newest keyframe with little wait. A
    // fragment for every frame, which would be quicker still, breaks the video's timestamps
    // once audio is interleaved with it.
    a.extend(["-frag_duration", "50000"].map(String::from));
    a.extend(fragmented_mp4());
    a
}

/// The ffmpeg arguments for a snapshot: the first picture of `input` as a JPEG on stdout. From
/// the prebuffer, stdin gives the init segment and a keyframe, and `skip` is ignored.
pub fn snapshot_args(input: &Input) -> Vec<String> {
    let mut a = quiet(matches!(input, Input::Camera(_)));
    match input {
        Input::Camera(url) => {
            a.extend(input_flags(url));
            a.extend(["-i".to_string(), url.clone()]);
        }
        Input::Prebuffer { .. } => a.extend(["-f", "mp4", "-i", "pipe:0"].map(String::from)),
    }
    a.extend(
        [
            "-map",
            "0:v:0",
            "-an",
            "-frames:v",
            "1",
            "-c:v",
            "mjpeg",
            "-q:v",
            "3",
            "-f",
            "image2pipe",
            "pipe:1",
        ]
        .map(String::from),
    );
    a
}

/// The ffmpeg arguments for a recording: fragmented MP4 from the prebuffer on stdin, encoded as
/// HomeKit asked, as fragmented MP4 on stdout.
pub fn recording_args(hwaccel: HwAccel, r: &Recording) -> Vec<String> {
    // Not `-nostdin`: stdin is the input.
    let mut a = quiet(false);
    a.extend(decode_flags(hwaccel));
    a.extend(["-f", "mp4", "-i", "pipe:0"].map(String::from));
    let silent = r.audio.filter(|audio| !audio.from_camera);
    if let Some(audio) = silent {
        a.extend([
            "-f".into(),
            "lavfi".into(),
            "-i".into(),
            format!("anullsrc=r={}:cl=mono", audio.sample_rate),
        ]);
    }
    a.extend(["-map", "0:v:0"].map(String::from));
    match r.audio {
        Some(audio) if audio.from_camera => a.extend(["-map", "0:a:0"].map(String::from)),
        Some(_) => a.extend(["-map", "1:a:0"].map(String::from)),
        None => {}
    }
    a.extend(encode(hwaccel, r.width, r.height, Fit::Exact, r.profile));
    let fps = r.fps.max(1);
    let keyframe_secs = r.keyframe_interval.as_secs_f64().max(0.5);
    let gop = (f64::from(fps) * keyframe_secs).round().max(1.0) as u32;
    a.extend(rate(r.level, fps, gop, r.bitrate_kbps.max(100)));
    a.extend([
        "-force_key_frames".into(),
        format!("expr:gte(t,n_forced*{keyframe_secs})"),
    ]);
    if let Some(audio) = r.audio {
        a.extend([
            "-c:a".into(),
            "aac".into(),
            "-profile:a".into(),
            "aac_low".into(),
            "-ar".into(),
            audio.sample_rate.to_string(),
            "-ac".into(),
            "1".into(),
            "-b:a".into(),
            format!("{}k", audio.bitrate_kbps),
        ]);
        if !audio.from_camera {
            // The silence never ends: stop with the video.
            a.push("-shortest".into());
        }
    }
    a.extend(fragmented_mp4());
    a
}

fn quiet(nostdin: bool) -> Vec<String> {
    let mut a: Vec<String> = ["-hide_banner", "-loglevel", "warning", "-nostats"]
        .map(String::from)
        .to_vec();
    if nostdin {
        a.push("-nostdin".into());
    }
    a
}

fn input_flags(input: &str) -> Vec<String> {
    if input.starts_with("rtsp") {
        ["-rtsp_transport", "tcp"].map(String::from).to_vec()
    } else {
        Vec::new()
    }
}

fn decode_flags(hwaccel: HwAccel) -> Vec<String> {
    match hwaccel {
        HwAccel::None => Vec::new(),
        HwAccel::Vaapi => [
            "-hwaccel",
            "vaapi",
            "-hwaccel_device",
            "/dev/dri/renderD128",
            "-hwaccel_output_format",
            "vaapi",
        ]
        .map(String::from)
        .to_vec(),
    }
}

/// How a picture is scaled to the size asked for.
#[derive(Clone, Copy)]
enum Fit {
    /// Keeps its shape, inside the size.
    Within,
    /// Exactly the size: recordings must match the configuration HomeKit chose.
    Exact,
}

/// Scaling and the H.264 encoder.
fn encode(hwaccel: HwAccel, w: u16, h: u16, fit: Fit, profile: Profile) -> Vec<String> {
    let fit = match fit {
        Fit::Within => ":force_original_aspect_ratio=decrease:force_divisible_by=2",
        Fit::Exact => "",
    };
    match hwaccel {
        HwAccel::None => {
            let profile = match profile {
                Profile::Baseline => "baseline",
                Profile::Main => "main",
                Profile::High => "high",
            };
            vec![
                "-vf".into(),
                format!("scale={w}:{h}{fit}"),
                "-pix_fmt".into(),
                "yuv420p".into(),
                "-c:v".into(),
                "libx264".into(),
                // `ultrafast` drops CABAC, which makes every stream Baseline whatever HomeKit
                // asked for and costs quality at HomeKit's low bitrates.
                "-preset".into(),
                "superfast".into(),
                // Without it, x264's frame threads and lookahead hold back seconds of video: a
                // live stream starts late, and a recording's first fragment waits for frames
                // long after its prebuffer.
                "-tune".into(),
                "zerolatency".into(),
                "-profile:v".into(),
                profile.into(),
            ]
        }
        HwAccel::Vaapi => {
            let profile = match profile {
                Profile::Baseline => "constrained_baseline",
                Profile::Main => "main",
                Profile::High => "high",
            };
            vec![
                "-vf".into(),
                format!("scale_vaapi=w={w}:h={h}{fit}"),
                "-c:v".into(),
                "h264_vaapi".into(),
                "-profile:v".into(),
                profile.into(),
            ]
        }
    }
}

/// Level, frame rate, keyframe interval and bitrate.
fn rate(level: Level, fps: u8, gop: u32, kbps: u32) -> Vec<String> {
    vec![
        "-level:v".into(),
        level.as_str().into(),
        "-r".into(),
        fps.to_string(),
        "-g".into(),
        gop.to_string(),
        "-bf".into(),
        "0".into(),
        "-b:v".into(),
        format!("{kbps}k"),
        "-maxrate".into(),
        format!("{kbps}k"),
        "-bufsize".into(),
        format!("{}k", kbps * 2),
    ]
}

/// Fragmented MP4 on stdout, a fragment from each keyframe, with `more` movflags.
fn fragmented_mp4() -> Vec<String> {
    vec![
        "-f".into(),
        "mp4".into(),
        "-movflags".into(),
        "frag_keyframe+empty_moov+default_base_moof".into(),
        // Each fragment leaves as soon as it is complete.
        "-flush_packets".into(),
        "1".into(),
        "pipe:1".into(),
    ]
}

/// A running ffmpeg, which dies when dropped.
pub struct Process {
    child: Child,
    lines: Option<tokio::io::Lines<BufReader<ChildStderr>>>,
    secrets: Vec<String>,
    camera: String,
    job: &'static str,
}

impl Process {
    /// Starts ffmpeg with `args`, with stdin and stdout piped if asked for. What it writes to
    /// stderr is logged, with every one of `secrets` masked.
    pub fn spawn(
        ffmpeg: &config::Ffmpeg,
        args: &[String],
        pipes: Pipes,
        secrets: &[&str],
        camera: &str,
        job: &'static str,
    ) -> std::io::Result<Self> {
        let piped = |on: bool| if on { Stdio::piped() } else { Stdio::null() };
        let mut child = Command::new(&ffmpeg.path)
            .args(args)
            .stdin(piped(pipes.stdin))
            .stdout(piped(pipes.stdout))
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        tracing::debug!(camera, job, pid = child.id(), "ffmpeg started");
        let lines = child.stderr.take().map(|e| BufReader::new(e).lines());
        Ok(Self {
            child,
            lines,
            secrets: secrets.iter().map(|s| s.to_string()).collect(),
            camera: camera.to_string(),
            job,
        })
    }

    pub fn stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    pub fn stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// Logs what ffmpeg says until it exits. Safe to cancel.
    pub async fn wait(&mut self) -> std::io::Result<ExitStatus> {
        loop {
            tokio::select! {
                line = next_line(&mut self.lines) => match line {
                    Some(line) => {
                        let secrets: Vec<&str> = self.secrets.iter().map(String::as_str).collect();
                        // ffmpeg runs with `-loglevel warning`: whatever it says is a warning or
                        // worse.
                        tracing::warn!(
                            camera = %self.camera,
                            job = self.job,
                            "ffmpeg: {}",
                            redact::text(&line, &secrets)
                        );
                    }
                    None => self.lines = None,
                },
                status = self.child.wait(), if self.lines.is_none() => return status,
            }
        }
    }

    pub async fn kill(&mut self) {
        let _ = self.child.kill().await;
    }
}

/// Which of ffmpeg's standard streams to pipe.
#[derive(Debug, Clone, Copy, Default)]
pub struct Pipes {
    pub stdin: bool,
    pub stdout: bool,
}

async fn next_line(lines: &mut Option<tokio::io::Lines<BufReader<ChildStderr>>>) -> Option<String> {
    match lines {
        Some(l) => l.next_line().await.ok().flatten(),
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    fn live() -> Live {
        Live {
            input: Input::Camera("rtsp://u:p@10.0.0.2/Streaming/Channels/102".into()),
            width: 1280,
            height: 720,
            fps: 15,
            bitrate_kbps: 299,
            profile: Profile::Main,
            level: Level::L3_1,
            payload_type: 99,
            ssrc: 0x8000_0001,
            mtu: 1378,
            srtp_key: vec![0; 30],
            target: "10.0.0.9:52000".parse().unwrap_or_else(|_| unreachable!()),
            audio: None,
        }
    }

    fn after<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        let i = args.iter().position(|a| a == flag)?;
        args.get(i + 1).map(String::as_str)
    }

    #[gtest]
    fn builds_a_software_live_stream() {
        let args = live_args(HwAccel::None, &live());
        expect_that!(after(&args, "-rtsp_transport"), some(eq("tcp")));
        expect_that!(after(&args, "-c:v"), some(eq("libx264")));
        expect_that!(after(&args, "-profile:v"), some(eq("main")));
        expect_that!(after(&args, "-level:v"), some(eq("3.1")));
        expect_that!(after(&args, "-b:v"), some(eq("299k")));
        expect_that!(after(&args, "-ssrc"), some(eq("-2147483647")));
        expect_that!(
            args.last().map(String::as_str),
            some(eq("srtp://10.0.0.9:52000?rtcpport=52000&pkt_size=1378"))
        );
    }

    #[gtest]
    fn sends_the_audio_beside_the_video() {
        let live = Live {
            input: Input::Prebuffer {
                skip: std::time::Duration::from_millis(600),
            },
            audio: Some(LiveAudio {
                payload_type: 110,
                ssrc: 7,
                srtp_key: vec![1; 30],
                target: "10.0.0.9:52002".parse().unwrap_or_else(|_| unreachable!()),
                sample_rate: 16_000,
                bitrate_kbps: 24,
                packet_ms: 20,
            }),
            ..live()
        };
        let args = live_args(HwAccel::None, &live);
        let audio = args
            .iter()
            .position(|a| a == "0:a:0")
            .map_or(&args[..0], |i| &args[i - 1..]);
        expect_that!(after(audio, "-map"), some(eq("0:a:0")));
        expect_that!(after(audio, "-c:a"), some(eq("libopus")));
        expect_that!(after(audio, "-ar"), some(eq("16000")));
        expect_that!(after(audio, "-frame_duration"), some(eq("20")));
        expect_that!(after(audio, "-payload_type"), some(eq("110")));
        expect_that!(after(audio, "-ssrc"), some(eq("7")));
        expect_that!(
            args.iter().filter(|a| *a == "-ss").count(),
            eq(2),
            "both outputs skip to now"
        );
        expect_that!(
            args.last().map(String::as_str),
            some(eq("srtp://10.0.0.9:52002?rtcpport=52002&pkt_size=1378"))
        );
    }

    #[gtest]
    fn starts_a_live_stream_from_the_prebuffer() {
        let live = Live {
            input: Input::Prebuffer {
                skip: std::time::Duration::from_millis(600),
            },
            ..live()
        };
        let args = live_args(HwAccel::None, &live);
        expect_that!(after(&args, "-i"), some(eq("pipe:0")));
        expect_that!(after(&args, "-ss"), some(eq("0.600")));
        expect_that!(after(&args, "-flags"), some(eq("low_delay")));
        expect_that!(
            args.iter().any(|a| a == "-nostdin"),
            eq(false),
            "stdin is the input"
        );
    }

    #[gtest]
    fn builds_a_recording_from_the_prebuffer() {
        let recording = Recording {
            width: 1920,
            height: 1080,
            fps: 10,
            bitrate_kbps: 2000,
            profile: Profile::High,
            level: Level::L4,
            keyframe_interval: std::time::Duration::from_secs(4),
            audio: Some(RecordingAudio {
                sample_rate: 16_000,
                bitrate_kbps: 32,
                from_camera: false,
            }),
        };
        let args = recording_args(HwAccel::None, &recording);
        expect_that!(after(&args, "-i"), some(eq("pipe:0")));
        expect_that!(after(&args, "-vf"), some(eq("scale=1920:1080")));
        expect_that!(
            after(&args, "-g"),
            some(eq("40")),
            "a keyframe every 4s at 10fps"
        );
        expect_that!(
            after(&args, "-force_key_frames"),
            some(eq("expr:gte(t,n_forced*4)"))
        );
        expect_that!(after(&args, "-c:a"), some(eq("aac")));
        expect_that!(after(&args, "lavfi"), some(eq("-i")));
        expect_that!(
            after(&args, "-movflags"),
            some(eq("frag_keyframe+empty_moov+default_base_moof"))
        );
        expect_that!(args.last().map(String::as_str), some(eq("pipe:1")));
        expect_that!(
            args.iter().any(|a| a == "-nostdin"),
            eq(false),
            "stdin is the input"
        );

        let from_camera = recording_args(
            HwAccel::None,
            &Recording {
                audio: Some(RecordingAudio {
                    from_camera: true,
                    sample_rate: 24_000,
                    bitrate_kbps: 32,
                }),
                ..recording
            },
        );
        expect_that!(from_camera, not(contains(eq("lavfi"))));
        expect_that!(from_camera, contains(eq("0:a:0")));
        expect_that!(from_camera, not(contains(eq("-shortest"))));
        expect_that!(after(&from_camera, "-ar"), some(eq("24000")));

        let silent = recording_args(
            HwAccel::Vaapi,
            &Recording {
                audio: None,
                ..recording
            },
        );
        expect_that!(after(&silent, "-c:v"), some(eq("h264_vaapi")));
        expect_that!(after(&silent, "-vf"), some(eq("scale_vaapi=w=1920:h=1080")));
        expect_that!(after(&silent, "-c:a"), none());
    }

    #[gtest]
    fn copies_the_camera_into_the_prebuffer() {
        let args = prebuffer_args("rtsp://u:p@10.0.0.2/Streaming/Channels/101", true);
        expect_that!(after(&args, "-rtsp_transport"), some(eq("tcp")));
        expect_that!(after(&args, "-c:v"), some(eq("copy")));
        expect_that!(after(&args, "-fflags"), some(eq("+genpts")));
        expect_that!(after(&args, "-frag_duration"), some(eq("50000")));
        expect_that!(args, contains(eq("0:a:0?")));
        expect_that!(after(&args, "-c:a"), some(eq("aac")));

        let silent = prebuffer_args("rtsp://u:p@10.0.0.2/Streaming/Channels/101", false);
        expect_that!(silent, contains(eq("-an")));
        expect_that!(silent, not(contains(eq("0:a:0?"))));
    }

    #[gtest]
    fn builds_a_vaapi_live_stream() {
        let args = live_args(HwAccel::Vaapi, &live());
        expect_that!(after(&args, "-hwaccel"), some(eq("vaapi")));
        expect_that!(after(&args, "-c:v"), some(eq("h264_vaapi")));
        expect_that!(
            after(&args, "-vf"),
            some(eq(
                "scale_vaapi=w=1280:h=720:force_original_aspect_ratio=decrease:force_divisible_by=2"
            ))
        );
    }
}
