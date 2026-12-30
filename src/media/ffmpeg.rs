//! Running ffmpeg: the command lines for each job, and a runner that owns the process, logs what
//! it writes with credentials masked, and kills it when cancelled.

use std::net::SocketAddr;
use std::process::{ExitStatus, Stdio};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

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

    fn as_str(self) -> &'static str {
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
    /// The camera stream to read, with its login.
    pub input: String,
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
}

/// The ffmpeg arguments for `live`.
pub fn live_args(hwaccel: HwAccel, live: &Live) -> Vec<String> {
    use base64::Engine;
    let mut a: Vec<String> = [
        "-hide_banner",
        "-loglevel",
        "warning",
        "-nostdin",
        "-nostats",
    ]
    .map(String::from)
    .to_vec();
    if live.input.starts_with("rtsp") {
        a.extend(["-rtsp_transport", "tcp"].map(String::from));
    }
    a.extend(["-fflags", "nobuffer", "-flags", "low_delay"].map(String::from));
    if hwaccel == HwAccel::Vaapi {
        a.extend(
            [
                "-hwaccel",
                "vaapi",
                "-hwaccel_device",
                "/dev/dri/renderD128",
                "-hwaccel_output_format",
                "vaapi",
            ]
            .map(String::from),
        );
    }
    a.extend(["-i".to_string(), live.input.clone()]);
    a.extend(["-map", "0:v:0", "-an", "-sn", "-dn"].map(String::from));
    let (w, h) = (live.width, live.height);
    match hwaccel {
        HwAccel::None => {
            let profile = match live.profile {
                Profile::Baseline => "baseline",
                Profile::Main => "main",
                Profile::High => "high",
            };
            a.extend([
                "-vf".into(),
                format!("scale={w}:{h}:force_original_aspect_ratio=decrease:force_divisible_by=2"),
                "-pix_fmt".into(),
                "yuv420p".into(),
                "-c:v".into(),
                "libx264".into(),
                // `ultrafast` drops CABAC, which makes every stream Baseline whatever HomeKit
                // asked for and costs quality at HomeKit's low bitrates.
                "-preset".into(),
                "superfast".into(),
                "-tune".into(),
                "zerolatency".into(),
                "-profile:v".into(),
                profile.into(),
            ]);
        }
        HwAccel::Vaapi => {
            let profile = match live.profile {
                Profile::Baseline => "constrained_baseline",
                Profile::Main => "main",
                Profile::High => "high",
            };
            a.extend([
                "-vf".into(),
                format!(
                    "scale_vaapi=w={w}:h={h}:force_original_aspect_ratio=decrease:force_divisible_by=2"
                ),
                "-c:v".into(),
                "h264_vaapi".into(),
                "-profile:v".into(),
                profile.into(),
            ]);
        }
    }
    let fps = live.fps.max(1);
    let kbps = live.bitrate_kbps.max(100);
    a.extend([
        "-level:v".into(),
        live.level.as_str().into(),
        "-r".into(),
        fps.to_string(),
        // A keyframe every two seconds lets the Home app start showing the stream quickly.
        "-g".into(),
        (u32::from(fps) * 2).to_string(),
        "-bf".into(),
        "0".into(),
        "-b:v".into(),
        format!("{kbps}k"),
        "-maxrate".into(),
        format!("{kbps}k"),
        "-bufsize".into(),
        format!("{}k", u32::from(kbps) * 2),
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
    a
}

/// Runs ffmpeg with `args` until it exits or `cancel` fires, logging what it writes with every
/// one of `secrets` masked. The process dies with the future.
pub async fn run(
    ffmpeg: &config::Ffmpeg,
    args: &[String],
    secrets: &[&str],
    camera: &str,
    job: &str,
    cancel: &CancellationToken,
) -> std::io::Result<Option<ExitStatus>> {
    let mut child = Command::new(&ffmpeg.path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    tracing::debug!(camera, job, pid = child.id(), "ffmpeg started");
    let mut lines = child.stderr.take().map(|e| BufReader::new(e).lines());
    let status = loop {
        tokio::select! {
            () = cancel.cancelled() => {
                let _ = child.kill().await;
                break None;
            }
            line = next_line(&mut lines) => match line {
                Some(line) => {
                    // ffmpeg runs with `-loglevel warning`: whatever it says is a warning or worse.
                    tracing::warn!(camera, job, "ffmpeg: {}", redact::text(&line, secrets));
                }
                None => {
                    lines = None;
                }
            },
            status = child.wait(), if lines.is_none() => break Some(status?),
        }
    };
    Ok(status)
}

async fn next_line(
    lines: &mut Option<tokio::io::Lines<BufReader<tokio::process::ChildStderr>>>,
) -> Option<String> {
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
            input: "rtsp://u:p@10.0.0.2/Streaming/Channels/102".into(),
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
