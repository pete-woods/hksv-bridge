use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use googletest::prelude::*;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::support::accessories::{iid, service, value};
use crate::support::controller::{self, Controller, Session, tlv};
use crate::support::data_stream::{DataStream, V};
use crate::support::fake_camera::{FakeCamera, PASSWORD};
use crate::support::hub::{recording_audio, selected, turn_on};
use crate::support::runner::{Bridge, Config};

const CODE: &str = "031-45-154";
const RECORDING_MANAGEMENT: &str = "204";
const ACTIVE: &str = "B0";
const SUPPORTED_CAMERA: &str = "205";
const SUPPORTED_VIDEO: &str = "206";
const SUPPORTED_AUDIO: &str = "207";
const SELECTED: &str = "209";
const DATA_STREAM: &str = "129";
const SUPPORTED_DATA_STREAM: &str = "130";
const SETUP_DATA_STREAM: &str = "131";
const OPERATING_MODE: &str = "21A";
const CAMERA_ACTIVE: &str = "21B";
const MOTION_SENSOR: &str = "85";

#[gtest]
#[tokio::test]
async fn offers_homekit_secure_video() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, _session) = connect(&bridge).await.or_fail()?;
    let management = service(&doc, RECORDING_MANAGEMENT).or_fail()?;

    let linked: Vec<u64> = serde_json::from_value(management["linked"].clone()).or_fail()?;
    let iid_of = |kind| service(&doc, kind).and_then(|s| s["iid"].as_u64());
    expect_that!(
        linked,
        unordered_elements_are![
            eq(&iid_of(DATA_STREAM).or_fail()?),
            eq(&iid_of(MOTION_SENSOR).or_fail()?)
        ],
        "recording is linked to its data stream and to the motion that triggers it"
    );

    let camera_config = tlv_value(value(management, SUPPORTED_CAMERA)).or_fail()?;
    expect_that!(
        controller::get(&camera_config, 1).map(|p| le(&p)),
        some(ge(4000)),
        "a prebuffer of at least 4s"
    );
    expect_that!(
        controller::get(&camera_config, 2).map(|t| le(&t) & 1),
        some(eq(1)),
        "motion triggers recordings"
    );
    let container = controller::parse(&controller::get(&camera_config, 3).or_fail()?).or_fail()?;
    expect_that!(
        controller::get(&container, 1),
        some(eq(&vec![0u8])),
        "fragmented MP4"
    );

    let video = tlv_value(value(management, SUPPORTED_VIDEO)).or_fail()?;
    let codec = controller::parse(&controller::get(&video, 1).or_fail()?).or_fail()?;
    expect_that!(controller::get(&codec, 1), some(eq(&vec![0u8])), "H.264");
    let sizes: Vec<(u64, u64)> = codec
        .iter()
        .filter(|(k, _)| *k == 3)
        .filter_map(|(_, a)| {
            let a = controller::parse(a).ok()?;
            Some((le(&controller::get(&a, 1)?), le(&controller::get(&a, 2)?)))
        })
        .collect();
    expect_that!(sizes, superset_of([(1920, 1080), (1280, 720)]));
    let audio = tlv_value(value(management, SUPPORTED_AUDIO)).or_fail()?;
    expect_that!(
        audio,
        not(is_empty()),
        "an audio configuration, as HomeKit requires"
    );

    let data_stream = service(&doc, DATA_STREAM).or_fail()?;
    let transport = tlv_value(value(data_stream, SUPPORTED_DATA_STREAM)).or_fail()?;
    let tcp = controller::parse(&controller::get(&transport, 1).or_fail()?).or_fail()?;
    expect_that!(controller::get(&tcp, 1), some(eq(&vec![0u8])), "over TCP");

    let mode = service(&doc, OPERATING_MODE).or_fail()?;
    expect_that!(value(mode, CAMERA_ACTIVE), some(eq(&json!(1))));
    expect_that!(
        value(management, ACTIVE),
        some(eq(&json!(0))),
        "off until a hub turns it on"
    );
    Ok(())
}

#[gtest]
#[tokio::test]
async fn records_motion_with_the_prebuffer() -> Result<()> {
    records_motion(FakeCamera::start().await).await
}

#[gtest]
#[tokio::test]
async fn records_motion_from_an_h265_camera() -> Result<()> {
    records_motion(FakeCamera::start_h265().await).await
}

#[gtest]
#[tokio::test]
async fn records_the_cameras_audio() -> Result<()> {
    let camera = FakeCamera::start_with_audio().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    turn_on(&mut session, &doc, 1280, 720).await.or_fail()?;
    recording_audio(&mut session, &doc, true).await.or_fail()?;
    bridge.wait_for_log("prebuffer full").await;

    let segments = record(&mut session, &doc, &camera).await.or_fail()?;
    let probe = ffprobe(&segments).await.or_fail()?;
    expect_that!(
        probe["streams"].as_array().map(|s| s
            .iter()
            .map(|s| s["codec_name"].clone())
            .collect::<Vec<_>>()),
        some(unordered_elements_are![
            eq(&json!("h264")),
            eq(&json!("aac"))
        ])
    );
    expect_that!(
        mean_volume(&segments).await.or_fail()?,
        gt(-40.0),
        "the camera's tone, not silence"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn records_silence_from_a_camera_without_audio() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    turn_on(&mut session, &doc, 1280, 720).await.or_fail()?;
    recording_audio(&mut session, &doc, true).await.or_fail()?;
    bridge.wait_for_log("prebuffer full").await;

    let segments = record(&mut session, &doc, &camera).await.or_fail()?;
    let probe = ffprobe(&segments).await.or_fail()?;
    expect_that!(
        probe["streams"].as_array().map(|s| s
            .iter()
            .map(|s| s["codec_name"].clone())
            .collect::<Vec<_>>()),
        some(unordered_elements_are![
            eq(&json!("h264")),
            eq(&json!("aac"))
        ]),
        "HomeKit asked for audio, so the recording has a track"
    );
    expect_that!(mean_volume(&segments).await.or_fail()?, lt(-80.0));
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn records_the_cameras_video_as_it_is() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "      transcode: never\n")
        .start()
        .await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    // The hub asks for less than the camera's 1280x720.
    turn_on(&mut session, &doc, 640, 360).await.or_fail()?;
    recording_audio(&mut session, &doc, true).await.or_fail()?;
    bridge.wait_for_log("prebuffer full").await;

    let segments = record(&mut session, &doc, &camera).await.or_fail()?;
    expect_that!(
        bridge.wait_for_log("recording started").await,
        contains_substring("video=\"copy\"")
    );
    let probe = ffprobe(&segments).await.or_fail()?;
    let video = &probe["streams"][0];
    expect_that!(video["codec_name"], eq(&json!("h264")));
    expect_that!(
        video["profile"],
        eq(&json!("Constrained Baseline")),
        "the camera's own encoding, not the High the hub asked for"
    );
    expect_that!(
        (&video["width"], &video["height"]),
        eq((&json!(1280), &json!(720))),
        "the camera's own size"
    );
    expect_that!(
        probe["streams"][1]["codec_name"],
        eq(&json!("aac")),
        "silence, as the hub asked for audio"
    );
    let seconds: f64 = probe["format"]["duration"]
        .as_str()
        .and_then(|d| d.parse().ok())
        .or_fail()?;
    expect_that!(
        seconds,
        near(4.0, 0.6),
        "one fragment of the hub's four seconds, from the camera's one-second GOPs"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn refuses_recordings_while_off() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let mut stream = open_data_stream(&mut session, &doc).await.or_fail()?;

    stream
        .request("dataSend", "open", open_body(7))
        .await
        .or_fail()?;
    let response = stream.next(Duration::from_secs(5)).await.or_fail()?;

    expect_that!(
        response.header.int("status"),
        some(eq(6)),
        "a protocol-specific error"
    );
    expect_that!(response.body.int("status"), some(eq(1)), "not allowed");
    Ok(())
}

#[gtest]
#[tokio::test]
async fn keeps_recording_settings_across_restarts() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    bridge.wait_for_log("discovered streams").await;
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;
    let doc = session.get_json("/accessories").await.or_fail()?;
    turn_on(&mut session, &doc, 1920, 1080).await.or_fail()?;
    bridge.wait_for_log("prebuffering").await;
    drop(session);

    let bridge = bridge.restart().await;
    bridge.hap_addr().await;
    let mut session = controller.connect(&paired).await.or_fail()?;
    let doc = session.get_json("/accessories").await.or_fail()?;
    let management = service(&doc, RECORDING_MANAGEMENT).or_fail()?;

    expect_that!(value(management, ACTIVE), some(eq(&json!(1))));
    expect_that!(
        value(management, SELECTED).and_then(Value::as_str),
        some(eq(B64.encode(selected(1920, 1080)).as_str()))
    );
    bridge.wait_for_log("prebuffering").await;
    Ok(())
}

/// A received segment of a recording.
struct Segment {
    kind: String,
    sequence: i64,
    data: Vec<u8>,
    /// When its last chunk arrived.
    at: Instant,
}

/// Gathers the first `n` segments of stream 1, joining their chunks.
async fn receive(
    stream: &mut DataStream,
    n: usize,
    within: Duration,
) -> anyhow::Result<Vec<Segment>> {
    let deadline = Instant::now() + within;
    let mut done = Vec::new();
    let mut partial = Vec::new();
    while done.len() < n {
        let msg = stream.next(deadline - Instant::now()).await?;
        if !msg.is("event", "dataSend", "data") {
            anyhow::bail!("expected data, got {msg:?}");
        }
        let Some(V::List(packets)) = msg.body.get("packets") else {
            anyhow::bail!("data without packets");
        };
        for packet in packets {
            let meta = packet
                .get("metadata")
                .ok_or(anyhow::anyhow!("no metadata"))?;
            let Some(V::Bytes(data)) = packet.get("data") else {
                anyhow::bail!("packet without data");
            };
            partial.extend_from_slice(data);
            if meta.get("isLastDataChunk") == Some(&V::Bool(true)) {
                done.push(Segment {
                    kind: meta.text("dataType").unwrap_or_default().to_string(),
                    sequence: meta.int("dataSequenceNumber").unwrap_or_default(),
                    data: std::mem::take(&mut partial),
                    at: Instant::now(),
                });
            }
        }
    }
    Ok(done)
}

/// Opens a recording on motion and receives its initialisation and first fragment.
async fn record(
    session: &mut Session,
    doc: &Value,
    camera: &FakeCamera,
) -> anyhow::Result<Vec<Segment>> {
    let mut stream = open_data_stream(session, doc).await?;
    camera.motion(true);
    stream.request("dataSend", "open", open_body(1)).await?;
    let response = stream.next(Duration::from_secs(5)).await?;
    anyhow::ensure!(
        response.is("response", "dataSend", "open"),
        "expected the open response, got {response:?}"
    );
    let segments = receive(&mut stream, 2, Duration::from_secs(20)).await?;
    stream
        .event(
            "dataSend",
            "close",
            V::map(&[("streamId", V::Int(1)), ("reason", V::Int(0))]),
        )
        .await?;
    Ok(segments)
}

/// The recording's audio's mean volume, in dB: about -91 for digital silence.
async fn mean_volume(segments: &[Segment]) -> anyhow::Result<f64> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("recording.mp4");
    std::fs::write(
        &path,
        segments
            .iter()
            .flat_map(|s| s.data.clone())
            .collect::<Vec<_>>(),
    )?;
    let out = tokio::process::Command::new("ffmpeg")
        .args(["-hide_banner", "-nostdin", "-i"])
        .arg(&path)
        .args(["-map", "0:a:0", "-af", "volumedetect", "-f", "null", "-"])
        .output()
        .await?;
    let log = String::from_utf8_lossy(&out.stderr);
    log.lines()
        .find_map(|l| l.split_once("mean_volume: ").map(|(_, v)| v))
        .and_then(|v| v.trim_end_matches(" dB").trim().parse().ok())
        .ok_or(anyhow::anyhow!("no mean volume in: {log}"))
}

/// ffprobe's view of the recording.
async fn ffprobe(segments: &[Segment]) -> anyhow::Result<Value> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("recording.mp4");
    std::fs::write(
        &path,
        segments
            .iter()
            .flat_map(|s| s.data.clone())
            .collect::<Vec<_>>(),
    )?;
    let out = tokio::process::Command::new("ffprobe")
        .args(["-v", "error", "-show_entries"])
        .arg("stream=codec_name,profile,level,width,height:format=duration")
        .args(["-of", "json"])
        .arg(&path)
        .output()
        .await?;
    if !out.status.success() {
        anyhow::bail!("ffprobe: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

/// Records motion from `camera`: the hub opens a recording, gets the prebuffer at once and the
/// rest as the camera sends it, all as H.264 to its choice.
async fn records_motion(camera: FakeCamera) -> Result<()> {
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    turn_on(&mut session, &doc, 1280, 720).await.or_fail()?;
    bridge.wait_for_log("prebuffer full").await;
    expect_that!(
        camera.calls("main.ts"),
        ge(1),
        "the prebuffer copies the main stream"
    );

    let mut stream = open_data_stream(&mut session, &doc).await.or_fail()?;
    camera.motion(true);
    let opened = Instant::now();
    let id = stream
        .request("dataSend", "open", open_body(1))
        .await
        .or_fail()?;
    let response = stream.next(Duration::from_secs(5)).await.or_fail()?;
    assert_that!(response.is("response", "dataSend", "open"), eq(true));
    expect_that!(response.header.int("id"), some(eq(id)));
    expect_that!(response.header.int("status"), some(eq(0)));

    let segments = receive(&mut stream, 3, Duration::from_secs(20))
        .await
        .or_fail()?;
    stream
        .event(
            "dataSend",
            "close",
            V::map(&[("streamId", V::Int(1)), ("reason", V::Int(0))]),
        )
        .await
        .or_fail()?;

    expect_that!(
        segments
            .iter()
            .map(|s| (s.kind.as_str(), s.sequence))
            .collect::<Vec<_>>(),
        elements_are![
            eq(&("mediaInitialization", 1)),
            eq(&("mediaFragment", 2)),
            eq(&("mediaFragment", 3))
        ]
    );
    expect_that!(
        segments[1].at - opened,
        lt(Duration::from_secs(3)),
        "the first four-second fragment comes from the prebuffer, faster than the camera could fill it"
    );
    let probe = ffprobe(&segments).await.or_fail()?;
    let video = &probe["streams"][0];
    expect_that!(video["codec_name"], eq(&json!("h264")));
    expect_that!(video["profile"], eq(&json!("High")));
    expect_that!(video["level"], eq(&json!(40)));
    expect_that!(
        (&video["width"], &video["height"]),
        eq((&json!(1280), &json!(720)))
    );
    let seconds: f64 = probe["format"]["duration"]
        .as_str()
        .and_then(|d| d.parse().ok())
        .or_fail()?;
    expect_that!(seconds, near(8.0, 0.6), "two fragments of four seconds");

    bridge.wait_for_log("hub closed it").await;
    Ok(())
}

async fn connect(bridge: &Bridge) -> anyhow::Result<(Value, Session)> {
    bridge.wait_for_log("discovered streams").await;
    let controller = Controller::new("controller-1");
    let paired = controller.pair(bridge.hap_addr().await, CODE).await?;
    let mut session = controller.connect(&paired).await?;
    let doc = session.get_json("/accessories").await?;
    Ok((doc, session))
}

/// Sets up a data stream and connects to it.
async fn open_data_stream(session: &mut Session, doc: &Value) -> anyhow::Result<DataStream> {
    let setup = iid(doc, DATA_STREAM, SETUP_DATA_STREAM).ok_or(anyhow::anyhow!("no 131"))?;
    let salt = [0x5au8; 32];
    let request = tlv(&[(1, &[0]), (2, &[0]), (3, &salt)]);
    let resp = session
        .put(json!([{"aid": 1, "iid": setup, "value": B64.encode(request), "r": true}]))
        .await?;
    let body = resp.json()?;
    let answer = body["characteristics"][0]["value"]
        .as_str()
        .ok_or(anyhow::anyhow!("no write response: {body}"))?;
    let answer = controller::parse(&B64.decode(answer)?)?;
    if controller::get(&answer, 1) != Some(vec![0]) {
        anyhow::bail!("data stream setup refused: {answer:?}");
    }
    let params =
        controller::parse(&controller::get(&answer, 2).ok_or(anyhow::anyhow!("no port"))?)?;
    let port = le(&controller::get(&params, 1).ok_or(anyhow::anyhow!("no port"))?) as u16;
    let accessory_salt = controller::get(&answer, 3).ok_or(anyhow::anyhow!("no salt"))?;
    DataStream::connect(port, &session.shared_secret, &salt, &accessory_salt).await
}

fn open_body(stream_id: i64) -> V {
    V::map(&[
        ("target", V::str("controller")),
        ("type", V::str("ipcamera.recording")),
        ("streamId", V::Int(stream_id)),
        ("reason", V::str("motion")),
    ])
}

fn tlv_value(v: Option<&Value>) -> anyhow::Result<Vec<(u8, Vec<u8>)>> {
    let s = v
        .and_then(Value::as_str)
        .ok_or(anyhow::anyhow!("no TLV8 value"))?;
    controller::parse(&B64.decode(s)?)
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |a, x| a << 8 | u64::from(*x))
}
