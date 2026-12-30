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
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    turn_on(&mut session, &doc, 1280, 720).await.or_fail()?;
    bridge.wait_for_log("prebuffer full").await;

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

async fn connect(bridge: &Bridge) -> anyhow::Result<(Value, Session)> {
    bridge.wait_for_log("discovered streams").await;
    let controller = Controller::new("controller-1");
    let paired = controller.pair(bridge.hap_addr().await, CODE).await?;
    let mut session = controller.connect(&paired).await?;
    let doc = session.get_json("/accessories").await?;
    Ok((doc, session))
}

/// Turns recording on, as a hub does: chooses a configuration, then sets Active.
async fn turn_on(
    session: &mut Session,
    doc: &Value,
    width: u16,
    height: u16,
) -> anyhow::Result<()> {
    let selected_iid = iid(doc, RECORDING_MANAGEMENT, SELECTED).ok_or(anyhow::anyhow!("no 209"))?;
    let active = iid(doc, RECORDING_MANAGEMENT, ACTIVE).ok_or(anyhow::anyhow!("no Active"))?;
    let resp = session
        .put(json!([
            {"aid": 1, "iid": selected_iid, "value": B64.encode(selected(width, height))},
            {"aid": 1, "iid": active, "value": 1},
        ]))
        .await?;
    if resp.status != 204 {
        anyhow::bail!("turning recording on: HTTP {}", resp.status);
    }
    Ok(())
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

/// A Selected Camera Recording Configuration: H.264 High at level 4, `width`x`height` at 30fps,
/// 800 kbps, a keyframe every 4s; AAC-LC at 16 kHz.
fn selected(width: u16, height: u16) -> Vec<u8> {
    let fragment = tlv(&[(1, &4000u32.to_le_bytes())]);
    let container = tlv(&[(1, &[0]), (2, &fragment)]);
    let recording = tlv(&[
        (1, &4000u32.to_le_bytes()),
        (2, &1u64.to_le_bytes()),
        (3, &container),
    ]);
    let params = tlv(&[
        (1, &[2]),
        (2, &[2]),
        (3, &800u32.to_le_bytes()),
        (4, &4000u32.to_le_bytes()),
    ]);
    let attributes = tlv(&[
        (1, &width.to_le_bytes()),
        (2, &height.to_le_bytes()),
        (3, &[30]),
    ]);
    let video = tlv(&[(1, &[0]), (2, &params), (3, &attributes)]);
    let audio_params = tlv(&[(1, &[1]), (2, &[0]), (3, &[1]), (4, &32u32.to_le_bytes())]);
    let audio = tlv(&[(1, &[0]), (2, &audio_params)]);
    tlv(&[(1, &recording), (2, &video), (3, &audio)])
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
