use std::collections::BTreeSet;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use googletest::prelude::*;
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use crate::support::accessories::{iid, service, value};
use crate::support::controller::{self, Controller, Session, tlv};
use crate::support::fake_camera::{FakeCamera, PASSWORD};
use crate::support::hub;
use crate::support::runner::{Bridge, Config};
use crate::support::srtp;

const CODE: &str = "031-45-154";
const STREAM_MANAGEMENT: &str = "110";
const SUPPORTED_VIDEO: &str = "114";
const SELECTED: &str = "117";
const SETUP_ENDPOINTS: &str = "118";
const STREAMING_STATUS: &str = "120";
const MICROPHONE: &str = "112";
const MUTE: &str = "11A";

const SESSION: [u8; 16] = *b"live-session-001";
const KEY: [u8; 16] = *b"0123456789abcdef";
const SALT: [u8; 14] = *b"salt-for-srtp!";
const PAYLOAD_TYPE: u8 = 99;
const AUDIO_KEY: [u8; 16] = *b"audio-key-012345";
const AUDIO_SALT: [u8; 14] = *b"audio-salt-678";
const AUDIO_PAYLOAD_TYPE: u8 = 110;

const NAL_IDR: u8 = 5;
const NAL_SPS: u8 = 7;
const NAL_PPS: u8 = 8;

#[gtest]
#[tokio::test]
async fn offers_h264_live_streams() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (_, mut session) = connect(&bridge).await.or_fail()?;
    let doc = session.get_json("/accessories").await.or_fail()?;
    let management = service(&doc, STREAM_MANAGEMENT).or_fail()?;

    let video = tlv_value(value(management, SUPPORTED_VIDEO)).or_fail()?;
    let config = controller::parse(&controller::get(&video, 1).or_fail()?).or_fail()?;
    expect_that!(
        controller::get(&config, 1),
        some(eq(&vec![0u8])),
        "codec is H.264"
    );
    let params = controller::parse(&controller::get(&config, 2).or_fail()?).or_fail()?;
    let profiles: Vec<&Vec<u8>> = params
        .iter()
        .filter(|(k, _)| *k == 1)
        .map(|(_, v)| v)
        .collect();
    expect_that!(
        profiles,
        elements_are![eq(&&vec![0u8]), eq(&&vec![1u8]), eq(&&vec![2u8])],
        "Baseline, Main and High, each its own entry of the list"
    );
    let sizes: Vec<(u16, u16)> = config
        .iter()
        .filter(|(kind, _)| *kind == 3)
        .filter_map(|(_, attrs)| {
            let attrs = controller::parse(attrs).ok()?;
            Some((
                le16(&controller::get(&attrs, 1)?),
                le16(&controller::get(&attrs, 2)?),
            ))
        })
        .collect();
    expect_that!(
        sizes,
        superset_of([(1920, 1080), (1280, 720), (640, 360), (320, 180)])
    );

    let microphone = service(&doc, MICROPHONE);
    expect_that!(
        microphone.and_then(|m| value(m, MUTE)),
        some(eq(&json!(false))),
        "HomeKit's camera profile needs a Microphone service with Mute"
    );

    let status = tlv_value(value(management, STREAMING_STATUS)).or_fail()?;
    expect_that!(
        controller::get(&status, 1),
        some(eq(&vec![0u8])),
        "streaming is available"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn streams_live_video_over_srtp() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;

    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    expect_that!(controller::get(&endpoints, 1), some(eq(&SESSION.to_vec())));
    expect_that!(
        controller::get(&endpoints, 2),
        some(eq(&vec![0u8])),
        "setup succeeded"
    );
    let address = controller::parse(&controller::get(&endpoints, 3).or_fail()?).or_fail()?;
    expect_that!(
        controller::get(&address, 2),
        some(eq(&b"127.0.0.1".to_vec()))
    );
    let listening = bridge.wait_for_log("listening for streams").await;
    expect_that!(
        controller::get(&address, 3).map(|p| format!("port={}", le16(&p))),
        some(
            predicate(|p: &String| listening.contains(p.as_str())).with_description(
                "is the port the bridge listens on for streams",
                "is another port"
            )
        ),
        "RTCP goes to the one configured stream address: {listening}"
    );
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;

    select(&mut session, &doc, 1, Some((640, 360)), 0)
        .await
        .or_fail()?;
    let seen = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(seen.nal_types, superset_of([NAL_SPS, NAL_PPS, NAL_IDR]));
    expect_that!(
        seen.from
            .iter()
            .map(|p| format!("port={p}"))
            .collect::<Vec<_>>(),
        elements_are![
            predicate(|p: &String| listening.contains(p.as_str()))
                .with_description("is the advertised port", "is another port")
        ],
        "the video comes from the port the setup gave: {listening}"
    );
    expect_that!(
        receive_report(&rtp, ssrc, Duration::from_secs(5)).await,
        ok(anything()),
        "RTCP sender reports for the video"
    );
    expect_that!(
        seen.sps.get(1),
        some(eq(&77)),
        "SPS profile_idc is Main, as asked"
    );
    expect_that!(
        seen.sps.get(3),
        some(eq(&31)),
        "SPS level_idc is 3.1, as asked"
    );
    expect_that!(
        camera.calls("main.ts"),
        eq(1),
        "640x360 is more than the sub stream has"
    );
    expect_that!(camera.calls("sub.ts"), eq(0));

    select(&mut session, &doc, 0, None, 0).await.or_fail()?;
    expect_true!(
        camera.wait_for_viewers(0, Duration::from_secs(10)).await,
        "ending the stream stops reading the camera"
    );
    expect_true!(
        quiet(&rtp, Duration::from_secs(2), Duration::from_secs(10)).await,
        "no video arrives after the stream ends"
    );
    bridge
        .wait_for_log("live stream ended by the controller")
        .await;
    let logs = bridge.logs().all();
    expect_that!(logs, not(contains_substring(PASSWORD)));
    expect_that!(
        logs,
        not(contains_substring(
            B64.encode([KEY.as_slice(), &SALT].concat())
        ))
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn streams_the_cameras_audio_over_srtp() -> Result<()> {
    let camera = FakeCamera::start_with_audio().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let audio_rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints_with_audio(&mut session, &doc, &rtp, &audio_rtp)
        .await
        .or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;
    let audio_ssrc = controller::get(&endpoints, 7).map(|b| le32(&b)).or_fail()?;
    expect_that!(audio_ssrc, not(eq(ssrc)));
    let audio_srtp = controller::parse(&controller::get(&endpoints, 5).or_fail()?).or_fail()?;
    expect_that!(
        controller::get(&audio_srtp, 2),
        some(eq(&AUDIO_KEY.to_vec())),
        "the accessory echoes the controller's audio key"
    );

    select_with_audio(&mut session, &doc, 1, Some((640, 360)), 0, true)
        .await
        .or_fail()?;
    let sizes = receive_audio(&audio_rtp, audio_ssrc, 25, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(
        sizes.iter().sum::<usize>() / sizes.len().max(1),
        gt(20),
        "Opus packets of a tone, not of silence: {sizes:?}"
    );
    let seen = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(seen.nal_types, superset_of([NAL_SPS, NAL_PPS, NAL_IDR]));
    expect_that!(
        bridge.wait_for_log("live stream started").await,
        contains_substring("audio=true")
    );

    select(&mut session, &doc, 0, None, 0).await.or_fail()?;
    expect_true!(
        quiet(&audio_rtp, Duration::from_secs(2), Duration::from_secs(10)).await,
        "no audio arrives after the stream ends"
    );
    let logs = bridge.logs().all();
    expect_that!(
        logs,
        not(contains_substring(
            B64.encode([AUDIO_KEY.as_slice(), &AUDIO_SALT].concat())
        ))
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn streams_audio_from_the_prebuffer() -> Result<()> {
    let camera = FakeCamera::start_with_audio().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    hub::turn_on(&mut session, &doc, 1280, 720)
        .await
        .or_fail()?;
    bridge.wait_for_log("prebuffer full").await;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let audio_rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints_with_audio(&mut session, &doc, &rtp, &audio_rtp)
        .await
        .or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;
    let audio_ssrc = controller::get(&endpoints, 7).map(|b| le32(&b)).or_fail()?;

    select_with_audio(&mut session, &doc, 1, Some((640, 360)), 0, true)
        .await
        .or_fail()?;
    let sizes = receive_audio(&audio_rtp, audio_ssrc, 25, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(
        sizes.iter().sum::<usize>() / sizes.len().max(1),
        gt(20),
        "Opus packets of a tone, not of silence: {sizes:?}"
    );
    let seen = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(seen.nal_types, superset_of([NAL_SPS, NAL_PPS, NAL_IDR]));
    expect_that!(
        bridge.wait_for_log("live stream started").await,
        contains_substring("source=\"prebuffer\"")
    );
    bridge.stop().await;
    Ok(())
}

/// The fake camera's H.264: Constrained Baseline, at level 3.1. A transcoded stream has the
/// profile and level HomeKit asks for instead.
const CAMERA_PROFILE: u8 = 66;
const CAMERA_LEVEL: u8 = 31;
const MAIN_PROFILE: u8 = 77;

#[gtest]
#[tokio::test]
async fn passes_the_cameras_video_through_from_the_prebuffer() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "      transcode: never\n")
        .start()
        .await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    hub::turn_on(&mut session, &doc, 1280, 720)
        .await
        .or_fail()?;
    bridge.wait_for_log("prebuffer full").await;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;

    let asked = tokio::time::Instant::now();
    select(&mut session, &doc, 1, Some((640, 360)), 2)
        .await
        .or_fail()?;
    let seen = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(
        asked.elapsed(),
        lt(Duration::from_secs(2)),
        "the keyframe comes from the prebuffer at once"
    );
    expect_that!(seen.nal_types, superset_of([NAL_SPS, NAL_PPS, NAL_IDR]));
    expect_that!(
        seen.sps.get(1),
        some(eq(&CAMERA_PROFILE)),
        "the camera's own SPS, not the Main profile asked for"
    );
    expect_that!(
        seen.sps.get(3),
        some(eq(&CAMERA_LEVEL)),
        "the camera's level, not the 4.0 asked for"
    );
    let started = bridge.wait_for_log("live stream started").await;
    expect_that!(started, contains_substring("video=\"copy\""));
    expect_that!(
        started,
        contains_substring("ffmpeg=false"),
        "nothing to convert, so no ffmpeg"
    );
    expect_that!(
        camera.calls("main.ts"),
        eq(1),
        "the prebuffer's connection only"
    );

    select(&mut session, &doc, 0, None, 0).await.or_fail()?;
    expect_true!(
        quiet(&rtp, Duration::from_secs(2), Duration::from_secs(10)).await,
        "no video arrives after the stream ends"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn passes_the_cameras_video_through_without_a_prebuffer() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "      transcode: never\n")
        .start()
        .await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;

    select(&mut session, &doc, 1, Some((320, 180)), 0)
        .await
        .or_fail()?;
    let seen = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(seen.sps.get(1), some(eq(&CAMERA_PROFILE)));
    let started = bridge.wait_for_log("live stream started").await;
    expect_that!(started, contains_substring("video=\"copy\""));
    expect_that!(started, contains_substring("source=\"main\""));
    expect_that!(
        camera.calls("sub.ts"),
        eq(0),
        "passed through, the stream is the main one even for a small view"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn transcodes_small_views_and_passes_big_ones_through_on_auto() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "      transcode: auto\n")
        .start()
        .await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;

    // Away from home, Home asks for something small.
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;
    select(&mut session, &doc, 1, Some((320, 180)), 0)
        .await
        .or_fail()?;
    let small = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(
        small.sps.get(1),
        some(eq(&MAIN_PROFILE)),
        "re-encoded as asked"
    );
    bridge.wait_for_log("video=\"transcode\"").await;
    select(&mut session, &doc, 0, None, 0).await.or_fail()?;
    bridge
        .wait_for_log("live stream ended by the controller")
        .await;
    expect_true!(quiet(&rtp, Duration::from_secs(1), Duration::from_secs(10)).await);

    // At home, a full-size view.
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;
    select(&mut session, &doc, 1, Some((1280, 720)), 2)
        .await
        .or_fail()?;
    let big = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(big.sps.get(1), some(eq(&CAMERA_PROFILE)), "passed through");
    bridge.wait_for_log("video=\"copy\"").await;
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn streams_from_a_camera_without_onvif() -> Result<()> {
    let camera = FakeCamera::start().await;
    let extra = format!(
        "      onvif: false\n      streams:\n        main: {}\n        sub: {}\n",
        camera.url("/main.ts"),
        camera.url("/sub.ts")
    );
    let bridge = Config::for_camera(&camera, PASSWORD, &extra).start().await;
    let discovered = bridge.wait_for_log("discovered streams").await;
    expect_that!(discovered, contains_substring("main_size=unknown"));
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;

    select(&mut session, &doc, 1, Some((320, 180)), 0)
        .await
        .or_fail()?;
    let seen = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(seen.nal_types, contains(eq(&NAL_IDR)));
    expect_that!(
        camera.calls("main.ts"),
        eq(1),
        "the sub stream's size is unknown, so the main stream serves every size"
    );
    for action in ["GetServices", "GetDeviceInformation", "GetProfiles"] {
        expect_that!(camera.calls(action), eq(0), "no ONVIF {action}");
    }
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn streams_small_sizes_from_the_sub_stream() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;

    select(&mut session, &doc, 1, Some((320, 180)), 2)
        .await
        .or_fail()?;
    let seen = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;
    expect_that!(seen.nal_types, contains(eq(&NAL_IDR)));
    expect_that!(
        seen.sps.get(3),
        some(eq(&40)),
        "SPS level_idc is 4.0, as asked"
    );
    expect_that!(camera.calls("sub.ts"), eq(1));
    expect_that!(camera.calls("main.ts"), eq(0));
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn stops_streams_on_shutdown() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;
    select(&mut session, &doc, 1, Some((320, 180)), 0)
        .await
        .or_fail()?;
    receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;

    bridge.stop().await;
    expect_true!(
        camera.wait_for_viewers(0, Duration::from_secs(5)).await,
        "ffmpeg stops reading the camera when the bridge stops"
    );
    expect_true!(
        quiet(&rtp, Duration::from_secs(2), Duration::from_secs(10)).await,
        "no video arrives after the bridge stops"
    );
    Ok(())
}

#[gtest]
#[tokio::test]
async fn starts_live_view_from_the_prebuffer() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    hub::turn_on(&mut session, &doc, 1280, 720)
        .await
        .or_fail()?;
    bridge.wait_for_log("prebuffer full").await;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;

    // As Home does, it asks for audio, which this camera has none of.
    select_with_audio(&mut session, &doc, 1, Some((320, 180)), 2, true)
        .await
        .or_fail()?;
    let seen = receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;

    expect_that!(seen.nal_types, superset_of([NAL_SPS, NAL_PPS, NAL_IDR]));
    expect_that!(
        seen.sps.get(3),
        some(eq(&40)),
        "SPS level_idc is 4.0, as asked"
    );
    let started = bridge.wait_for_log("live stream started").await;
    expect_that!(started, contains_substring("source=\"prebuffer\""));
    expect_that!(started, contains_substring("audio=false"));
    expect_that!(
        camera.calls("main.ts"),
        eq(1),
        "the prebuffer's connection to the camera serves live view too"
    );
    expect_that!(camera.calls("sub.ts"), eq(0));

    select(&mut session, &doc, 0, None, 0).await.or_fail()?;
    expect_true!(
        quiet(&rtp, Duration::from_secs(2), Duration::from_secs(10)).await,
        "no video arrives after the stream ends"
    );
    expect_that!(camera.viewers(), eq(1), "the prebuffer goes on");
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn stops_streaming_while_the_camera_is_off() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let (doc, mut session) = connect(&bridge).await.or_fail()?;
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;
    select(&mut session, &doc, 1, Some((320, 180)), 0)
        .await
        .or_fail()?;
    receive_video(&rtp, ssrc, Duration::from_secs(20))
        .await
        .or_fail()?;

    hub::camera_active(&mut session, &doc, false)
        .await
        .or_fail()?;

    expect_true!(
        camera.wait_for_viewers(0, Duration::from_secs(10)).await,
        "turning the camera off ends its stream"
    );
    let status_iid = iid(&doc, STREAM_MANAGEMENT, STREAMING_STATUS).or_fail()?;
    let read = session
        .get_json(&format!("/characteristics?id=1.{status_iid}"))
        .await
        .or_fail()?;
    let status = tlv_value(Some(&read["characteristics"][0]["value"])).or_fail()?;
    expect_that!(
        controller::get(&status, 1),
        some(eq(&vec![2u8])),
        "unavailable"
    );
    expect_that!(
        select(&mut session, &doc, 1, Some((320, 180)), 0).await,
        err(anything()),
        "a new stream is refused"
    );
    let snapshot = session
        .request(
            "POST",
            "/resource",
            "application/hap+json",
            br#"{"aid":1,"resource-type":"image","image-width":640,"image-height":360}"#,
        )
        .await
        .or_fail()?;
    expect_that!(snapshot.status, not(eq(200)), "snapshots are refused");

    hub::camera_active(&mut session, &doc, true)
        .await
        .or_fail()?;
    // A new socket: the first stream's packets still wait in the old one.
    let rtp = UdpSocket::bind("127.0.0.1:0").await.or_fail()?;
    let endpoints = setup_endpoints(&mut session, &doc, &rtp).await.or_fail()?;
    let ssrc = controller::get(&endpoints, 6).map(|b| le32(&b)).or_fail()?;
    select(&mut session, &doc, 1, Some((320, 180)), 0)
        .await
        .or_fail()?;
    expect_that!(
        receive_video(&rtp, ssrc, Duration::from_secs(20))
            .await
            .map(|seen| seen.nal_types),
        ok(anything()),
        "streams again once the camera is back on"
    );
    bridge.stop().await;
    Ok(())
}

/// What arrived of a video stream.
struct Seen {
    nal_types: BTreeSet<u8>,
    sps: Vec<u8>,
    /// Where the packets came from.
    from: BTreeSet<u16>,
}

/// Pairs, verifies and waits for the camera's streams to be known.
async fn connect(bridge: &Bridge) -> anyhow::Result<(Value, Session)> {
    bridge.wait_for_log("discovered streams").await;
    let controller = Controller::new("controller-1");
    let paired = controller.pair(bridge.hap_addr().await, CODE).await?;
    let mut session = controller.connect(&paired).await?;
    let doc = session.get_json("/accessories").await?;
    Ok((doc, session))
}

/// Writes SetupEndpoints, asking for video at `rtp`, and reads back the accessory's answer.
async fn setup_endpoints(
    session: &mut Session,
    doc: &Value,
    rtp: &UdpSocket,
) -> anyhow::Result<Vec<(u8, Vec<u8>)>> {
    let port = rtp.local_addr()?.port().to_le_bytes();
    let srtp = tlv(&[(1, &[0]), (2, &KEY), (3, &SALT)]);
    write_setup(session, doc, port, port, &srtp).await
}

/// SetupEndpoints with the audio at its own socket, under its own key, as Home asks.
async fn setup_endpoints_with_audio(
    session: &mut Session,
    doc: &Value,
    rtp: &UdpSocket,
    audio_rtp: &UdpSocket,
) -> anyhow::Result<Vec<(u8, Vec<u8>)>> {
    let port = rtp.local_addr()?.port().to_le_bytes();
    let audio_port = audio_rtp.local_addr()?.port().to_le_bytes();
    let audio_srtp = tlv(&[(1, &[0]), (2, &AUDIO_KEY), (3, &AUDIO_SALT)]);
    write_setup(session, doc, port, audio_port, &audio_srtp).await
}

async fn write_setup(
    session: &mut Session,
    doc: &Value,
    port: [u8; 2],
    audio_port: [u8; 2],
    audio_srtp: &[u8],
) -> anyhow::Result<Vec<(u8, Vec<u8>)>> {
    let setup =
        iid(doc, STREAM_MANAGEMENT, SETUP_ENDPOINTS).ok_or(anyhow::anyhow!("no SetupEndpoints"))?;
    let srtp = tlv(&[(1, &[0]), (2, &KEY), (3, &SALT)]);
    let address = tlv(&[(1, &[0]), (2, b"127.0.0.1"), (3, &port), (4, &audio_port)]);
    let body = tlv(&[(1, &SESSION), (3, &address), (4, &srtp), (5, audio_srtp)]);
    let resp = session
        .put(json!([{"aid": 1, "iid": setup, "value": B64.encode(body)}]))
        .await?;
    anyhow::ensure!(
        resp.status == 204,
        "SetupEndpoints write: HTTP {}",
        resp.status
    );
    let read = session
        .get_json(&format!("/characteristics?id=1.{setup}"))
        .await?;
    tlv_value(Some(&read["characteristics"][0]["value"]))
}

/// Writes SelectedRTPStreamConfiguration with `command` (0 end, 1 start), at `size` and HAP
/// `level` (0 is 3.1, 2 is 4.0) if a size is given.
async fn select(
    session: &mut Session,
    doc: &Value,
    command: u8,
    size: Option<(u16, u16)>,
    level: u8,
) -> anyhow::Result<()> {
    select_with_audio(session, doc, command, size, level, false).await
}

/// `select`, with `audio`: Opus, mono, 16 kHz, 20ms packets, as Home asks for it.
async fn select_with_audio(
    session: &mut Session,
    doc: &Value,
    command: u8,
    size: Option<(u16, u16)>,
    level: u8,
    audio: bool,
) -> anyhow::Result<()> {
    let selected = iid(doc, STREAM_MANAGEMENT, SELECTED)
        .ok_or(anyhow::anyhow!("no SelectedRTPStreamConfiguration"))?;
    let control = tlv(&[(1, &SESSION), (2, &[command])]);
    let mut items = vec![(1u8, control)];
    if let Some((w, h)) = size {
        let codec = tlv(&[(1, &[1]), (2, &[level]), (3, &[0])]);
        let attrs = tlv(&[(1, &w.to_le_bytes()), (2, &h.to_le_bytes()), (3, &[15])]);
        let rtp = tlv(&[
            (1, &[PAYLOAD_TYPE]),
            (2, &1u32.to_le_bytes()),
            (3, &299u16.to_le_bytes()),
            (4, &0.5f32.to_le_bytes()),
            (5, &1378u16.to_le_bytes()),
        ]);
        items.push((2, tlv(&[(1, &[0]), (2, &codec), (3, &attrs), (4, &rtp)])));
        if audio {
            let params = tlv(&[(1, &[1]), (2, &[0]), (3, &[1]), (4, &[20])]);
            let rtp = tlv(&[
                (1, &[AUDIO_PAYLOAD_TYPE]),
                (2, &2u32.to_le_bytes()),
                (3, &24u16.to_le_bytes()),
                (4, &5.0f32.to_le_bytes()),
                (6, &[13]),
            ]);
            items.push((3, tlv(&[(1, &[3]), (2, &params), (3, &rtp), (4, &[0])])));
        }
    }
    let refs: Vec<(u8, &[u8])> = items.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let resp = session
        .put(json!([{"aid": 1, "iid": selected, "value": B64.encode(tlv(&refs))}]))
        .await?;
    anyhow::ensure!(
        resp.status == 204,
        "SelectedRTPStreamConfiguration write: HTTP {}",
        resp.status
    );
    Ok(())
}

/// Receives SRTP until a keyframe with its SPS and PPS has arrived, checking every packet.
async fn receive_video(rtp: &UdpSocket, ssrc: u32, within: Duration) -> anyhow::Result<Seen> {
    let mut receiver = srtp::Receiver::new(&KEY, &SALT);
    let mut seen = Seen {
        nal_types: BTreeSet::new(),
        sps: Vec::new(),
        from: BTreeSet::new(),
    };
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + within;
    while !seen
        .nal_types
        .is_superset(&BTreeSet::from([NAL_SPS, NAL_PPS, NAL_IDR]))
    {
        let (n, from) = tokio::time::timeout_at(deadline, rtp.recv_from(&mut buf))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "no keyframe within {within:?}; saw NAL types {:?}",
                    seen.nal_types
                )
            })??;
        if srtp::is_rtcp(&buf[..n]) {
            continue;
        }
        seen.from.insert(from.port());
        let packet = receiver.open(&buf[..n])?;
        anyhow::ensure!(
            packet.payload_type == PAYLOAD_TYPE,
            "payload type {}",
            packet.payload_type
        );
        anyhow::ensure!(
            packet.ssrc == ssrc,
            "SSRC {} where the setup said {ssrc}",
            packet.ssrc
        );
        for (kind, unit) in srtp::nal_units(&packet.payload) {
            if kind == NAL_SPS {
                seen.sps = unit;
            }
            seen.nal_types.insert(kind);
        }
    }
    Ok(seen)
}

/// Receives `n` audio packets, checking each, and gives their payloads' sizes.
async fn receive_audio(
    rtp: &UdpSocket,
    ssrc: u32,
    n: usize,
    within: Duration,
) -> anyhow::Result<Vec<usize>> {
    let mut receiver = srtp::Receiver::new(&AUDIO_KEY, &AUDIO_SALT);
    let mut sizes = Vec::new();
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + within;
    while sizes.len() < n {
        let got = tokio::time::timeout_at(deadline, rtp.recv(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("{} audio packets within {within:?}", sizes.len()))??;
        if srtp::is_rtcp(&buf[..got]) {
            continue;
        }
        let packet = receiver.open(&buf[..got])?;
        anyhow::ensure!(
            packet.payload_type == AUDIO_PAYLOAD_TYPE,
            "audio payload type {}",
            packet.payload_type
        );
        anyhow::ensure!(
            packet.ssrc == ssrc,
            "audio SSRC {} where the setup said {ssrc}",
            packet.ssrc
        );
        sizes.push(packet.payload.len());
    }
    Ok(sizes)
}

/// Waits for an RTCP sender report for `ssrc`: its header and SSRC travel in the clear.
async fn receive_report(rtp: &UdpSocket, ssrc: u32, within: Duration) -> anyhow::Result<()> {
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let n = tokio::time::timeout_at(deadline, rtp.recv(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("no sender report within {within:?}"))??;
        if n >= 8 && srtp::is_rtcp(&buf[..n]) && buf[1] == 200 && be32(&buf[4..8]) == ssrc {
            return Ok(());
        }
    }
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Whether `rtp` goes `silence` without a packet, within `within`.
async fn quiet(rtp: &UdpSocket, silence: Duration, within: Duration) -> bool {
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if tokio::time::timeout(silence, rtp.recv(&mut buf))
            .await
            .is_err()
        {
            return true;
        }
    }
    false
}

fn tlv_value(v: Option<&Value>) -> anyhow::Result<Vec<(u8, Vec<u8>)>> {
    let s = v
        .and_then(Value::as_str)
        .ok_or(anyhow::anyhow!("no TLV value"))?;
    controller::parse(&B64.decode(s)?)
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([
        b.first().copied().unwrap_or(0),
        b.get(1).copied().unwrap_or(0),
    ])
}

fn le32(b: &[u8]) -> u32 {
    let mut a = [0u8; 4];
    for (i, x) in b.iter().take(4).enumerate() {
        a[i] = *x;
    }
    u32::from_le_bytes(a)
}
