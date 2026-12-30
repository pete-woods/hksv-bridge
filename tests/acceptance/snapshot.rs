use googletest::prelude::*;

use crate::support::controller::Controller;
use crate::support::fake_camera::{FakeCamera, PASSWORD, SNAPSHOT};
use crate::support::fake_dvrip::FakeDvrip;
use crate::support::hub;
use crate::support::runner::Config;

const CODE: &str = "031-45-154";
const REQUEST: &[u8] = br#"{"aid":1,"resource-type":"image","image-width":640,"image-height":360}"#;

#[gtest]
#[tokio::test]
async fn serves_the_camera_snapshot() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    bridge.wait_for_log("discovered streams").await;
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;

    let first = session
        .request("POST", "/resource", "application/hap+json", REQUEST)
        .await
        .or_fail()?;
    expect_that!(first.status, eq(200));
    expect_that!(first.content_type, eq("image/jpeg"));
    expect_that!(first.body, eq(SNAPSHOT));

    let second = session
        .request("POST", "/resource", "application/hap+json", REQUEST)
        .await
        .or_fail()?;
    expect_that!(second.body, eq(SNAPSHOT));
    expect_that!(
        camera.calls("snapshot"),
        eq(1),
        "a snapshot asked for again straight away comes from the cache"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn takes_a_snapshot_from_the_video_without_a_snapshot_url() -> Result<()> {
    let camera = FakeCamera::start().await;
    let extra = format!(
        "      onvif: false\n      streams:\n        main: {}\n        sub: {}\n",
        camera.url("/main.ts"),
        camera.url("/sub.ts")
    );
    let bridge = Config::for_camera(&camera, PASSWORD, &extra).start().await;
    bridge.wait_for_log("discovered streams").await;
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;

    let resp = session
        .request("POST", "/resource", "application/hap+json", REQUEST)
        .await
        .or_fail()?;
    expect_that!(resp.status, eq(200));
    expect_that!(resp.content_type, eq("image/jpeg"));
    expect_that!(
        resp.body,
        predicate(|b: &Vec<u8>| b.starts_with(&[0xff, 0xd8]))
            .with_description("is a JPEG", "is not a JPEG")
    );
    expect_that!(camera.calls("sub.ts"), eq(1), "taken from the sub stream");
    expect_that!(camera.calls("snapshot"), eq(0));
    expect_that!(bridge.logs().all(), not(contains_substring(PASSWORD)));
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn takes_a_snapshot_from_the_prebuffer_while_recording_is_on() -> Result<()> {
    let camera = FakeCamera::start().await;
    let dvrip = FakeDvrip::start().await;
    let extra = format!(
        "      onvif: false\n      events: dvrip\n      dvrip_port: {}\n      streams:\n        main: {}\n        sub: {}\n",
        dvrip.port(),
        camera.url("/main.ts"),
        camera.url("/sub.ts")
    );
    let bridge = Config::for_camera(&camera, PASSWORD, &extra).start().await;
    bridge.wait_for_log("discovered streams").await;
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;
    let doc = session.get_json("/accessories").await.or_fail()?;
    hub::turn_on(&mut session, &doc, 1280, 720)
        .await
        .or_fail()?;
    bridge.wait_for_log("prebuffer full").await;

    let resp = session
        .request("POST", "/resource", "application/hap+json", REQUEST)
        .await
        .or_fail()?;
    expect_that!(resp.status, eq(200));
    expect_that!(
        resp.body,
        predicate(|b: &Vec<u8>| b.starts_with(&[0xff, 0xd8]))
            .with_description("is a JPEG", "is not a JPEG")
    );
    expect_that!(camera.calls("sub.ts"), eq(0), "no stream opened for it");
    expect_that!(camera.calls("main.ts"), eq(1), "only the prebuffer's");
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn refuses_a_snapshot_before_pair_verify() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let mut plain = crate::support::controller::Plain::connect(bridge.hap_addr().await)
        .await
        .or_fail()?;
    let resp = plain
        .request("POST", "/resource", "application/hap+json", REQUEST)
        .await
        .or_fail()?;
    expect_that!(resp.status, eq(470));
    expect_that!(camera.calls("snapshot"), eq(0));
    bridge.stop().await;
    Ok(())
}
