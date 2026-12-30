use googletest::prelude::*;

use crate::support::controller::Controller;
use crate::support::fake_camera::{FakeCamera, PASSWORD, SNAPSHOT};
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
