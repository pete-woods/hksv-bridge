use std::time::Duration;

use googletest::prelude::*;
use serde_json::json;

use crate::support::accessories::{iid, service};
use crate::support::controller::Controller;
use crate::support::fake_camera::{FakeCamera, PASSWORD};
use crate::support::runner::Config;

const CODE: &str = "031-45-154";
const MOTION_SENSOR: &str = "85";
const MOTION_DETECTED: &str = "22";

#[gtest]
#[tokio::test]
async fn reports_motion_to_homekit() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "      motion_hold: 1\n")
        .start()
        .await;
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;
    let doc = session.get_json("/accessories").await.or_fail()?;
    let detected = iid(&doc, MOTION_SENSOR, MOTION_DETECTED).or_fail()?;
    let subscribed = session
        .put(json!([{"aid": 1, "iid": detected, "ev": true}]))
        .await
        .or_fail()?;
    assert_that!(subscribed.status, eq(204));
    camera.wait_for_subscriptions(1).await;

    camera.motion(true);
    let on = session
        .next_event(Duration::from_secs(10))
        .await
        .or_fail()?;
    expect_that!(on, eq(&json!([{"aid": 1, "iid": detected, "value": true}])));
    let read = session
        .get_json(&format!("/characteristics?id=1.{detected}"))
        .await
        .or_fail()?;
    expect_that!(read["characteristics"][0]["value"], eq(&json!(true)));

    camera.motion(false);
    let off = session
        .next_event(Duration::from_secs(10))
        .await
        .or_fail()?;
    expect_that!(
        off,
        eq(&json!([{"aid": 1, "iid": detected, "value": false}])),
        "motion clears after the hold time"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn has_no_motion_sensor_without_events() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "      events: none\n")
        .start()
        .await;
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;

    let doc = session.get_json("/accessories").await.or_fail()?;

    expect_that!(service(&doc, MOTION_SENSOR), none());
    expect_that!(
        camera.subscriptions(),
        eq(0),
        "no event subscription without events"
    );
    bridge.stop().await;
    Ok(())
}
