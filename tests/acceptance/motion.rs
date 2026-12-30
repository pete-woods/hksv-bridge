use std::time::Duration;

use googletest::prelude::*;
use serde_json::json;

use crate::support::accessories::{iid, service};
use crate::support::controller::Controller;
use crate::support::fake_camera::{FakeCamera, PASSWORD};
use crate::support::fake_dvrip::FakeDvrip;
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
async fn reports_only_the_motion_topics_asked_for() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(
        &camera,
        PASSWORD,
        "      motion_hold: 1\n      motion_topics: [PeopleDetect, Crossed]\n",
    )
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
    expect_that!(
        session.next_event(Duration::from_secs(3)).await,
        err(anything()),
        "plain motion is not among the topics"
    );

    camera.event("RuleEngine/MyRuleDetector/PeopleDetect", "State", true);
    let on = session
        .next_event(Duration::from_secs(10))
        .await
        .or_fail()?;
    expect_that!(on, eq(&json!([{"aid": 1, "iid": detected, "value": true}])));
    camera.event("RuleEngine/MyRuleDetector/PeopleDetect", "State", false);
    let off = session
        .next_event(Duration::from_secs(10))
        .await
        .or_fail()?;
    expect_that!(
        off,
        eq(&json!([{"aid": 1, "iid": detected, "value": false}]))
    );

    camera.event("RuleEngine/LineDetector/Crossed", "ObjectId", 7);
    let crossed = session
        .next_event(Duration::from_secs(10))
        .await
        .or_fail()?;
    expect_that!(
        crossed,
        eq(&json!([{"aid": 1, "iid": detected, "value": true}])),
        "a line crossed is a moment of motion"
    );
    let over = session
        .next_event(Duration::from_secs(10))
        .await
        .or_fail()?;
    expect_that!(
        over,
        eq(&json!([{"aid": 1, "iid": detected, "value": false}])),
        "which ends after the hold time"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn reports_dvrip_alarms_as_motion() -> Result<()> {
    let camera = FakeCamera::start().await;
    let dvrip = FakeDvrip::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, &dvrip_camera(&camera, &dvrip))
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
    assert_that!(
        dvrip.wait_for_subscribers(1).await,
        eq(true),
        "the bridge asks for alarms"
    );

    dvrip.alarm("VideoBlind", true);
    dvrip.motion(true);
    let on = session
        .next_event(Duration::from_secs(10))
        .await
        .or_fail()?;
    expect_that!(
        on,
        eq(&json!([{"aid": 1, "iid": detected, "value": true}])),
        "the first event is the motion, not the covered lens"
    );

    dvrip.motion(false);
    let off = session
        .next_event(Duration::from_secs(10))
        .await
        .or_fail()?;
    expect_that!(
        off,
        eq(&json!([{"aid": 1, "iid": detected, "value": false}])),
        "motion clears after the hold time"
    );
    expect_that!(
        dvrip.keepalives(),
        ge(1),
        "keepalives at the interval the camera asked for"
    );
    expect_that!(camera.calls("GetProfiles"), eq(0), "no ONVIF");
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn reports_a_refused_dvrip_login_without_leaking_it() {
    let camera = FakeCamera::start().await;
    let dvrip = FakeDvrip::start().await;
    let bridge = Config::for_camera(&camera, "not-the-pa55word", &dvrip_camera(&camera, &dvrip))
        .start()
        .await;

    bridge.wait_for_log("camera refused the DVRIP login").await;

    expect_true!(dvrip.wait_for_refusal().await);
    expect_that!(
        bridge.logs().all(),
        not(contains_substring("not-the-pa55word"))
    );
    bridge.stop().await;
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

/// The config of a Xiongmai-style camera: streams by URL, no ONVIF, motion over DVRIP.
fn dvrip_camera(camera: &FakeCamera, dvrip: &FakeDvrip) -> String {
    format!(
        "      onvif: false\n      events: dvrip\n      dvrip_port: {}\n      motion_hold: 1\n      streams:\n        main: {}\n        sub: {}\n",
        dvrip.port(),
        camera.url("/main.ts"),
        camera.url("/sub.ts")
    )
}
