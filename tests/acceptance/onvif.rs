use googletest::prelude::*;

use crate::support::fake_camera::{FakeCamera, PASSWORD};
use crate::support::runner::Config;

#[gtest]
#[tokio::test]
async fn discovers_streams_over_onvif() {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;

    let line = bridge.wait_for_log("discovered streams").await;

    expect_that!(
        line,
        contains_substring(format!("main={}", camera.url("/main.ts")))
    );
    expect_that!(line, contains_substring("main_size=1280x720"));
    expect_that!(
        line,
        contains_substring(format!("sub={}", camera.url("/sub.ts")))
    );
    expect_that!(
        line,
        contains_substring(format!("snapshot={}", camera.url("/snapshot.jpg")))
    );
    expect_that!(line, contains_substring("model=DS-2CD2342WD-I"));
    expect_that!(camera.refused(), eq(0));
    expect_that!(camera.calls("GetServices"), eq(1));
    expect_that!(camera.calls("Media2 GetProfiles"), eq(1), "Media2 first");
    expect_that!(camera.calls("Media2 GetStreamUri"), eq(2), "main and sub");
    expect_that!(camera.calls("Media2 GetSnapshotUri"), eq(1));
    expect_that!(camera.calls("GetProfiles"), eq(0), "no need for Media");
    bridge.stop().await;
}

#[gtest]
#[tokio::test]
async fn discovers_streams_over_media_without_media2() {
    let camera = FakeCamera::start_without_media2().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;

    let line = bridge.wait_for_log("discovered streams").await;

    expect_that!(
        line,
        contains_substring(format!("main={}", camera.url("/main.ts")))
    );
    expect_that!(
        line,
        contains_substring(format!("snapshot={}", camera.url("/snapshot.jpg")))
    );
    expect_that!(camera.calls("GetProfiles"), eq(1));
    expect_that!(camera.calls("GetStreamUri"), eq(2));
    expect_that!(camera.calls("Media2 GetProfiles"), eq(0), "not offered");
    bridge.stop().await;
}

#[gtest]
#[tokio::test]
async fn follows_motion_events() {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "      motion_hold: 1\n")
        .start()
        .await;
    camera.wait_for_subscriptions(1).await;

    camera.motion(true);
    bridge.wait_for_log("motion detected").await;
    camera.motion(false);
    bridge.wait_for_log("motion cleared").await;

    bridge.stop().await;
    expect_that!(
        camera.subscriptions(),
        eq(0),
        "stopping must end the subscription"
    );
}

#[gtest]
#[tokio::test]
async fn reports_a_refused_login_without_leaking_it() {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, "wrong-password", "")
        .start()
        .await;

    bridge.wait_for_log("camera refused the login").await;

    expect_that!(camera.refused(), gt(0));
    expect_that!(
        bridge.logs().all(),
        not(contains_substring("wrong-password"))
    );
    bridge.stop().await;
}
