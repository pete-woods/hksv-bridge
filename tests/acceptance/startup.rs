use googletest::prelude::*;

use crate::support::runner::{Config, free_port};

const PASSWORD: &str = "pa55-w0rd!";

fn camera_config() -> String {
    format!(
        "homekit:\n  setup_code: 031-45-154\n  mdns: false\n  base_port: {port}\n  stream_address: 127.0.0.1:0\ncameras:\n  - front:\n      address: 127.0.0.1:1\n      username: admin\n      password: \"{PASSWORD}\"\n",
        port = free_port()
    )
}

#[gtest]
#[tokio::test]
async fn starts_and_stops_cleanly() {
    let bridge = Config::new(&camera_config()).start().await;

    let line = bridge.wait_for_log("camera configured").await;
    expect_that!(line, contains_substring("name=Front"));
    bridge.wait_for_log("ready").await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(bridge.state_dir()).map(|m| m.permissions().mode() & 0o777);
        expect_that!(mode, ok(eq(0o700)), "state directory must be private");
    }

    let logs = bridge.logs().clone();
    let status = bridge.stop().await;

    expect_true!(status.success(), "exit status {status:?}");
    expect_that!(logs.all(), not(contains_substring(PASSWORD)));
}

#[gtest]
#[tokio::test]
async fn refuses_a_bad_config() {
    let bridge = Config::new("cameras:\n  - front:\n      address: h\n")
        .start()
        .await;

    let logs = bridge.logs().clone();
    let status = bridge.exit().await;

    expect_false!(status.success());
    expect_that!(logs.all(), contains_substring("username"));
}
