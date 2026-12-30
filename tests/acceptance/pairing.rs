use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use googletest::prelude::*;
use serde_json::json;

use crate::support::accessories::{service, value};
use crate::support::controller::{self, Controller, Plain, Refused};
use crate::support::fake_camera::{FakeCamera, PASSWORD};
use crate::support::runner::Config;

const CODE: &str = "031-45-154";

#[gtest]
#[tokio::test]
async fn pairs_and_describes_the_camera() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let addr = bridge.hap_addr().await;
    bridge.wait_for_log("discovered streams").await;
    let controller = Controller::new("controller-1");

    let paired = controller.pair(addr, CODE).await.or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;
    let doc = session.get_json("/accessories").await.or_fail()?;

    let info = service(&doc, "3E").or_fail()?;
    expect_that!(value(info, "23"), some(eq(&json!("Front"))));
    expect_that!(value(info, "20"), some(eq(&json!("HIKVISION"))));
    expect_that!(value(info, "21"), some(eq(&json!("DS-2CD2342WD-I"))));
    expect_that!(value(info, "30"), some(eq(&json!("FAKE0001"))));
    expect_that!(value(info, "52"), some(eq(&json!("5.5.82"))));
    let protocol = service(&doc, "A2").or_fail()?;
    expect_that!(value(protocol, "37"), some(eq(&json!("1.1.0"))));
    expect_that!(bridge.logs().all(), contains_substring("paired"));
    bridge.stop().await;
    Ok(())
}

/// Home hubs read characteristics with `type`, `perms` and `meta`, and expect them answered.
#[gtest]
#[tokio::test]
async fn reads_characteristics_with_their_descriptions() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;
    let doc = session.get_json("/accessories").await.or_fail()?;
    let name = crate::support::accessories::iid(&doc, "3E", "23").or_fail()?;

    let read = session
        .get_json(&format!(
            "/characteristics?id=1.{name}&meta=1&perms=1&type=1&ev=1"
        ))
        .await
        .or_fail()?;
    let item = &read["characteristics"][0];
    expect_that!(item["value"], eq(&json!("Front")));
    expect_that!(item["type"], eq(&json!("23")));
    expect_that!(item["perms"], eq(&json!(["pr"])));
    expect_that!(item["format"], eq(&json!("string")));
    expect_that!(item["ev"], eq(&json!(false)));
    bridge.stop().await;
    Ok(())
}

/// Apple devices try the IPv6 addresses mDNS advertises before IPv4.
#[gtest]
#[tokio::test]
async fn pairs_over_ipv6() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let port = bridge.hap_addr().await.port();
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(SocketAddr::from((Ipv6Addr::LOCALHOST, port)), CODE)
        .await
        .or_fail()?;
    let mut session = controller.connect(&paired).await.or_fail()?;
    let doc = session.get_json("/accessories").await.or_fail()?;
    expect_that!(doc["accessories"][0]["aid"], eq(&serde_json::json!(1)));
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn refuses_a_wrong_setup_code() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let addr = bridge.hap_addr().await;
    let controller = Controller::new("controller-1");

    let wrong = controller.pair(addr, "031-45-155").await;
    let refused = wrong
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<Refused>());
    expect_that!(
        refused.map(|r| (r.state, r.code)),
        some(eq((4, controller::error::AUTHENTICATION)))
    );

    expect_that!(
        controller.pair(addr, CODE).await,
        ok(anything()),
        "the right code still works"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn refuses_requests_before_pair_verify() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let mut plain = Plain::connect(bridge.hap_addr().await).await.or_fail()?;

    let resp = plain
        .request("GET", "/accessories", "application/hap+json", b"")
        .await
        .or_fail()?;

    expect_that!(resp.status, eq(470));
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn keeps_pairings_across_restarts() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let controller = Controller::new("controller-1");
    let paired = controller
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;

    let bridge = bridge.restart().await;
    let addr = bridge.hap_addr().await;

    let mut session = controller.connect(&paired).await.or_fail()?;
    expect_that!(session.get_json("/accessories").await, ok(anything()));
    let again = Controller::new("controller-2").pair(addr, CODE).await;
    let refused = again
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<Refused>());
    expect_that!(
        refused.map(|r| r.code),
        some(eq(controller::error::UNAVAILABLE)),
        "a paired accessory refuses another pair-setup"
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn refuses_an_unknown_controller() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let paired = Controller::new("owner")
        .pair(bridge.hap_addr().await, CODE)
        .await
        .or_fail()?;

    let stranger = Controller::new("stranger").connect(&paired).await;

    let refused = stranger
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<Refused>());
    expect_that!(
        refused.map(|r| (r.state, r.code)),
        some(eq((4, controller::error::AUTHENTICATION)))
    );
    bridge.stop().await;
    Ok(())
}

#[gtest]
#[tokio::test]
async fn manages_pairings() -> Result<()> {
    let camera = FakeCamera::start().await;
    let bridge = Config::for_camera(&camera, PASSWORD, "").start().await;
    let owner = Controller::new("owner");
    let guest = Controller::new("guest");
    let paired = owner.pair(bridge.hap_addr().await, CODE).await.or_fail()?;
    let mut admin = owner.connect(&paired).await.or_fail()?;

    // Add the guest, without admin rights.
    let added = admin
        .pairings(&[
            (6, &[1]),
            (0, &[3]),
            (1, guest.id.as_bytes()),
            (3, &guest.public_key()),
            (11, &[0]),
        ])
        .await
        .or_fail()?;
    expect_that!(
        controller::get(&added, 7),
        none(),
        "add pairing must succeed"
    );

    let listed = admin.pairings(&[(6, &[1]), (0, &[5])]).await.or_fail()?;
    let ids: Vec<String> = listed
        .iter()
        .filter(|(k, _)| *k == 1)
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        .collect();
    expect_that!(ids, unordered_elements_are![eq("owner"), eq("guest")]);

    let mut guest_session = guest.connect(&paired).await.or_fail()?;
    let refused = guest_session
        .pairings(&[(6, &[1]), (0, &[5])])
        .await
        .or_fail()?;
    expect_that!(
        controller::get(&refused, 7),
        some(eq(&vec![controller::error::AUTHENTICATION])),
        "guests cannot list pairings"
    );

    // Removing the guest closes its session.
    admin
        .pairings(&[(6, &[1]), (0, &[4]), (1, guest.id.as_bytes())])
        .await
        .or_fail()?;
    expect_true!(
        guest_session.closed(Duration::from_secs(5)).await,
        "the removed guest's session must close"
    );
    expect_that!(
        admin.get_json("/accessories").await,
        ok(anything()),
        "the admin's session stays open"
    );
    bridge.stop().await;
    Ok(())
}
