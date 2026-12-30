//! Advertises accessories as `_hap._tcp` services over mDNS, and keeps their pairing flag
//! (`sf`) current.

use std::sync::Arc;

use base64::Engine;
use mdns_sd::{ServiceDaemon, ServiceInfo};
use sha2::{Digest, Sha512};
use tokio_util::sync::CancellationToken;

use super::server::Accessory;

const SERVICE: &str = "_hap._tcp.local.";

/// HAP accessory categories.
pub const CATEGORY_CAMERA: u8 = 17;

/// Advertises `accessory` on `port` until `shutdown`, re-announcing whenever it is paired or
/// unpaired.
pub async fn advertise(
    daemon: ServiceDaemon,
    accessory: Arc<Accessory>,
    port: u16,
    setup_id: String,
    shutdown: CancellationToken,
) {
    let mut paired = accessory.paired.subscribe();
    let mut registered: Option<String> = None;
    loop {
        let is_paired = *paired.borrow_and_update();
        if let Some(name) = registered.take() {
            let _ = daemon.unregister(&name);
        }
        match service(&accessory, port, &setup_id, is_paired) {
            Ok(info) => {
                let name = info.get_fullname().to_string();
                match daemon.register(info) {
                    Ok(()) => {
                        tracing::info!(accessory = %accessory.id, port, paired = is_paired, "advertising over mDNS");
                        registered = Some(name);
                    }
                    Err(e) => {
                        tracing::warn!(accessory = %accessory.id, error = %e, "mDNS registration failed")
                    }
                }
            }
            Err(e) => tracing::warn!(accessory = %accessory.id, error = %e, "mDNS service invalid"),
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            r = paired.changed() => if r.is_err() { break },
        }
    }
    if let Some(name) = registered {
        let _ = daemon.unregister(&name);
    }
}

fn service(
    accessory: &Accessory,
    port: u16,
    setup_id: &str,
    paired: bool,
) -> Result<ServiceInfo, mdns_sd::Error> {
    let (device_id, config_number) = {
        let store = accessory.identity.store();
        (store.device_id().to_string(), store.config_number())
    };
    let host = format!("{}.local.", device_id.replace(':', ""));
    let config = config_number.to_string();
    let category = CATEGORY_CAMERA.to_string();
    let hash = setup_hash(setup_id, &device_id);
    let txt = [
        ("c#", config.as_str()),
        ("ff", "0"),
        ("id", device_id.as_str()),
        ("md", accessory.name.as_str()),
        ("pv", "1.1"),
        ("s#", "1"),
        ("sf", if paired { "0" } else { "1" }),
        ("ci", category.as_str()),
        ("sh", hash.as_str()),
    ];
    Ok(ServiceInfo::new(SERVICE, &accessory.name, &host, "", port, &txt[..])?.enable_addr_auto())
}

/// The `sh` TXT record: the first four bytes of SHA-512(setup ID + device ID), base64. It lets
/// a controller that scanned a setup code find the accessory.
pub fn setup_hash(setup_id: &str, device_id: &str) -> String {
    let digest = Sha512::digest(format!("{setup_id}{device_id}").as_bytes());
    base64::engine::general_purpose::STANDARD.encode(&digest[..4])
}

/// The `X-HM://` setup URI that a setup QR code encodes.
pub fn setup_uri(code: &str, setup_id: &str, category: u8) -> String {
    let digits: u64 = code
        .chars()
        .filter(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap_or(0);
    // Version 0, reserved 0, category, flags (IP = 2), the 27-bit setup code.
    let flags: u64 = 2;
    let payload = (u64::from(category) << 31) | (flags << 27) | digits;
    let mut s = to_base36(payload);
    while s.len() < 9 {
        s.insert(0, '0');
    }
    format!("X-HM://{s}{setup_id}")
}

fn to_base36(mut n: u64) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut out = Vec::new();
    loop {
        out.push(DIGITS[(n % 36) as usize]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn encodes_setup_uris() {
        // As HAP-NodeJS encodes the same code, setup ID and category (a camera).
        expect_that!(
            setup_uri("031-45-154", "1QJ8", CATEGORY_CAMERA),
            eq("X-HM://00GW95DQA1QJ8")
        );
    }
}
