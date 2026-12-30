//! Finding things in an `/accessories` document.

use serde_json::Value;

/// The first service of `kind`.
pub fn service<'a>(doc: &'a Value, kind: &str) -> Option<&'a Value> {
    doc["accessories"][0]["services"]
        .as_array()?
        .iter()
        .find(|s| s["type"] == kind)
}

/// The characteristic of `kind` in `service`.
pub fn characteristic<'a>(service: &'a Value, kind: &str) -> Option<&'a Value> {
    service["characteristics"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == kind)
}

/// The value of the characteristic of `kind` in `service`.
pub fn value<'a>(service: &'a Value, kind: &str) -> Option<&'a Value> {
    characteristic(service, kind).and_then(|c| c.get("value"))
}

/// The iid of characteristic `kind` in the first service of `service_kind`.
pub fn iid(doc: &Value, service_kind: &str, kind: &str) -> Option<u64> {
    characteristic(service(doc, service_kind)?, kind)?["iid"].as_u64()
}
