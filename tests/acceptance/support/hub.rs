//! What a home hub does to a camera's recording settings.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use super::accessories::iid;
use super::controller::{Session, tlv};

pub const RECORDING_MANAGEMENT: &str = "204";
pub const ACTIVE: &str = "B0";
pub const SELECTED: &str = "209";
pub const OPERATING_MODE: &str = "21A";
pub const CAMERA_ACTIVE: &str = "21B";
pub const RECORDING_AUDIO_ACTIVE: &str = "226";

/// Turns recording on, as a hub does: chooses a configuration, then sets Active.
pub async fn turn_on(
    session: &mut Session,
    doc: &Value,
    width: u16,
    height: u16,
) -> anyhow::Result<()> {
    let selected_iid = iid(doc, RECORDING_MANAGEMENT, SELECTED).ok_or(anyhow::anyhow!("no 209"))?;
    let active = iid(doc, RECORDING_MANAGEMENT, ACTIVE).ok_or(anyhow::anyhow!("no Active"))?;
    let resp = session
        .put(json!([
            {"aid": 1, "iid": selected_iid, "value": B64.encode(selected(width, height))},
            {"aid": 1, "iid": active, "value": 1},
        ]))
        .await?;
    if resp.status != 204 {
        anyhow::bail!("turning recording on: HTTP {}", resp.status);
    }
    Ok(())
}

/// Turns recording audio on or off, as the Home app's setting does.
pub async fn recording_audio(session: &mut Session, doc: &Value, on: bool) -> anyhow::Result<()> {
    let audio =
        iid(doc, RECORDING_MANAGEMENT, RECORDING_AUDIO_ACTIVE).ok_or(anyhow::anyhow!("no 226"))?;
    let resp = session
        .put(json!([{"aid": 1, "iid": audio, "value": u8::from(on)}]))
        .await?;
    anyhow::ensure!(
        resp.status == 204,
        "RecordingAudioActive write: HTTP {}",
        resp.status
    );
    Ok(())
}

/// Turns the camera on or off, as the Home app's switch does.
pub async fn camera_active(session: &mut Session, doc: &Value, on: bool) -> anyhow::Result<()> {
    let active = iid(doc, OPERATING_MODE, CAMERA_ACTIVE).ok_or(anyhow::anyhow!("no 21B"))?;
    let resp = session
        .put(json!([{"aid": 1, "iid": active, "value": u8::from(on)}]))
        .await?;
    anyhow::ensure!(
        resp.status == 204,
        "HomeKitCameraActive write: HTTP {}",
        resp.status
    );
    Ok(())
}

/// A Selected Camera Recording Configuration: H.264 High at level 4, `width`x`height` at 30fps,
/// 800 kbps, a keyframe every 4s; AAC-LC at 16 kHz.
pub fn selected(width: u16, height: u16) -> Vec<u8> {
    let fragment = tlv(&[(1, &4000u32.to_le_bytes())]);
    let container = tlv(&[(1, &[0]), (2, &fragment)]);
    let recording = tlv(&[
        (1, &4000u32.to_le_bytes()),
        (2, &1u64.to_le_bytes()),
        (3, &container),
    ]);
    let params = tlv(&[
        (1, &[2]),
        (2, &[2]),
        (3, &800u32.to_le_bytes()),
        (4, &4000u32.to_le_bytes()),
    ]);
    let attributes = tlv(&[
        (1, &width.to_le_bytes()),
        (2, &height.to_le_bytes()),
        (3, &[30]),
    ]);
    let video = tlv(&[(1, &[0]), (2, &params), (3, &attributes)]);
    let audio_params = tlv(&[(1, &[1]), (2, &[0]), (3, &[1]), (4, &32u32.to_le_bytes())]);
    let audio = tlv(&[(1, &[0]), (2, &audio_params)]);
    tlv(&[(1, &recording), (2, &video), (3, &audio)])
}
