//! The HomeKit accessory for a camera: its services and characteristics.

use std::sync::Arc;

use serde_json::Value;
use tokio::sync::watch;

use tokio_util::sync::CancellationToken;

use super::recording::{self, Settings};
use super::stream::{self, Size, Streaming};
use super::{Camera, Sources};
use crate::config::{self, Events};
use crate::hap::accessory::{Characteristic, Database, Format, Perms, Service, Status};
use crate::hap::types::{characteristic as ch, service as svc};
use crate::hds;

/// What recordings need from the accessory: the settings the hub last chose, and where its
/// data stream connections go.
pub struct Recording {
    pub settings: Settings,
    pub data_stream: Arc<hds::Server>,
    pub connections: tokio::sync::mpsc::Sender<hds::Connection>,
}

/// Builds the camera's accessory database. Information the camera reports over ONVIF is read
/// live, so it appears once discovery succeeds. Recording needs motion, which triggers it.
pub fn database(
    camera: &Camera,
    streaming: &Arc<Streaming>,
    recording: Option<Recording>,
) -> Arc<Database> {
    let name = camera.config.name.as_str();
    let sources = &camera.sources;
    let info = |pick: fn(&Sources) -> String, fallback: &'static str| {
        let sources = sources.clone();
        Characteristic::new("", Format::String, Perms::R).on_read(move |_| {
            let value = sources
                .borrow()
                .as_ref()
                .map(|s| pick(s))
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| fallback.to_string());
            async move { Ok::<Value, Status>(Value::String(value)) }
        })
    };
    let with_kind = |mut c: Characteristic, kind| {
        c.kind = kind;
        c
    };
    let native = Native {
        sources: sources.clone(),
        passthrough: camera.config.transcode != config::Transcode::Always,
    };
    let mut services = vec![
        Service::new(svc::ACCESSORY_INFORMATION)
            .with(
                Characteristic::new(ch::IDENTIFY, Format::Bool, Perms::W)
                    .on_write(|_, _| async { Ok(None) }),
            )
            .with(with_kind(
                info(|s| s.info.manufacturer.clone(), "hksv-bridge"),
                ch::MANUFACTURER,
            ))
            .with(with_kind(
                info(|s| s.info.model.clone(), "ONVIF camera"),
                ch::MODEL,
            ))
            .with(Characteristic::new(ch::NAME, Format::String, Perms::R).value(name))
            .with(with_kind(
                info(|s| s.info.serial.clone(), "unknown"),
                ch::SERIAL_NUMBER,
            ))
            .with(with_kind(
                info(|s| firmware(&s.info.firmware), env!("CARGO_PKG_VERSION")),
                ch::FIRMWARE_REVISION,
            )),
        Service::new(svc::PROTOCOL_INFORMATION)
            .with(Characteristic::new(ch::VERSION, Format::String, Perms::R).value("1.1.0")),
        stream_management(streaming, native.clone()),
        // HomeKit's IP camera profile requires a microphone alongside the stream service, even
        // for a camera that sends no audio; without one the Home app never streams.
        Service::new(svc::MICROPHONE)
            .with(Characteristic::new(ch::MUTE, Format::Bool, Perms::RWE).value(false)),
    ];
    if camera.config.events != Events::None {
        services.push(
            Service::new(svc::MOTION_SENSOR).tag("motion").with(
                Characteristic::new(ch::MOTION_DETECTED, Format::Bool, Perms::RE).value(false),
            ),
        );
        if let Some(r) = recording {
            services.extend(recording_services(r, native));
        }
    }
    Database::new(services)
}

/// HomeKit Secure Video: Camera Recording Management, linked to the data stream it records over
/// and the motion that triggers it; the data stream; and the camera's operating mode.
fn recording_services(r: Recording, native: Native) -> [Service; 3] {
    let s = &r.settings;
    let flag = |kind, v: u8| Characteristic::new(kind, Format::Uint8, Perms::RWE).value(v);
    let management = Service::new(svc::CAMERA_RECORDING_MANAGEMENT)
        .link("datastream")
        .link("motion")
        .with(flag(ch::ACTIVE, s.active))
        .with(
            Characteristic::new(
                ch::SUPPORTED_CAMERA_RECORDING_CONFIGURATION,
                Format::Tlv8,
                Perms::RE,
            )
            .value(recording::supported_camera()),
        )
        .with(
            Characteristic::new(
                ch::SUPPORTED_VIDEO_RECORDING_CONFIGURATION,
                Format::Tlv8,
                Perms::RE,
            )
            .on_read(move |_| {
                let v = recording::supported_video(native.size());
                async move { Ok(v) }
            }),
        )
        .with(
            Characteristic::new(
                ch::SUPPORTED_AUDIO_RECORDING_CONFIGURATION,
                Format::Tlv8,
                Perms::RE,
            )
            .value(recording::supported_audio()),
        )
        .with(
            Characteristic::new(
                ch::SELECTED_CAMERA_RECORDING_CONFIGURATION,
                Format::Tlv8,
                Perms::RWE,
            )
            .value(s.selected.clone()),
        )
        .with(flag(ch::RECORDING_AUDIO_ACTIVE, s.audio));
    let (server, connections) = (r.data_stream.clone(), r.connections.clone());
    let data_stream = Service::new(svc::DATA_STREAM_TRANSPORT_MANAGEMENT)
        .tag("datastream")
        .with(
            Characteristic::new(
                ch::SUPPORTED_DATA_STREAM_TRANSPORT_CONFIGURATION,
                Format::Tlv8,
                Perms::R,
            )
            .value(hds::supported_configuration()),
        )
        .with(
            Characteristic::new(ch::SETUP_DATA_STREAM_TRANSPORT, Format::Tlv8, Perms::RWR)
                .value("")
                .on_write(move |v, ctx| {
                    let answer = server.setup(&v, &ctx, &connections);
                    async move { answer }
                }),
        )
        .with(Characteristic::new(ch::VERSION, Format::String, Perms::R).value("1.0"));
    let mode = Service::new(svc::CAMERA_OPERATING_MODE)
        .with(flag(ch::EVENT_SNAPSHOTS_ACTIVE, s.event_snapshots))
        .with(flag(ch::HOMEKIT_CAMERA_ACTIVE, s.camera_active))
        .with(flag(ch::PERIODIC_SNAPSHOTS_ACTIVE, s.periodic_snapshots));
    [management, data_stream, mode]
}

/// Camera RTP Stream Management: live view.
fn stream_management(streaming: &Arc<Streaming>, native: Native) -> Service {
    let (status, setup, setup_write, selected, select) = (
        streaming.clone(),
        streaming.clone(),
        streaming.clone(),
        streaming.clone(),
        streaming.clone(),
    );
    Service::new(svc::CAMERA_RTP_STREAM_MANAGEMENT)
        .tag("stream")
        .with(
            Characteristic::new(
                ch::SUPPORTED_VIDEO_STREAM_CONFIGURATION,
                Format::Tlv8,
                Perms::R,
            )
            .on_read(move |_| {
                let v = stream::supported_video(native.size());
                async move { Ok(v) }
            }),
        )
        .with(
            Characteristic::new(
                ch::SUPPORTED_AUDIO_STREAM_CONFIGURATION,
                Format::Tlv8,
                Perms::R,
            )
            .value(stream::supported_audio()),
        )
        .with(
            Characteristic::new(ch::SUPPORTED_RTP_CONFIGURATION, Format::Tlv8, Perms::R)
                .value(stream::supported_rtp()),
        )
        .with(
            Characteristic::new(
                ch::SELECTED_RTP_STREAM_CONFIGURATION,
                Format::Tlv8,
                Perms::RW,
            )
            .on_read(move |_| {
                let v = selected.selected();
                async move { Ok(v) }
            })
            .on_write(move |v, _| {
                let select = select.clone();
                async move { select.select(v).await }
            }),
        )
        .with(
            Characteristic::new(ch::SETUP_ENDPOINTS, Format::Tlv8, Perms::RW)
                .on_read(move |ctx| {
                    let v = setup.setup_response(&ctx);
                    async move { Ok(v) }
                })
                .on_write(move |v, ctx| {
                    let setup = setup_write.clone();
                    async move { setup.setup_endpoints(v, ctx).await }
                }),
        )
        .with(
            Characteristic::new(ch::STREAMING_STATUS, Format::Tlv8, Perms::RE).on_read(move |_| {
                let v = status.status();
                async move { Ok(v) }
            }),
        )
        .with(Characteristic::new(ch::ACTIVE, Format::Uint8, Perms::RWE).value(1))
}

/// Keeps `MotionDetected` in step with the camera's motion, until `shutdown`.
pub async fn forward_motion(
    db: Arc<Database>,
    mut motion: watch::Receiver<bool>,
    shutdown: CancellationToken,
) {
    let Some(detected) = db.handle(svc::MOTION_SENSOR, ch::MOTION_DETECTED) else {
        return;
    };
    loop {
        detected.set(*motion.borrow_and_update());
        tokio::select! {
            () = shutdown.cancelled() => return,
            r = motion.changed() => if r.is_err() { return },
        }
    }
}

/// HAP wants a firmware revision of the form `x[.y[.z]]`: `V5.5.82 build 190909` → `5.5.82`.
/// The camera's own size, offered to HomeKit when its video is passed through, once discovery
/// has found it. Home reads what is offered when the camera is added.
#[derive(Clone)]
struct Native {
    sources: watch::Receiver<Option<Arc<Sources>>>,
    passthrough: bool,
}

impl Native {
    fn size(&self) -> Option<Size> {
        if !self.passthrough {
            return None;
        }
        let sources = self.sources.borrow();
        let main = &sources.as_ref()?.main;
        let h264 = main.codec.is_empty() || main.codec.eq_ignore_ascii_case("h264");
        (h264 && main.width > 0 && main.height > 0).then(|| Size {
            width: u16::try_from(main.width).unwrap_or(u16::MAX),
            height: u16::try_from(main.height).unwrap_or(u16::MAX),
            fps: main.fps.map_or(30, |f| u8::try_from(f).unwrap_or(30)),
        })
    }
}

fn firmware(reported: &str) -> String {
    let start = reported
        .find(|c: char| c.is_ascii_digit())
        .unwrap_or(reported.len());
    let version: String = reported[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let parts: Vec<&str> = version
        .split('.')
        .filter(|p| !p.is_empty())
        .take(3)
        .collect();
    parts.join(".")
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn reduces_firmware_to_a_version() {
        expect_that!(firmware("V5.5.82 build 190909"), eq("5.5.82"));
        expect_that!(firmware("2.800.0000000.24.R"), eq("2.800.0000000"));
        expect_that!(firmware("unknown"), eq(""));
    }
}
