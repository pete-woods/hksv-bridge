//! An ONVIF client: the device, media and event services, as much of them as the bridge needs.
//!
//! Requests carry a WS-Security `UsernameToken` with a password digest, timestamped by the
//! camera's clock (measured once on connect), since cameras reject tokens that look stale.

pub mod events;

use std::sync::atomic::{AtomicI64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::Method;
use sha1::{Digest, Sha1};

use crate::client::http;
use crate::config::Secret;
use crate::xml::{self, Element};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Http(#[from] http::Error),
    #[error("{url}: {source}")]
    Xml { url: String, source: xml::Error },
    #[error("{url}: SOAP fault {code}: {reason}")]
    Fault {
        url: String,
        code: String,
        reason: String,
    },
    #[error("{url}: response has no {what}")]
    Missing { url: String, what: &'static str },
}

impl Error {
    /// Whether the camera refused the login.
    pub fn is_unauthorized(&self) -> bool {
        match self {
            Error::Fault { code, .. } => code.contains("NotAuthorized"),
            Error::Http(http::Error::Status { status, .. }) => {
                *status == reqwest::StatusCode::UNAUTHORIZED
            }
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A connection to one camera's ONVIF services.
pub struct Client {
    http: reqwest::Client,
    login: http::Login,
    device_url: String,
    media_url: String,
    events_url: String,
    /// The camera's clock minus ours, in seconds.
    clock_offset: AtomicI64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeviceInfo {
    pub manufacturer: String,
    pub model: String,
    pub firmware: String,
    pub serial: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub token: String,
    pub name: String,
    pub video: Option<Video>,
    pub audio: Option<Audio>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Video {
    /// `H264`, `H265`, `JPEG`, ...
    pub encoding: String,
    pub width: u32,
    pub height: u32,
    pub fps: Option<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Audio {
    /// `AAC`, `G711`, ...
    pub encoding: String,
    pub sample_rate: Option<u32>,
}

impl Client {
    /// Connects to the device service at `device_url`: measures the camera's clock and finds its
    /// media and event services.
    pub async fn connect(
        http: reqwest::Client,
        device_url: &str,
        username: &str,
        password: &Secret,
    ) -> Result<Self> {
        let mut client = Self {
            http,
            login: http::Login {
                username: username.to_string(),
                password: password.clone(),
            },
            device_url: device_url.to_string(),
            media_url: sibling(device_url, "Media"),
            events_url: sibling(device_url, "Events"),
            clock_offset: AtomicI64::new(0),
        };
        if let Ok(offset) = client.measure_clock().await {
            client.clock_offset.store(offset, Ordering::Relaxed);
        }
        client.find_services().await?;
        Ok(client)
    }

    pub async fn device_info(&self) -> Result<DeviceInfo> {
        let resp = self
            .call(
                &self.device_url,
                "<GetDeviceInformation xmlns=\"http://www.onvif.org/ver10/device/wsdl\"/>",
            )
            .await?;
        let text = |n| resp.text_of(n).unwrap_or_default().to_string();
        Ok(DeviceInfo {
            manufacturer: text("Manufacturer"),
            model: text("Model"),
            firmware: text("FirmwareVersion"),
            serial: text("SerialNumber"),
        })
    }

    pub async fn profiles(&self) -> Result<Vec<Profile>> {
        let resp = self
            .call(
                &self.media_url,
                "<GetProfiles xmlns=\"http://www.onvif.org/ver10/media/wsdl\"/>",
            )
            .await?;
        Ok(resp.find_all("Profiles").into_iter().map(profile).collect())
    }

    /// The RTSP URI of a profile's stream, over RTP/RTSP/TCP.
    pub async fn stream_uri(&self, profile: &str) -> Result<String> {
        let body = format!(
            "<GetStreamUri xmlns=\"http://www.onvif.org/ver10/media/wsdl\"><StreamSetup><Stream xmlns=\"http://www.onvif.org/ver10/schema\">RTP-Unicast</Stream><Transport xmlns=\"http://www.onvif.org/ver10/schema\"><Protocol>RTSP</Protocol></Transport></StreamSetup><ProfileToken>{}</ProfileToken></GetStreamUri>",
            xml::escape(profile)
        );
        let resp = self.call(&self.media_url, &body).await?;
        uri(&resp, &self.media_url)
    }

    pub async fn snapshot_uri(&self, profile: &str) -> Result<String> {
        let body = format!(
            "<GetSnapshotUri xmlns=\"http://www.onvif.org/ver10/media/wsdl\"><ProfileToken>{}</ProfileToken></GetSnapshotUri>",
            xml::escape(profile)
        );
        let resp = self.call(&self.media_url, &body).await?;
        uri(&resp, &self.media_url)
    }

    pub fn events_url(&self) -> &str {
        &self.events_url
    }

    pub fn login(&self) -> &http::Login {
        &self.login
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// Sends a SOAP request with a WS-Security header and returns the response's `Body`.
    pub(crate) async fn call(&self, url: &str, body: &str) -> Result<Element> {
        let envelope = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Header>{}</s:Header><s:Body>{body}</s:Body></s:Envelope>",
            self.security_header()
        );
        self.post(url, envelope).await
    }

    async fn post(&self, url: &str, envelope: String) -> Result<Element> {
        let resp = http::send(
            &self.http,
            Method::POST,
            url,
            Some(&self.login),
            Some("application/soap+xml; charset=utf-8"),
            Some(envelope.into_bytes()),
        )
        .await?;
        let status = resp.status();
        let text = resp.text().await.map_err(http::Error::from)?;
        // SOAP faults come with HTTP 400 or 500, and their body says why.
        let doc = match Element::parse(&text) {
            Ok(doc) => doc,
            Err(_) if !status.is_success() => {
                return Err(http::Error::Status {
                    url: crate::redact::url(url),
                    status,
                }
                .into());
            }
            Err(source) => {
                return Err(Error::Xml {
                    url: crate::redact::url(url),
                    source,
                });
            }
        };
        if let Some(fault) = doc.find("Fault") {
            return Err(fault_error(url, fault));
        }
        if !status.is_success() {
            return Err(http::Error::Status {
                url: crate::redact::url(url),
                status,
            }
            .into());
        }
        doc.find("Body").cloned().ok_or(Error::Missing {
            url: crate::redact::url(url),
            what: "Body",
        })
    }

    fn security_header(&self) -> String {
        let nonce = crate::random::bytes::<16>();
        let created = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(
                self.clock_offset.load(Ordering::Relaxed),
            ))
            .unwrap_or_else(|_| jiff::Timestamp::now())
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let mut sha = Sha1::new();
        sha.update(nonce);
        sha.update(created.as_bytes());
        sha.update(self.login.password.expose().as_bytes());
        let digest = B64.encode(sha.finalize());
        format!(
            "<Security s:mustUnderstand=\"1\" xmlns=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\"><UsernameToken><Username>{}</Username><Password Type=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">{digest}</Password><Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">{}</Nonce><Created xmlns=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\">{created}</Created></UsernameToken></Security>",
            xml::escape(&self.login.username),
            B64.encode(nonce),
        )
    }

    /// `GetSystemDateAndTime`, which needs no login: the camera's clock minus ours.
    async fn measure_clock(&self) -> Result<i64> {
        let envelope = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><GetSystemDateAndTime xmlns=\"http://www.onvif.org/ver10/device/wsdl\"/></s:Body></s:Envelope>";
        let resp = self.post(&self.device_url, envelope.to_string()).await?;
        let utc = resp.find("UTCDateTime").ok_or(Error::Missing {
            url: crate::redact::url(&self.device_url),
            what: "UTCDateTime",
        })?;
        let n = |path: &[&str]| -> i64 {
            utc.path(path)
                .and_then(|e| e.text.parse().ok())
                .unwrap_or_default()
        };
        let camera = jiff::civil::date(
            i16::try_from(n(&["Date", "Year"])).unwrap_or_default(),
            i8::try_from(n(&["Date", "Month"])).unwrap_or(1),
            i8::try_from(n(&["Date", "Day"])).unwrap_or(1),
        )
        .at(
            i8::try_from(n(&["Time", "Hour"])).unwrap_or_default(),
            i8::try_from(n(&["Time", "Minute"])).unwrap_or_default(),
            i8::try_from(n(&["Time", "Second"])).unwrap_or_default(),
            0,
        )
        .in_tz("UTC")
        .map_err(|_| Error::Missing {
            url: crate::redact::url(&self.device_url),
            what: "valid UTCDateTime",
        })?
        .timestamp();
        Ok(camera.as_second() - jiff::Timestamp::now().as_second())
    }

    /// Finds the media and event service URLs with `GetServices`, falling back to
    /// `GetCapabilities` for older cameras. Keeps the conventional paths if both fail.
    async fn find_services(&mut self) -> Result<()> {
        let services = self
            .call(&self.device_url, "<GetServices xmlns=\"http://www.onvif.org/ver10/device/wsdl\"><IncludeCapability>false</IncludeCapability></GetServices>",
            )
            .await;
        match services {
            Ok(resp) => {
                for svc in resp.find_all("Service") {
                    let ns = svc.text_of("Namespace").unwrap_or_default();
                    let Some(addr) = svc.text_of("XAddr") else { continue };
                    match ns {
                        "http://www.onvif.org/ver10/media/wsdl" => self.media_url = addr.to_string(),
                        "http://www.onvif.org/ver10/events/wsdl" => self.events_url = addr.to_string(),
                        _ => {}
                    }
                }
                Ok(())
            }
            Err(e) if e.is_unauthorized() => Err(e),
            Err(_) => {
                let resp = self
                    .call(&self.device_url, "<GetCapabilities xmlns=\"http://www.onvif.org/ver10/device/wsdl\"><Category>All</Category></GetCapabilities>",
                    )
                    .await?;
                if let Some(x) = resp.path(&["GetCapabilitiesResponse", "Capabilities", "Media", "XAddr"]) {
                    self.media_url = x.text.clone();
                }
                if let Some(x) = resp.path(&["GetCapabilitiesResponse", "Capabilities", "Events", "XAddr"]) {
                    self.events_url = x.text.clone();
                }
                Ok(())
            }
        }
        .map(|()| {
            self.media_url = local(&self.device_url, &self.media_url);
            self.events_url = local(&self.device_url, &self.events_url);
        })
    }
}

fn profile(p: &Element) -> Profile {
    let video = p.child("VideoEncoderConfiguration").map(|v| Video {
        encoding: v.text_of("Encoding").unwrap_or_default().to_string(),
        width: v
            .path(&["Resolution", "Width"])
            .and_then(|e| e.text.parse().ok())
            .unwrap_or_default(),
        height: v
            .path(&["Resolution", "Height"])
            .and_then(|e| e.text.parse().ok())
            .unwrap_or_default(),
        fps: v
            .path(&["RateControl", "FrameRateLimit"])
            .and_then(|e| e.text.parse().ok()),
    });
    let audio = p.child("AudioEncoderConfiguration").map(|a| Audio {
        encoding: a.text_of("Encoding").unwrap_or_default().to_string(),
        sample_rate: a.text_of("SampleRate").and_then(|s| s.parse().ok()),
    });
    Profile {
        token: p.attr("token").unwrap_or_default().to_string(),
        name: p.child("Name").map(|n| n.text.clone()).unwrap_or_default(),
        video,
        audio,
    }
}

fn uri(resp: &Element, url: &str) -> Result<String> {
    resp.find("MediaUri")
        .and_then(|m| m.child("Uri"))
        .map(|u| u.text.clone())
        .filter(|u| !u.is_empty())
        .ok_or(Error::Missing {
            url: crate::redact::url(url),
            what: "MediaUri",
        })
}

fn fault_error(url: &str, fault: &Element) -> Error {
    // SOAP 1.2 puts the specific code in Subcode/Value; SOAP 1.1 in faultcode.
    let code = fault
        .find_all("Value")
        .last()
        .map(|v| v.text.clone())
        .or_else(|| fault.text_of("faultcode").map(str::to_string))
        .unwrap_or_default();
    let reason = fault
        .text_of("Text")
        .or_else(|| fault.text_of("faultstring"))
        .unwrap_or_default()
        .to_string();
    Error::Fault {
        url: crate::redact::url(url),
        code,
        reason,
    }
}

/// `http://h/onvif/device_service` → `http://h/onvif/<name>`.
fn sibling(device_url: &str, name: &str) -> String {
    match device_url.rfind('/') {
        Some(i) => format!("{}/{name}", &device_url[..i]),
        None => format!("{device_url}/{name}"),
    }
}

/// Cameras behind NAT or port forwards advertise service URLs with their own address; keep the
/// scheme, host and port we reached the device service on, and take only the path.
fn local(device_url: &str, service_url: &str) -> String {
    match (url::Url::parse(device_url), url::Url::parse(service_url)) {
        (Ok(device), Ok(service)) => {
            let mut u = device;
            u.set_path(service.path());
            u.set_query(service.query());
            u.to_string()
        }
        _ => service_url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use googletest::Result;
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn reads_profiles() -> Result<()> {
        let body = Element::parse(
            r#"<env:Body xmlns:env="e" xmlns:trt="m" xmlns:tt="t"><trt:GetProfilesResponse>
            <trt:Profiles token="Profile_1" fixed="true"><tt:Name>mainStream</tt:Name>
              <tt:VideoEncoderConfiguration token="V1"><tt:Name>VideoEncoder_1</tt:Name><tt:Encoding>H264</tt:Encoding>
                <tt:Resolution><tt:Width>2688</tt:Width><tt:Height>1520</tt:Height></tt:Resolution>
                <tt:RateControl><tt:FrameRateLimit>10</tt:FrameRateLimit></tt:RateControl></tt:VideoEncoderConfiguration>
            </trt:Profiles>
            <trt:Profiles token="Profile_2"><tt:Name>subStream</tt:Name>
              <tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding>
                <tt:Resolution><tt:Width>640</tt:Width><tt:Height>360</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration>
              <tt:AudioEncoderConfiguration><tt:Encoding>AAC</tt:Encoding><tt:SampleRate>16</tt:SampleRate></tt:AudioEncoderConfiguration>
            </trt:Profiles></trt:GetProfilesResponse></env:Body>"#,
        )
        .or_fail()?;

        let profiles: Vec<Profile> = body.find_all("Profiles").into_iter().map(profile).collect();
        expect_that!(
            profiles,
            elements_are![
                eq(&Profile {
                    token: "Profile_1".into(),
                    name: "mainStream".into(),
                    video: Some(Video {
                        encoding: "H264".into(),
                        width: 2688,
                        height: 1520,
                        fps: Some(10)
                    }),
                    audio: None,
                }),
                eq(&Profile {
                    token: "Profile_2".into(),
                    name: "subStream".into(),
                    video: Some(Video {
                        encoding: "H264".into(),
                        width: 640,
                        height: 360,
                        fps: None
                    }),
                    audio: Some(Audio {
                        encoding: "AAC".into(),
                        sample_rate: Some(16)
                    }),
                }),
            ]
        );
        Ok(())
    }

    #[gtest]
    fn keeps_the_address_we_reached() {
        expect_that!(
            local(
                "http://127.0.0.1:9000/onvif/device_service",
                "http://10.1.1.4/onvif/Events"
            ),
            eq("http://127.0.0.1:9000/onvif/Events")
        );
        expect_that!(
            sibling("http://h:80/onvif/device_service", "Media"),
            eq("http://h:80/onvif/Media")
        );
    }

    #[gtest]
    fn reads_soap12_faults() -> Result<()> {
        let doc = Element::parse(
            r#"<env:Envelope xmlns:env="e" xmlns:ter="t"><env:Body><env:Fault><env:Code><env:Value>env:Sender</env:Value>
            <env:Subcode><env:Value>ter:NotAuthorized</env:Value></env:Subcode></env:Code>
            <env:Reason><env:Text xml:lang="en">not authorized</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>"#,
        )
        .or_fail()?;

        let err = fault_error("http://h/onvif/Events", doc.find("Fault").or_fail()?);
        expect_true!(err.is_unauthorized());
        expect_that!(err.to_string(), contains_substring("not authorized"));
        Ok(())
    }
}
