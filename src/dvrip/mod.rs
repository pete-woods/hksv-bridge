//! DVRIP, the protocol of Xiongmai cameras (sold as iCSee, XMEye and many other brands), on TCP
//! port 34567: enough of it to log in and follow the camera's alarms.
//!
//! Each message is a 20-byte header (`0xFF`, version, two reserved bytes, then little-endian:
//! session id u32, sequence u32, two bytes of packet counts, message id u16, payload length
//! u32) and a JSON payload ending in `\n\0`. Logging in (1000) sends the password as the
//! "Sofia" hash and answers with the session id and how often to send a keepalive (1006);
//! asking for alarms (1500) makes the camera push alarm messages (1504).

use std::time::Duration;

use md5::{Digest, Md5};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::config::Secret;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{addr}: {source}")]
    Io {
        addr: String,
        source: std::io::Error,
    },
    #[error("{addr}: no answer in time")]
    Timeout { addr: String },
    #[error("{addr}: the camera closed the connection")]
    Closed { addr: String },
    #[error("{addr}: the camera refused the login (code {code})")]
    Refused { addr: String, code: i64 },
    #[error("{addr}: {what}")]
    Protocol { addr: String, what: String },
}

impl Error {
    /// Whether the camera refused the login.
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Error::Refused { .. })
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub const DEFAULT_PORT: u16 = 34567;

const LOGIN: u16 = 1000;
const LOGIN_REPLY: u16 = 1001;
const KEEPALIVE: u16 = 1006;
const ALARMS: u16 = 1500;
const ALARM: u16 = 1504;

/// The return code of success.
const OK: i64 = 100;
/// How long a request may wait for its answer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The keepalive interval when the camera does not say.
const DEFAULT_ALIVE: Duration = Duration::from_secs(20);
/// The most a message may hold; alarms and replies are small.
const MAX_PAYLOAD: usize = 1 << 20;
const HEADER: usize = 20;

/// The password as DVRIP sends it: its MD5, each pair of bytes summed and turned into one of 62
/// letters and digits.
pub fn sofia_hash(password: &str) -> String {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    Md5::digest(password.as_bytes())
        .chunks(2)
        .map(|p| ALPHABET[(usize::from(p[0]) + usize::from(p[1])) % 62] as char)
        .collect()
}

/// A camera alarm: `event` names it, such as `VideoMotion` or `appEventHumanDetectAlarm`.
#[derive(Debug, Clone, PartialEq)]
pub struct Alarm {
    pub event: String,
    pub active: bool,
}

impl Alarm {
    /// Whether the alarm is about something moving: motion, or a person detected.
    pub fn is_motion(&self) -> bool {
        let event = self.event.to_ascii_lowercase();
        event.contains("motion") || event.contains("human")
    }
}

/// A logged-in connection, following the camera's alarms.
pub struct Connection {
    addr: String,
    stream: TcpStream,
    /// What has arrived and is not yet a whole message.
    buf: Vec<u8>,
    session: u32,
    sequence: u32,
    alive: Duration,
    keepalive_at: Instant,
    /// When the camera last said anything.
    heard_at: Instant,
}

impl Connection {
    /// Connects to `addr` (`host:port`), logs in and asks for alarms.
    pub async fn connect(addr: &str, username: &str, password: &Secret) -> Result<Self> {
        let stream = within(addr, TcpStream::connect(addr))
            .await?
            .map_err(|source| Error::Io {
                addr: addr.to_string(),
                source,
            })?;
        let now = Instant::now();
        let mut conn = Self {
            addr: addr.to_string(),
            stream,
            buf: Vec::new(),
            session: 0,
            sequence: 0,
            alive: DEFAULT_ALIVE,
            keepalive_at: now,
            heard_at: now,
        };
        conn.send(
            LOGIN,
            &json!({
                "EncryptType": "MD5",
                "LoginType": "DVRIP-Web",
                "PassWord": sofia_hash(password.expose()),
                "UserName": username,
            }),
        )
        .await?;
        let (header, reply) = within(addr, conn.message()).await??;
        if header.id != LOGIN_REPLY {
            return Err(conn.protocol(format!("answered the login with message {}", header.id)));
        }
        let code = reply.get("Ret").and_then(Value::as_i64).unwrap_or(-1);
        if code != OK {
            return Err(Error::Refused {
                addr: addr.to_string(),
                code,
            });
        }
        conn.session = header.session;
        if let Some(secs) = reply.get("AliveInterval").and_then(Value::as_u64)
            && secs > 0
        {
            conn.alive = Duration::from_secs(secs);
        }
        conn.send(
            ALARMS,
            &json!({ "Name": "", "SessionID": conn.session_id() }),
        )
        .await?;
        conn.keepalive_at = Instant::now() + conn.alive;
        Ok(conn)
    }

    /// Waits for the next alarm, keeping the connection alive meanwhile. Fails if the camera
    /// goes quiet for three keepalive intervals. Safe to cancel.
    pub async fn next_alarm(&mut self) -> Result<Alarm> {
        loop {
            let silent_until = self.heard_at + self.alive * 3;
            tokio::select! {
                () = tokio::time::sleep_until(self.keepalive_at) => {
                    let body = json!({ "Name": "KeepAlive", "SessionID": self.session_id() });
                    self.send(KEEPALIVE, &body).await?;
                    self.keepalive_at = Instant::now() + self.alive;
                }
                () = tokio::time::sleep_until(silent_until) => {
                    return Err(Error::Timeout { addr: self.addr.clone() });
                }
                message = self.message() => {
                    let (header, body) = message?;
                    if header.id != ALARM {
                        continue;
                    }
                    if let Some(alarm) = alarm(&body) {
                        return Ok(alarm);
                    }
                }
            }
        }
    }

    fn session_id(&self) -> String {
        format!("0x{:08X}", self.session)
    }

    async fn send(&mut self, id: u16, body: &Value) -> Result<()> {
        let mut payload = body.to_string().into_bytes();
        payload.extend(b"\n\0");
        let header = Header {
            session: self.session,
            sequence: self.sequence,
            id,
            len: payload.len() as u32,
        };
        self.sequence = self.sequence.wrapping_add(1);
        let message = [header.encode().as_slice(), &payload].concat();
        let addr = &self.addr;
        within(addr, self.stream.write_all(&message))
            .await?
            .map_err(|source| Error::Io {
                addr: addr.clone(),
                source,
            })
    }

    /// The next whole message. Safe to cancel: what has arrived stays in the buffer.
    async fn message(&mut self) -> Result<(Header, Value)> {
        loop {
            if self.buf.len() >= HEADER {
                let header = Header::decode(&self.buf[..HEADER]).ok_or_else(|| {
                    self.protocol("sent a message without the DVRIP header".into())
                })?;
                let len = header.len as usize;
                if len > MAX_PAYLOAD {
                    return Err(self.protocol(format!("sent a message of {len} bytes")));
                }
                if self.buf.len() >= HEADER + len {
                    let payload: Vec<u8> = self.buf.drain(..HEADER + len).skip(HEADER).collect();
                    let text = String::from_utf8_lossy(&payload);
                    let body = serde_json::from_str(text.trim_end_matches(['\0', '\n', '\r', ' ']))
                        .unwrap_or(Value::Null);
                    self.heard_at = Instant::now();
                    return Ok((header, body));
                }
            }
            let n = self
                .stream
                .read_buf(&mut self.buf)
                .await
                .map_err(|source| Error::Io {
                    addr: self.addr.clone(),
                    source,
                })?;
            if n == 0 {
                return Err(Error::Closed {
                    addr: self.addr.clone(),
                });
            }
        }
    }

    fn protocol(&self, what: String) -> Error {
        Error::Protocol {
            addr: self.addr.clone(),
            what,
        }
    }
}

#[derive(Debug, PartialEq)]
struct Header {
    session: u32,
    sequence: u32,
    id: u16,
    len: u32,
}

impl Header {
    fn encode(&self) -> [u8; HEADER] {
        let mut b = [0u8; HEADER];
        b[0] = 0xff;
        b[4..8].copy_from_slice(&self.session.to_le_bytes());
        b[8..12].copy_from_slice(&self.sequence.to_le_bytes());
        b[14..16].copy_from_slice(&self.id.to_le_bytes());
        b[16..20].copy_from_slice(&self.len.to_le_bytes());
        b
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let u32_at = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
        if b.first() != Some(&0xff) {
            return None;
        }
        Some(Self {
            session: u32_at(4)?,
            sequence: u32_at(8)?,
            id: u16::from_le_bytes(b.get(14..16)?.try_into().ok()?),
            len: u32_at(16)?,
        })
    }
}

/// The alarm in an alarm message's body, if it has one with a status of start or stop.
fn alarm(body: &Value) -> Option<Alarm> {
    let info = body.get("AlarmInfo")?;
    let event = info.get("Event")?.as_str()?.to_string();
    let active = match info.get("Status")?.as_str()?.to_ascii_lowercase().as_str() {
        "start" => true,
        "stop" => false,
        _ => return None,
    };
    Some(Alarm { event, active })
}

async fn within<T>(addr: &str, f: impl Future<Output = T>) -> Result<T> {
    tokio::time::timeout(TIMEOUT, f)
        .await
        .map_err(|_| Error::Timeout {
            addr: addr.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn hashes_passwords_as_cameras_expect() {
        // Published values: the empty password, and the usual default.
        expect_that!(sofia_hash(""), eq("tlJwpbo6"));
        expect_that!(sofia_hash("admin"), eq("6QNMIQGe"));
    }

    #[gtest]
    fn encodes_and_decodes_headers() {
        let header = Header {
            session: 0x1b,
            sequence: 7,
            id: ALARMS,
            len: 42,
        };
        let b = header.encode();
        expect_that!(
            b,
            eq([
                0xff, 0, 0, 0, 0x1b, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0xdc, 0x05, 42, 0, 0, 0
            ])
        );
        expect_that!(Header::decode(&b), some(eq(&header)));
        expect_that!(Header::decode(&[0; HEADER]), none(), "no 0xFF marker");
        expect_that!(Header::decode(&b[..10]), none(), "truncated");
    }

    #[gtest]
    fn reads_alarms() -> googletest::Result<()> {
        let body = |event: &str, status: &str| -> serde_json::Result<Value> {
            serde_json::from_str(&format!(
                r#"{{"AlarmInfo":{{"Channel":0,"Event":"{event}","StartTime":"2026-12-30 10:00:00","Status":"{status}"}},"Name":"AlarmInfo","SessionID":"0x0000001B"}}"#
            ))
        };
        let start = alarm(&body("VideoMotion", "Start").or_fail()?).or_fail()?;
        expect_that!(
            start,
            eq(&Alarm {
                event: "VideoMotion".into(),
                active: true
            })
        );
        expect_true!(start.is_motion());
        let stop = alarm(&body("appEventHumanDetectAlarm", "Stop").or_fail()?).or_fail()?;
        expect_false!(stop.active);
        expect_true!(stop.is_motion(), "a person detected counts as motion");
        let blind = alarm(&body("VideoBlind", "Start").or_fail()?).or_fail()?;
        expect_false!(blind.is_motion(), "a covered lens is not motion");
        expect_that!(alarm(&json!({"Name": "KeepAlive", "Ret": 100})), none());
        Ok(())
    }
}
