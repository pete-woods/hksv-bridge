//! HomeKit Data Stream: the encrypted TCP channel a home hub opens to an accessory, over which
//! HomeKit Secure Video reads recordings.
//!
//! A controller writes Setup Data Stream Transport with a salt; the accessory answers with its
//! own salt and the port to connect to, and both sides derive the stream's keys from the two
//! salts and their pair-verify secret. One listener serves every camera: the first frame of a new
//! connection says which setup it belongs to, by which keys decrypt it.
//!
//! Each frame is a four-byte header (type 1, then the length, big-endian) and the payload,
//! sealed with ChaCha20-Poly1305 under a per-direction counter. A payload is a message: a header
//! and a body, both OPACK.

pub mod opack;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::hap::accessory::{Context, Status};
use crate::hap::crypto;
use crate::hap::tlv8::{Items, Writer};
use opack::Value;

/// How long a controller has, after setting up a stream, to connect and say hello.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Setups waiting for their connection, at most.
const MAX_PENDING: usize = 8;

/// The largest payload a frame can carry.
const MAX_PAYLOAD: usize = (1 << 20) - 1;

const TAG: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("data stream: {0}")]
    Io(#[from] std::io::Error),
    #[error("data stream closed")]
    Closed,
    #[error("data stream frame did not decrypt")]
    Decrypt,
    #[error("data stream frame: {0}")]
    Frame(&'static str),
    #[error("data stream message: {0}")]
    Opack(#[from] opack::Error),
}

/// The two keys of a data stream, as the accessory uses them.
#[derive(Clone)]
pub struct Keys {
    /// Seals what the accessory sends.
    send: [u8; 32],
    /// Opens what the controller sends.
    receive: [u8; 32],
}

impl Keys {
    pub fn derive(shared_secret: &[u8; 32], controller_salt: &[u8], accessory_salt: &[u8]) -> Self {
        let salt = [controller_salt, accessory_salt].concat();
        Self {
            send: crypto::hkdf(shared_secret, &salt, b"HDS-Read-Encryption-Key"),
            receive: crypto::hkdf(shared_secret, &salt, b"HDS-Write-Encryption-Key"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Event,
    Request,
    Response,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::Event => "event",
            Kind::Request => "request",
            Kind::Response => "response",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub kind: Kind,
    pub protocol: String,
    pub topic: String,
    /// Pairs a request with its response.
    pub id: Option<i64>,
    /// A response's status: 0 for success.
    pub status: Option<i64>,
    pub body: Value,
}

impl Message {
    pub fn is(&self, kind: Kind, protocol: &str, topic: &str) -> bool {
        self.kind == kind && self.protocol == protocol && self.topic == topic
    }

    fn parse(payload: &[u8]) -> Result<Self, Error> {
        let (&len, rest) = payload.split_first().ok_or(Error::Frame("empty"))?;
        let len = usize::from(len);
        if rest.len() < len {
            return Err(Error::Frame("header longer than the message"));
        }
        let header = Value::decode(&rest[..len])?;
        let body = Value::decode(&rest[len..])?;
        let text = |k: &str| header.get(k).and_then(Value::as_str).map(str::to_string);
        let (kind, topic) = [Kind::Event, Kind::Request, Kind::Response]
            .into_iter()
            .find_map(|kind| text(kind.key()).map(|topic| (kind, topic)))
            .ok_or(Error::Frame("message is no event, request or response"))?;
        Ok(Self {
            kind,
            protocol: text("protocol").unwrap_or_default(),
            topic,
            id: header.get("id").and_then(Value::as_int),
            status: header.get("status").and_then(Value::as_int),
            body,
        })
    }
}

/// An identified data stream connection.
pub struct Connection {
    stream: TcpStream,
    keys: Keys,
    sent: u64,
    received: u64,
    buf: Vec<u8>,
    /// The first message, read to identify the connection.
    first: Option<Message>,
    pub peer: SocketAddr,
}

impl Connection {
    /// The next message from the controller. Safe to cancel: a frame is consumed only whole.
    pub async fn next(&mut self) -> Result<Message, Error> {
        if let Some(m) = self.first.take() {
            return Ok(m);
        }
        let (header, sealed) = self.frame().await?;
        let plain = crypto::open(
            &self.keys.receive,
            crypto::counter_nonce(self.received),
            &header,
            &sealed,
        )
        .map_err(|_| Error::Decrypt)?;
        self.received += 1;
        Message::parse(&plain)
    }

    pub async fn event(&mut self, protocol: &str, topic: &str, body: Value) -> Result<(), Error> {
        let header = Value::dict([
            ("protocol", Value::text(protocol)),
            ("event", Value::text(topic)),
        ]);
        self.send(header, body).await
    }

    /// Answers `request` with `status` (0 for success) and `body`.
    pub async fn respond(
        &mut self,
        request: &Message,
        status: i64,
        body: Value,
    ) -> Result<(), Error> {
        let header = Value::dict([
            ("protocol", Value::text(&request.protocol)),
            ("response", Value::text(&request.topic)),
            ("id", Value::Int(request.id.unwrap_or_default())),
            ("status", Value::Int(status)),
        ]);
        self.send(header, body).await
    }

    async fn send(&mut self, header: Value, body: Value) -> Result<(), Error> {
        let header = header.encode();
        let len = u8::try_from(header.len()).map_err(|_| Error::Frame("header too long"))?;
        let mut payload = vec![len];
        payload.extend(header);
        payload.extend(body.encode());
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::Frame("message too long"));
        }
        let n = payload.len();
        let frame_header = [1, (n >> 16) as u8, (n >> 8) as u8, n as u8];
        let mut out = frame_header.to_vec();
        out.extend(crypto::seal(
            &self.keys.send,
            crypto::counter_nonce(self.sent),
            &frame_header,
            &payload,
        ));
        self.sent += 1;
        self.stream.write_all(&out).await?;
        Ok(())
    }

    /// The next frame's header and sealed payload.
    async fn frame(&mut self) -> Result<([u8; 4], Vec<u8>), Error> {
        loop {
            if let [kind, a, b, c, ..] = self.buf[..] {
                if kind != 1 {
                    return Err(Error::Frame("unknown frame type"));
                }
                let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
                if self.buf.len() >= 4 + len + TAG {
                    let frame: Vec<u8> = self.buf.drain(..4 + len + TAG).collect();
                    return Ok(([kind, a, b, c], frame[4..].to_vec()));
                }
            }
            if self.stream.read_buf(&mut self.buf).await? == 0 {
                return Err(Error::Closed);
            }
        }
    }
}

/// A setup waiting for its controller to connect.
struct Pending {
    keys: Keys,
    since: Instant,
    deliver: mpsc::Sender<Connection>,
}

/// The data stream listener, shared by every camera.
pub struct Server {
    port: u16,
    pending: Mutex<Vec<Pending>>,
}

impl Server {
    pub fn new(port: u16) -> Arc<Self> {
        Arc::new(Self {
            port,
            pending: Mutex::new(Vec::new()),
        })
    }

    /// Answers a Setup Data Stream Transport write. The connection, once made, goes to `deliver`.
    pub fn setup(
        &self,
        value: &serde_json::Value,
        ctx: &Context,
        deliver: &mpsc::Sender<Connection>,
    ) -> Result<Option<serde_json::Value>, Status> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let raw = value
            .as_str()
            .and_then(|s| b64.decode(s).ok())
            .ok_or(Status::InvalidValue)?;
        let items = Items::parse(&raw).map_err(|_| Status::InvalidValue)?;
        let answer = |status: u8| {
            Ok(Some(
                b64.encode(Writer::new().u8(1, status).finish()).into(),
            ))
        };
        // Command 0 starts a session; transport 0 is TCP.
        let salt = items.get(3).filter(|s| s.len() == 32);
        let (Some(0), Some(0), Some(salt)) = (items.u8(1), items.u8(2), salt) else {
            tracing::warn!(controller = %ctx.controller, "unsupported data stream setup");
            return answer(1);
        };
        let accessory_salt = crate::random::bytes::<32>();
        let keys = Keys::derive(&ctx.shared_secret, salt, &accessory_salt);
        {
            let mut pending = self.lock();
            pending.retain(|p| p.since.elapsed() < CONNECT_TIMEOUT);
            if pending.len() >= MAX_PENDING {
                return answer(2);
            }
            pending.push(Pending {
                keys,
                since: Instant::now(),
                deliver: deliver.clone(),
            });
        }
        tracing::debug!(controller = %ctx.controller, port = self.port, "data stream set up");
        let response = Writer::new()
            .u8(1, 0)
            .tlv(2, Writer::new().u16(1, self.port))
            .bytes(3, &accessory_salt)
            .finish();
        Ok(Some(b64.encode(response).into()))
    }

    /// Accepts connections until `shutdown`, handing each to its setup's camera.
    pub async fn listen(self: Arc<Self>, listener: TcpListener, shutdown: CancellationToken) {
        let tasks = TaskTracker::new();
        loop {
            let (stream, peer) = tokio::select! {
                () = shutdown.cancelled() => break,
                r = listener.accept() => match r {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "data stream accept failed");
                        continue;
                    }
                },
            };
            let _ = stream.set_nodelay(true);
            let server = self.clone();
            let shutdown = shutdown.clone();
            tasks.spawn(async move {
                let identified = tokio::select! {
                    () = shutdown.cancelled() => return,
                    r = tokio::time::timeout(CONNECT_TIMEOUT, server.identify(stream, peer)) => r,
                };
                match identified {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!(%peer, error = %e, "data stream refused"),
                    Err(_) => tracing::warn!(%peer, "data stream sent nothing in time"),
                }
            });
        }
        tasks.close();
        tasks.wait().await;
    }

    async fn identify(&self, stream: TcpStream, peer: SocketAddr) -> Result<(), Error> {
        let mut conn = Connection {
            stream,
            keys: Keys {
                send: [0; 32],
                receive: [0; 32],
            },
            sent: 0,
            received: 0,
            buf: Vec::new(),
            first: None,
            peer,
        };
        let (header, sealed) = conn.frame().await?;
        let (keys, deliver, plain) = {
            let mut pending = self.lock();
            pending.retain(|p| p.since.elapsed() < CONNECT_TIMEOUT);
            let (i, plain) = pending
                .iter()
                .enumerate()
                .find_map(|(i, p)| {
                    crypto::open(&p.keys.receive, crypto::counter_nonce(0), &header, &sealed)
                        .ok()
                        .map(|plain| (i, plain))
                })
                .ok_or(Error::Decrypt)?;
            let p = pending.remove(i);
            (p.keys, p.deliver, plain)
        };
        conn.keys = keys;
        conn.received = 1;
        conn.first = Some(Message::parse(&plain)?);
        tracing::debug!(%peer, "data stream connected");
        deliver.send(conn).await.map_err(|_| Error::Closed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Pending>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Supported Data Stream Transport Configuration: TCP only.
pub fn supported_configuration() -> serde_json::Value {
    use base64::Engine;
    let config = Writer::new().tlv(1, Writer::new().u8(1, 0)).finish();
    base64::engine::general_purpose::STANDARD
        .encode(config)
        .into()
}
