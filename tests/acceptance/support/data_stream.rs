//! A home hub's side of the HomeKit Data Stream, written apart from the bridge's: its own OPACK,
//! framing and key derivation, so a misreading of the protocol cannot hide on both sides.

use std::time::Duration;

use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::controller::{hkdf, open, seal};

/// An OPACK value, as the hub sees one.
#[derive(Debug, Clone, PartialEq)]
pub enum V {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<V>),
    Map(Vec<(String, V)>),
}

impl V {
    pub fn map(entries: &[(&str, V)]) -> V {
        V::Map(
            entries
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    }

    pub fn str(s: &str) -> V {
        V::Str(s.to_string())
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        match self {
            V::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn int(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            V::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn text(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            V::Str(s) => Some(s),
            _ => None,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            V::Null => out.push(0x04),
            V::Bool(b) => out.push(if *b { 0x01 } else { 0x02 }),
            V::Int(i) if (0..=39).contains(i) => out.push(0x08 + *i as u8),
            V::Int(i) => {
                // Always the 64-bit form: the bridge must read whichever width a hub picks.
                out.push(0x33);
                out.extend(i.to_le_bytes());
            }
            V::Str(s) => {
                sized(out, 0x40, 0x61, s.len());
                out.extend(s.as_bytes());
            }
            V::Bytes(b) => {
                sized(out, 0x70, 0x91, b.len());
                out.extend(b);
            }
            V::List(items) => {
                // Always open-ended, which a hub may send.
                out.push(0xdf);
                items.iter().for_each(|v| v.encode(out));
                out.push(0x03);
            }
            V::Map(entries) => {
                out.push(0xef);
                for (k, v) in entries {
                    V::Str(k.clone()).encode(out);
                    v.encode(out);
                }
                out.push(0x03);
            }
        }
    }

    fn decode(b: &[u8], at: &mut usize) -> anyhow::Result<Option<V>> {
        let mut take = |n: usize| -> anyhow::Result<Vec<u8>> {
            let s = b.get(*at..*at + n).context("OPACK ends early")?.to_vec();
            *at += n;
            Ok(s)
        };
        let le = |bytes: Vec<u8>| bytes.iter().rev().fold(0u64, |a, x| a << 8 | u64::from(*x));
        let tag = take(1)?[0];
        Ok(Some(match tag {
            0x03 => return Ok(None),
            0x01 => V::Bool(true),
            0x02 => V::Bool(false),
            0x04 => V::Null,
            0x07 => V::Int(-1),
            0x08..=0x2f => V::Int(i64::from(tag) - 8),
            0x30 => V::Int(i64::from(take(1)?[0] as i8)),
            0x31 => V::Int(i64::from(le(take(2)?) as u16 as i16)),
            0x32 => V::Int(i64::from(le(take(4)?) as u32 as i32)),
            0x33 => V::Int(le(take(8)?) as i64),
            0x40..=0x60 => V::Str(String::from_utf8(take(usize::from(tag - 0x40))?)?),
            0x61..=0x64 => {
                let n = le(take(1 << (tag - 0x61))?) as usize;
                V::Str(String::from_utf8(take(n)?)?)
            }
            0x70..=0x90 => V::Bytes(take(usize::from(tag - 0x70))?),
            0x91..=0x94 => {
                let n = le(take(1 << (tag - 0x91))?) as usize;
                V::Bytes(take(n)?)
            }
            0xd0..=0xdf => {
                let mut items = Vec::new();
                let count = (tag != 0xdf).then(|| usize::from(tag - 0xd0));
                while count.is_none_or(|n| items.len() < n) {
                    match V::decode(b, at)? {
                        Some(v) => items.push(v),
                        None if count.is_none() => break,
                        None => bail!("terminator inside a counted list"),
                    }
                }
                V::List(items)
            }
            0xe0..=0xef => {
                let mut entries = Vec::new();
                let count = (tag != 0xef).then(|| usize::from(tag - 0xe0));
                while count.is_none_or(|n| entries.len() < n) {
                    let key = match V::decode(b, at)? {
                        Some(V::Str(k)) => k,
                        None if count.is_none() => break,
                        other => bail!("bad dictionary key {other:?}"),
                    };
                    let value = V::decode(b, at)?.context("dictionary value missing")?;
                    entries.push((key, value));
                }
                V::Map(entries)
            }
            t => bail!("OPACK tag 0x{t:02x} the bridge should not send"),
        }))
    }

    fn parse(b: &[u8]) -> anyhow::Result<V> {
        let mut at = 0;
        let v = V::decode(b, &mut at)?.context("empty OPACK")?;
        if at != b.len() {
            bail!("{} bytes after the OPACK value", b.len() - at);
        }
        Ok(v)
    }
}

fn sized(out: &mut Vec<u8>, short: u8, long: u8, n: usize) {
    if n <= 32 {
        out.push(short + n as u8);
    } else {
        // Always the 32-bit length.
        out.push(long + 2);
        out.extend((n as u32).to_le_bytes());
    }
}

/// A message from the bridge.
#[derive(Debug, Clone)]
pub struct Msg {
    pub header: V,
    pub body: V,
}

impl Msg {
    pub fn is(&self, kind: &str, protocol: &str, topic: &str) -> bool {
        self.header.text("protocol") == Some(protocol) && self.header.text(kind) == Some(topic)
    }
}

pub struct DataStream {
    stream: TcpStream,
    to_accessory: [u8; 32],
    from_accessory: [u8; 32],
    sent: u64,
    received: u64,
    buf: Vec<u8>,
    next_id: i64,
}

impl DataStream {
    /// Connects to `port` with keys from the pair-verify secret and both salts, and says hello.
    pub async fn connect(
        port: u16,
        shared_secret: &[u8; 32],
        controller_salt: &[u8],
        accessory_salt: &[u8],
    ) -> anyhow::Result<Self> {
        let salt = [controller_salt, accessory_salt].concat();
        let mut ds = Self {
            stream: TcpStream::connect(("127.0.0.1", port)).await?,
            to_accessory: hkdf(shared_secret, &salt, b"HDS-Write-Encryption-Key"),
            from_accessory: hkdf(shared_secret, &salt, b"HDS-Read-Encryption-Key"),
            sent: 0,
            received: 0,
            buf: Vec::new(),
            next_id: 100,
        };
        let id = ds.request("control", "hello", V::map(&[])).await?;
        let hello = ds.next(Duration::from_secs(5)).await?;
        if !hello.is("response", "control", "hello") || hello.header.int("id") != Some(id) {
            bail!("expected the hello response, got {hello:?}");
        }
        Ok(ds)
    }

    /// Sends a request, returning its id.
    pub async fn request(&mut self, protocol: &str, topic: &str, body: V) -> anyhow::Result<i64> {
        self.next_id += 1;
        let id = self.next_id;
        let header = V::map(&[
            ("protocol", V::str(protocol)),
            ("request", V::str(topic)),
            ("id", V::Int(id)),
        ]);
        self.send(header, body).await?;
        Ok(id)
    }

    pub async fn event(&mut self, protocol: &str, topic: &str, body: V) -> anyhow::Result<()> {
        let header = V::map(&[("protocol", V::str(protocol)), ("event", V::str(topic))]);
        self.send(header, body).await
    }

    async fn send(&mut self, header: V, body: V) -> anyhow::Result<()> {
        let mut h = Vec::new();
        header.encode(&mut h);
        let mut payload = vec![h.len() as u8];
        payload.extend(h);
        body.encode(&mut payload);
        let n = payload.len();
        let frame_header = [1, (n >> 16) as u8, (n >> 8) as u8, n as u8];
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.sent.to_le_bytes());
        self.sent += 1;
        let mut frame = frame_header.to_vec();
        frame.extend(seal(&self.to_accessory, nonce, &frame_header, &payload));
        self.stream.write_all(&frame).await?;
        Ok(())
    }

    /// The next message, waiting up to `timeout`.
    pub async fn next(&mut self, timeout: Duration) -> anyhow::Result<Msg> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.buf.len() >= 4 {
                if self.buf[0] != 1 {
                    bail!("frame type {}", self.buf[0]);
                }
                let n = (usize::from(self.buf[1]) << 16)
                    | (usize::from(self.buf[2]) << 8)
                    | usize::from(self.buf[3]);
                if self.buf.len() >= 4 + n + 16 {
                    let frame: Vec<u8> = self.buf.drain(..4 + n + 16).collect();
                    let mut nonce = [0u8; 12];
                    nonce[4..].copy_from_slice(&self.received.to_le_bytes());
                    self.received += 1;
                    let plain = open(&self.from_accessory, nonce, &frame[..4], &frame[4..])?;
                    let hlen = usize::from(*plain.first().context("empty message")?);
                    let header = V::parse(plain.get(1..1 + hlen).context("short header")?)?;
                    let body = V::parse(&plain[1 + hlen..])?;
                    return Ok(Msg { header, body });
                }
            }
            let n = tokio::time::timeout_at(deadline, self.stream.read_buf(&mut self.buf))
                .await
                .context("timed out waiting for the data stream")??;
            if n == 0 {
                bail!("the bridge closed the data stream");
            }
        }
    }
}
