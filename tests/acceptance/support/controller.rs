//! A HomeKit controller, as the Home app on an iPhone or a home hub is one: it pairs with an
//! accessory, verifies sessions, and talks HAP over the encrypted session.
//!
//! It is written apart from the bridge's HAP code, so a mistake shared by both sides cannot pass
//! unnoticed. The one exception is SRP, which comes from the bridge (`hap::srp::client`) and is
//! held to HAP's published test vectors there.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde_json::Value;
use sha2::Sha512;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A controller: a pairing identity and long-term key.
pub struct Controller {
    pub id: String,
    key: SigningKey,
}

/// What a controller learns about an accessory by pairing with it.
#[derive(Clone, Debug)]
pub struct Paired {
    pub addr: SocketAddr,
    pub accessory_id: String,
    pub accessory_key: VerifyingKey,
}

/// A pairing step the accessory refused, with HAP's error code.
#[derive(Debug, thiserror::Error)]
#[error("accessory refused M{state} with error {code}")]
pub struct Refused {
    pub state: u8,
    pub code: u8,
}

pub mod error {
    pub const AUTHENTICATION: u8 = 2;
    pub const UNAVAILABLE: u8 = 6;
}

impl Controller {
    pub fn new(id: &str) -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("random");
        Self {
            id: id.to_string(),
            key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Runs pair-setup with `code`.
    pub async fn pair(&self, addr: SocketAddr, code: &str) -> anyhow::Result<Paired> {
        let mut http = Plain::connect(addr).await?;

        // M1 → M2
        let m2 = http
            .tlv("/pair-setup", &tlv(&[(6, &[1]), (0, &[0])]))
            .await?;
        check(&m2, 2)?;
        let salt = get(&m2, 2).context("M2 salt")?;
        let b_pub = get(&m2, 3).context("M2 public key")?;

        // M3 → M4
        let mut a = [0u8; 32];
        getrandom::fill(&mut a)?;
        let srp = hksv_bridge::hap::srp::client(b"Pair-Setup", code.as_bytes(), &salt, &b_pub, &a)?;
        let session_key = srp.key;
        let m4 = http
            .tlv(
                "/pair-setup",
                &tlv(&[(6, &[3]), (3, &srp.public_key), (4, &srp.proof)]),
            )
            .await?;
        check(&m4, 4)?;
        if get(&m4, 4).as_deref() != Some(&srp.server_proof[..]) {
            bail!("accessory's SRP proof is wrong");
        }

        // M5 → M6
        let enc_key = hkdf(
            &session_key,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        );
        let x = hkdf(
            &session_key,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        );
        let public = self.public_key();
        let info = [&x[..], self.id.as_bytes(), &public].concat();
        let sub = tlv(&[
            (1, self.id.as_bytes()),
            (3, &public),
            (10, &self.key.sign(&info).to_bytes()),
        ]);
        let sealed = seal(&enc_key, nonce_label(b"PS-Msg05"), &[], &sub);
        let m6 = http
            .tlv("/pair-setup", &tlv(&[(6, &[5]), (5, &sealed)]))
            .await?;
        check(&m6, 6)?;
        let plain = open(
            &enc_key,
            nonce_label(b"PS-Msg06"),
            &[],
            &get(&m6, 5).context("M6 data")?,
        )?;
        let sub = parse(&plain)?;
        let accessory_id = String::from_utf8(get(&sub, 1).context("M6 identifier")?)?;
        let accessory_key: [u8; 32] = get(&sub, 3)
            .context("M6 public key")?
            .try_into()
            .map_err(|_| anyhow!("M6 key length"))?;
        let accessory_key = VerifyingKey::from_bytes(&accessory_key)?;
        let x = hkdf(
            &session_key,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        );
        let info = [&x[..], accessory_id.as_bytes(), &accessory_key.to_bytes()].concat();
        let sig = Signature::from_slice(&get(&sub, 10).context("M6 signature")?)?;
        accessory_key
            .verify(&info, &sig)
            .context("accessory's M6 signature")?;

        Ok(Paired {
            addr,
            accessory_id,
            accessory_key,
        })
    }

    /// Runs pair-verify, and returns the encrypted session.
    pub async fn connect(&self, paired: &Paired) -> anyhow::Result<Session> {
        let mut http = Plain::connect(paired.addr).await?;
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)?;
        let secret = x25519_dalek::StaticSecret::from(seed);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();

        let m2 = http
            .tlv("/pair-verify", &tlv(&[(6, &[1]), (3, &public)]))
            .await?;
        check(&m2, 2)?;
        let accessory_public: [u8; 32] = get(&m2, 3)
            .context("M2 key")?
            .try_into()
            .map_err(|_| anyhow!("M2 key length"))?;
        let shared = secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(accessory_public))
            .to_bytes();
        let session_key = hkdf(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        );
        let sub = parse(&open(
            &session_key,
            nonce_label(b"PV-Msg02"),
            &[],
            &get(&m2, 5).context("M2 data")?,
        )?)?;
        let id = String::from_utf8(get(&sub, 1).context("M2 identifier")?)?;
        if id != paired.accessory_id {
            bail!("pair-verify reached {id}, not {}", paired.accessory_id);
        }
        let info = [&accessory_public[..], id.as_bytes(), &public].concat();
        paired
            .accessory_key
            .verify(
                &info,
                &Signature::from_slice(&get(&sub, 10).context("M2 signature")?)?,
            )
            .context("accessory's pair-verify signature")?;

        let info = [&public[..], self.id.as_bytes(), &accessory_public].concat();
        let sub = tlv(&[
            (1, self.id.as_bytes()),
            (10, &self.key.sign(&info).to_bytes()),
        ]);
        let sealed = seal(&session_key, nonce_label(b"PV-Msg03"), &[], &sub);
        let m4 = http
            .tlv("/pair-verify", &tlv(&[(6, &[3]), (5, &sealed)]))
            .await?;
        check(&m4, 4)?;

        Ok(Session {
            stream: http.stream,
            to_accessory: hkdf(&shared, b"Control-Salt", b"Control-Write-Encryption-Key"),
            from_accessory: hkdf(&shared, b"Control-Salt", b"Control-Read-Encryption-Key"),
            shared_secret: shared,
            sent: 0,
            received: 0,
            raw: Vec::new(),
            plain: Vec::new(),
            events: VecDeque::new(),
        })
    }
}

/// An HTTP response from the accessory.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(&self) -> anyhow::Result<Value> {
        serde_json::from_slice(&self.body)
            .with_context(|| format!("response body {:?}", String::from_utf8_lossy(&self.body)))
    }
}

/// An unencrypted connection, for pairing and for checking what is refused before it.
pub struct Plain {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Plain {
    pub async fn connect(addr: SocketAddr) -> anyhow::Result<Self> {
        Ok(Self {
            stream: TcpStream::connect(addr).await?,
            buf: Vec::new(),
        })
    }

    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> anyhow::Result<Response> {
        self.stream
            .write_all(&request(method, path, content_type, body))
            .await?;
        loop {
            if let Some((msg, used)) = parse_message(&self.buf)? {
                self.buf.drain(..used);
                return Ok(msg.1);
            }
            let n =
                tokio::time::timeout(Duration::from_secs(10), self.stream.read_buf(&mut self.buf))
                    .await??;
            if n == 0 {
                bail!("accessory closed the connection");
            }
        }
    }

    async fn tlv(&mut self, path: &str, body: &[u8]) -> anyhow::Result<Vec<(u8, Vec<u8>)>> {
        let resp = self
            .request("POST", path, "application/pairing+tlv8", body)
            .await?;
        if resp.status != 200 {
            bail!("{path}: HTTP {}", resp.status);
        }
        parse(&resp.body)
    }
}

/// A verified, encrypted session.
#[derive(Debug)]
pub struct Session {
    stream: TcpStream,
    to_accessory: [u8; 32],
    from_accessory: [u8; 32],
    /// The pair-verify shared secret, from which data stream keys are derived.
    pub shared_secret: [u8; 32],
    sent: u64,
    received: u64,
    raw: Vec<u8>,
    plain: Vec<u8>,
    events: VecDeque<Value>,
}

impl Session {
    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> anyhow::Result<Response> {
        let msg = request(method, path, content_type, body);
        let mut out = Vec::new();
        for chunk in msg.chunks(1024) {
            let aad = (chunk.len() as u16).to_le_bytes();
            out.extend_from_slice(&aad);
            out.extend(seal(
                &self.to_accessory,
                nonce_counter(self.sent),
                &aad,
                chunk,
            ));
            self.sent += 1;
        }
        self.stream.write_all(&out).await?;
        loop {
            let (is_event, resp) = self.next_message(Duration::from_secs(20)).await?;
            if is_event {
                self.events.push_back(resp.json()?);
            } else {
                return Ok(resp);
            }
        }
    }

    pub async fn get(&mut self, path: &str) -> anyhow::Result<Response> {
        self.request("GET", path, "application/hap+json", b"").await
    }

    pub async fn get_json(&mut self, path: &str) -> anyhow::Result<Value> {
        let resp = self.get(path).await?;
        if resp.status != 200 && resp.status != 207 {
            bail!("GET {path}: HTTP {}", resp.status);
        }
        resp.json()
    }

    /// `PUT /characteristics` with `body` as the `characteristics` array.
    pub async fn put(&mut self, characteristics: Value) -> anyhow::Result<Response> {
        let body = serde_json::json!({ "characteristics": characteristics }).to_string();
        self.request(
            "PUT",
            "/characteristics",
            "application/hap+json",
            body.as_bytes(),
        )
        .await
    }

    /// `POST /pairings` with a TLV8 body.
    pub async fn pairings(&mut self, items: &[(u8, &[u8])]) -> anyhow::Result<Vec<(u8, Vec<u8>)>> {
        let resp = self
            .request("POST", "/pairings", "application/pairing+tlv8", &tlv(items))
            .await?;
        if resp.status != 200 {
            bail!("/pairings: HTTP {}", resp.status);
        }
        parse(&resp.body)
    }

    /// The next event the accessory sends, as its `characteristics` array.
    pub async fn next_event(&mut self, timeout: Duration) -> anyhow::Result<Value> {
        if let Some(e) = self.events.pop_front() {
            return Ok(e["characteristics"].clone());
        }
        let (is_event, resp) = self.next_message(timeout).await?;
        if !is_event {
            bail!("unexpected response {} with no request", resp.status);
        }
        Ok(resp.json()?["characteristics"].clone())
    }

    /// Whether the accessory has closed the session, waiting up to `timeout` to find out.
    pub async fn closed(&mut self, timeout: Duration) -> bool {
        let mut b = [0u8; 1];
        matches!(
            tokio::time::timeout(timeout, self.stream.read(&mut b)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    async fn next_message(&mut self, timeout: Duration) -> anyhow::Result<(bool, Response)> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            while self.raw.len() >= 2 {
                let len = usize::from(u16::from_le_bytes([self.raw[0], self.raw[1]]));
                if self.raw.len() < 2 + len + 16 {
                    break;
                }
                let frame: Vec<u8> = self.raw.drain(..2 + len + 16).collect();
                let plain = open(
                    &self.from_accessory,
                    nonce_counter(self.received),
                    &frame[..2],
                    &frame[2..],
                )?;
                self.received += 1;
                self.plain.extend(plain);
            }
            if let Some(((is_event, resp), used)) = parse_message(&self.plain)? {
                self.plain.drain(..used);
                return Ok((is_event, resp));
            }
            let n = tokio::time::timeout_at(deadline, self.stream.read_buf(&mut self.raw))
                .await
                .context("timed out waiting for the accessory")??;
            if n == 0 {
                bail!("accessory closed the session");
            }
        }
    }
}

fn request(method: &str, path: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut msg = format!("{method} {path} HTTP/1.1\r\nHost: accessory\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    msg.extend_from_slice(body);
    msg
}

/// Parses one HTTP response or HAP event from the front of `buf`: ((is_event, response), bytes).
fn parse_message(buf: &[u8]) -> anyhow::Result<Option<((bool, Response), usize)>> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..end])?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let is_event = status_line.starts_with("EVENT/1.0");
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("status line")?;
    let mut length = 0;
    let mut content_type = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                length = v.trim().parse()?;
            } else if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_string();
            }
        }
    }
    let total = end + 4 + length;
    if buf.len() < total {
        return Ok(None);
    }
    let body = buf[end + 4..total].to_vec();
    Ok(Some((
        (
            is_event,
            Response {
                status,
                content_type,
                body,
            },
        ),
        total,
    )))
}

/// TLV8, encoded with fragments of at most 255 bytes.
pub fn tlv(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in items {
        if value.is_empty() {
            out.extend([*kind, 0]);
        }
        for chunk in value.chunks(255) {
            out.push(*kind);
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
    }
    out
}

/// Parses TLV8 as Apple's controllers do: consecutive items of the same type are one value, split
/// into pieces, whatever their lengths. Entries of a list must have a separator between them.
pub fn parse(mut data: &[u8]) -> anyhow::Result<Vec<(u8, Vec<u8>)>> {
    let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
    while !data.is_empty() {
        if data.len() < 2 {
            bail!("truncated TLV");
        }
        let (kind, len) = (data[0], usize::from(data[1]));
        let value = data.get(2..2 + len).context("truncated TLV value")?;
        match out.last_mut() {
            Some((k, v)) if *k == kind => v.extend_from_slice(value),
            _ => out.push((kind, value.to_vec())),
        }
        data = &data[2 + len..];
    }
    Ok(out)
}

pub fn get(items: &[(u8, Vec<u8>)], kind: u8) -> Option<Vec<u8>> {
    items
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, v)| v.clone())
}

/// Fails with [`Refused`] if the reply carries an error, or is not at `state`.
fn check(items: &[(u8, Vec<u8>)], state: u8) -> anyhow::Result<()> {
    if let Some(code) = get(items, 7) {
        return Err(Refused {
            state,
            code: code.first().copied().unwrap_or(0),
        }
        .into());
    }
    if get(items, 6).as_deref() != Some(&[state][..]) {
        bail!("expected state {state}");
    }
    Ok(())
}

pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .expect("hkdf");
    out
}

fn nonce_label(label: &[u8; 8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(label);
    n
}

fn nonce_counter(c: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&c.to_le_bytes());
    n
}

pub fn seal(key: &[u8; 32], nonce: [u8; 12], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(&(*key).into())
        .encrypt(&nonce.into(), Payload { msg, aad })
        .expect("encrypt")
}

pub fn open(key: &[u8; 32], nonce: [u8; 12], aad: &[u8], msg: &[u8]) -> anyhow::Result<Vec<u8>> {
    ChaCha20Poly1305::new(&(*key).into())
        .decrypt(&nonce.into(), Payload { msg, aad })
        .map_err(|_| anyhow!("decryption failed"))
}
