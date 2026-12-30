//! An SRTP receiver for AES_CM_128_HMAC_SHA1_80 (RFC 3711), written for the tests so a stream the
//! bridge sends is checked by code that shares nothing with how it was made, and an H.264 RTP
//! depacketiser (RFC 6184) to look inside.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use anyhow::{bail, ensure};
use hmac::{Hmac, Mac};
use sha1::Sha1;

const TAG: usize = 10;

pub struct Receiver {
    cipher: Aes128,
    auth: [u8; 20],
    salt: [u8; 14],
    roc: u32,
    last_seq: Option<u16>,
}

/// A decrypted RTP packet.
#[derive(Debug, Clone)]
pub struct Packet {
    pub payload_type: u8,
    pub marker: bool,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub payload: Vec<u8>,
}

impl Receiver {
    /// A receiver for the master key (16 bytes) and salt (14 bytes).
    pub fn new(master_key: &[u8; 16], master_salt: &[u8; 14]) -> Self {
        let (enc, auth, salt) = session_keys(master_key, master_salt);
        Self {
            cipher: Aes128::new(&enc.into()),
            auth,
            salt,
            roc: 0,
            last_seq: None,
        }
    }

    /// Authenticates and decrypts one SRTP packet.
    pub fn open(&mut self, packet: &[u8]) -> anyhow::Result<Packet> {
        ensure!(
            packet.len() >= 12 + TAG,
            "packet too short: {} bytes",
            packet.len()
        );
        ensure!(packet[0] >> 6 == 2, "not RTP version 2");
        let cc = usize::from(packet[0] & 0x0f);
        let mut header = 12 + 4 * cc;
        if packet[0] & 0x10 != 0 {
            ensure!(
                packet.len() >= header + 4 + TAG,
                "truncated header extension"
            );
            let words = u16::from_be_bytes([packet[header + 2], packet[header + 3]]);
            header += 4 + 4 * usize::from(words);
        }
        ensure!(packet.len() >= header + TAG, "truncated packet");
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
        let roc = match self.last_seq {
            Some(last) if seq < last && last - seq > 0x8000 => self.roc + 1,
            _ => self.roc,
        };

        let (authenticated, tag) = packet.split_at(packet.len() - TAG);
        let mut mac = <Hmac<Sha1> as hmac::KeyInit>::new_from_slice(&self.auth)?;
        mac.update(authenticated);
        mac.update(&roc.to_be_bytes());
        let want = mac.finalize().into_bytes();
        if want[..TAG] != *tag {
            bail!("authentication tag does not match (seq {seq})");
        }
        self.roc = roc;
        self.last_seq = Some(seq);

        let index = (u64::from(roc) << 16) | u64::from(seq);
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&self.salt);
        for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
            iv[4 + i] ^= b;
        }
        for (i, b) in index.to_be_bytes()[2..].iter().enumerate() {
            iv[8 + i] ^= b;
        }
        let mut payload = authenticated[header..].to_vec();
        let mut stream = vec![0u8; payload.len()];
        keystream(&self.cipher, iv, &mut stream);
        for (p, k) in payload.iter_mut().zip(stream) {
            *p ^= k;
        }
        Ok(Packet {
            payload_type: packet[1] & 0x7f,
            marker: packet[1] & 0x80 != 0,
            seq,
            timestamp: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
            ssrc,
            payload,
        })
    }
}

/// The session encryption key, authentication key and salt, for a key derivation rate of 0.
fn session_keys(master_key: &[u8; 16], master_salt: &[u8; 14]) -> ([u8; 16], [u8; 20], [u8; 14]) {
    let master = Aes128::new(&(*master_key).into());
    let derive = |label: u8, out: &mut [u8]| {
        let mut x = [0u8; 16];
        x[..14].copy_from_slice(master_salt);
        x[7] ^= label;
        keystream(&master, x, out);
    };
    let mut enc = [0u8; 16];
    let mut auth = [0u8; 20];
    let mut salt = [0u8; 14];
    derive(0, &mut enc);
    derive(1, &mut auth);
    derive(2, &mut salt);
    (enc, auth, salt)
}

/// Whether `packet` is RTCP rather than RTP, when both arrive on one port (RFC 5761).
pub fn is_rtcp(packet: &[u8]) -> bool {
    packet.len() >= 2 && (200..=206).contains(&packet[1])
}

/// The H.264 NAL units that start in an RTP payload: (type, the unit's bytes from its header,
/// which for a fragment is only the first piece).
pub fn nal_units(payload: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let Some(&first) = payload.first() else {
        return Vec::new();
    };
    match first & 0x1f {
        1..=23 => vec![(first & 0x1f, payload.to_vec())],
        24 => {
            let mut out = Vec::new();
            let mut rest = &payload[1..];
            while rest.len() >= 2 {
                let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                if rest.len() < 2 + len || len == 0 {
                    break;
                }
                let unit = &rest[2..2 + len];
                out.push((unit[0] & 0x1f, unit.to_vec()));
                rest = &rest[2 + len..];
            }
            out
        }
        28 if payload.len() >= 2 && payload[1] & 0x80 != 0 => {
            let kind = payload[1] & 0x1f;
            let mut unit = vec![(first & 0xe0) | kind];
            unit.extend_from_slice(&payload[2..]);
            vec![(kind, unit)]
        }
        _ => Vec::new(),
    }
}

/// AES in counter mode from `iv`, whose last two bytes count blocks.
fn keystream(cipher: &Aes128, iv: [u8; 16], out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(16).enumerate() {
        let mut block = iv;
        let counter = u16::from_be_bytes([iv[14], iv[15]]).wrapping_add(i as u16);
        block[14..].copy_from_slice(&counter.to_be_bytes());
        let mut block = block.into();
        cipher.encrypt_block(&mut block);
        let block: [u8; 16] = block.into();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or_default();
        }
        out
    }

    /// RFC 3711, appendix B.3.
    #[gtest]
    fn derives_session_keys() {
        let (enc, auth, salt) = session_keys(
            &unhex("E1F97A0D3E018BE0D64FA32C06DE4139"),
            &unhex("0EC675AD498AFEEBB6960B3AABE6"),
        );
        expect_that!(enc, eq(unhex::<16>("C61E7A93744F39EE10734AFE3FF7A087")));
        expect_that!(salt, eq(unhex::<14>("30CBBC08863D8C85D49DB34A9AE1")));
        expect_that!(
            auth,
            eq(unhex::<20>("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"))
        );
    }
}
