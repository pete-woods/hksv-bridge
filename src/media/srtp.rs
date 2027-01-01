//! The sending side of SRTP and SRTCP with AES_CM_128_HMAC_SHA1_80 (RFC 3711), the one suite
//! HomeKit uses: packets are encrypted with AES in counter mode and carry an 80-bit HMAC-SHA1
//! tag. Keys are derived once, with a key derivation rate of 0.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;

/// The bytes a tag adds to each packet.
pub const TAG_LEN: usize = 10;

/// The master key and salt, 16 and 14 bytes, as HomeKit gives them.
#[derive(Clone)]
pub struct MasterKey {
    pub key: [u8; 16],
    pub salt: [u8; 14],
}

impl MasterKey {
    /// From the key and salt concatenated, as SetupEndpoints carries them.
    pub fn from_concatenated(b: &[u8]) -> Option<Self> {
        Some(Self {
            key: b.get(..16)?.try_into().ok()?,
            salt: b.get(16..30)?.try_into().ok()?,
        })
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// Protects one stream's RTP and RTCP.
pub struct Sender {
    rtp: SessionKeys,
    rtcp: SessionKeys,
    /// The rollover counter: how many times the sequence number has wrapped.
    roc: u32,
    last_seq: Option<u16>,
    /// SRTCP's own packet index, 31 bits.
    rtcp_index: u32,
}

impl Sender {
    pub fn new(master: &MasterKey) -> Self {
        Self {
            rtp: SessionKeys::derive(master, 0),
            rtcp: SessionKeys::derive(master, 3),
            roc: 0,
            last_seq: None,
            rtcp_index: 0,
        }
    }

    /// Encrypts an RTP packet and appends its tag. A packet shorter than its header goes
    /// unencrypted.
    pub fn protect_rtp(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut out = packet.to_vec();
        let Some(header) = rtp_header_len(packet) else {
            return out;
        };
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
        if let Some(last) = self.last_seq
            && seq < last
            && last - seq > 0x8000
        {
            self.roc = self.roc.wrapping_add(1);
        }
        self.last_seq = Some(seq);
        let index = (u64::from(self.roc) << 16) | u64::from(seq);
        self.rtp.apply_keystream(ssrc, index, &mut out[header..]);
        let tag = self.rtp.tag(&out, &self.roc.to_be_bytes());
        out.extend_from_slice(&tag);
        out
    }

    /// Encrypts an RTCP packet (or compound packet), appending its index and tag.
    pub fn protect_rtcp(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut out = packet.to_vec();
        if packet.len() < 8 {
            return out;
        }
        let ssrc = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let index = self.rtcp_index;
        self.rtcp_index = (self.rtcp_index + 1) & 0x7fff_ffff;
        self.rtcp
            .apply_keystream(ssrc, u64::from(index), &mut out[8..]);
        // The E flag says the packet is encrypted.
        out.extend_from_slice(&(index | 0x8000_0000).to_be_bytes());
        let tag = self.rtcp.tag(&out, &[]);
        out.extend_from_slice(&tag);
        out
    }
}

/// A direction's session keys, derived from the master key.
struct SessionKeys {
    cipher: Aes128,
    salt: [u8; 14],
    auth: [u8; 20],
}

impl SessionKeys {
    /// `first_label` is 0 for SRTP's keys (0, 1, 2) and 3 for SRTCP's (3, 4, 5).
    fn derive(master: &MasterKey, first_label: u8) -> Self {
        let kdf = Aes128::new(&master.key.into());
        let mut key = [0u8; 16];
        let mut auth = [0u8; 20];
        let mut salt = [0u8; 14];
        derive(&kdf, &master.salt, first_label, &mut key);
        derive(&kdf, &master.salt, first_label + 1, &mut auth);
        derive(&kdf, &master.salt, first_label + 2, &mut salt);
        Self {
            cipher: Aes128::new(&key.into()),
            salt,
            auth,
        }
    }

    /// XORs `data` with the AES-CM keystream for the packet `index` of `ssrc`.
    fn apply_keystream(&self, ssrc: u32, index: u64, data: &mut [u8]) {
        // IV = (salt · 2^16) XOR (SSRC · 2^64) XOR (index · 2^16).
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&self.salt);
        for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
            iv[4 + i] ^= b;
        }
        for (i, b) in index.to_be_bytes()[2..].iter().enumerate() {
            iv[8 + i] ^= b;
        }
        keystream_xor(&self.cipher, iv, data);
    }

    /// HMAC-SHA1 over `authenticated` then `extra`, cut to 80 bits.
    fn tag(&self, authenticated: &[u8], extra: &[u8]) -> [u8; TAG_LEN] {
        // HMAC takes a key of any length, so this cannot fail.
        let mut mac = <Hmac<Sha1> as hmac::KeyInit>::new_from_slice(&self.auth)
            .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
        mac.update(authenticated);
        mac.update(extra);
        let full = mac.finalize().into_bytes();
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&full[..TAG_LEN]);
        tag
    }
}

/// RFC 3711 4.3.1, with a key derivation rate of 0: x = (label · 2^48) XOR salt, and the key is
/// AES-CM's keystream from x · 2^16.
fn derive(kdf: &Aes128, master_salt: &[u8; 14], label: u8, out: &mut [u8]) {
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(master_salt);
    iv[7] ^= label;
    out.fill(0);
    keystream_xor(kdf, iv, out);
}

/// AES in counter mode from `iv`, whose last two bytes count the blocks.
fn keystream_xor(cipher: &Aes128, iv: [u8; 16], data: &mut [u8]) {
    for (n, chunk) in data.chunks_mut(16).enumerate() {
        let mut block = iv;
        let counter = u16::from_be_bytes([iv[14], iv[15]]).wrapping_add(n as u16);
        block[14..].copy_from_slice(&counter.to_be_bytes());
        let mut block = block.into();
        cipher.encrypt_block(&mut block);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= k;
        }
    }
}

/// The length of an RTP packet's header: 12 bytes, the CSRCs, and any extension.
fn rtp_header_len(packet: &[u8]) -> Option<usize> {
    let first = *packet.first()?;
    let mut len = 12 + 4 * usize::from(first & 0x0f);
    if first & 0x10 != 0 {
        let words = packet.get(len + 2..len + 4)?;
        len += 4 + 4 * usize::from(u16::from_be_bytes([words[0], words[1]]));
    }
    (len <= packet.len()).then_some(len)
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

    /// RFC 3711, appendix B.2.
    #[gtest]
    fn produces_the_aes_cm_keystream() {
        let cipher = Aes128::new(&unhex::<16>("2B7E151628AED2A6ABF7158809CF4F3C").into());
        let mut keystream = [0u8; 48];
        keystream_xor(
            &cipher,
            unhex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000"),
            &mut keystream,
        );
        expect_that!(
            keystream,
            eq(unhex::<48>(
                "E03EAD0935C95E80E166B16DD92B4EB4D23513162B02D0F72A43A2FE4A5F97AB41E95B3BB0A2E8DD477901E4FCA894C0"
            ))
        );
    }

    /// RFC 3711, appendix B.3.
    #[gtest]
    fn derives_the_session_keys() {
        let keys = SessionKeys::derive(
            &MasterKey {
                key: unhex("E1F97A0D3E018BE0D64FA32C06DE4139"),
                salt: unhex("0EC675AD498AFEEBB6960B3AABE6"),
            },
            0,
        );
        expect_that!(keys.salt, eq(unhex::<14>("30CBBC08863D8C85D49DB34A9AE1")));
        expect_that!(
            keys.auth,
            eq(unhex::<20>("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"))
        );
        let mut cipher_key = [0u8; 16];
        derive(
            &Aes128::new(&unhex::<16>("E1F97A0D3E018BE0D64FA32C06DE4139").into()),
            &unhex("0EC675AD498AFEEBB6960B3AABE6"),
            0,
            &mut cipher_key,
        );
        expect_that!(
            cipher_key,
            eq(unhex::<16>("C61E7A93744F39EE10734AFE3FF7A087"))
        );
    }

    #[gtest]
    fn leaves_the_header_clear_and_adds_a_tag() {
        let master = MasterKey {
            key: [7; 16],
            salt: [9; 14],
        };
        let mut sender = Sender::new(&master);
        let packet = [
            0x80, 0x60, 0x00, 0x01, 0, 0, 0, 1, 0, 0, 0, 42, b'h', b'e', b'l', b'l', b'o',
        ];
        let protected = sender.protect_rtp(&packet);
        expect_that!(protected.len(), eq(packet.len() + TAG_LEN));
        expect_that!(protected[..12].to_vec(), eq(packet[..12].to_vec()));
        expect_that!(protected[12..17].to_vec(), not(eq(packet[12..17].to_vec())));

        let again = Sender::new(&master).protect_rtp(&packet);
        expect_that!(again, eq(&protected), "the same keys give the same packet");
    }

    #[gtest]
    fn counts_sequence_number_rollovers() {
        let master = MasterKey {
            key: [7; 16],
            salt: [9; 14],
        };
        let packet = |seq: u16| {
            let mut p = vec![0x80, 0x60];
            p.extend_from_slice(&seq.to_be_bytes());
            p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 42, 1, 2, 3, 4]);
            p
        };
        let mut sender = Sender::new(&master);
        let before = sender.protect_rtp(&packet(1));
        sender.protect_rtp(&packet(0xffff));
        let after = sender.protect_rtp(&packet(1));
        expect_that!(sender.roc, eq(1));
        expect_that!(
            after,
            not(eq(&before)),
            "the same sequence number after a wrap is a different packet"
        );
    }

    #[gtest]
    fn marks_srtcp_as_encrypted_with_its_index() {
        let master = MasterKey {
            key: [7; 16],
            salt: [9; 14],
        };
        let mut sender = Sender::new(&master);
        let report = [0x80, 200, 0, 6, 0, 0, 0, 42, 1, 2, 3, 4, 5, 6, 7, 8];
        let first = sender.protect_rtcp(&report);
        let second = sender.protect_rtcp(&report);
        expect_that!(first.len(), eq(report.len() + 4 + TAG_LEN));
        expect_that!(first[..8].to_vec(), eq(report[..8].to_vec()));
        expect_that!(first[16..20].to_vec(), eq(vec![0x80, 0, 0, 0]));
        expect_that!(second[16..20].to_vec(), eq(vec![0x80, 0, 0, 1]));
    }
}
