//! HAP's cryptographic building blocks: HKDF-SHA-512 and ChaCha20-Poly1305 with HAP's nonces.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::Sha512;

#[derive(Debug, thiserror::Error)]
#[error("decryption failed")]
pub struct Error;

/// HKDF-SHA-512 of `ikm`, 32 bytes, as HAP derives every key.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA-512 output length.
    let _ = Hkdf::<Sha512>::new(Some(salt), ikm).expand(info, &mut out);
    out
}

/// The 12-byte nonce for a pairing message, e.g. `PS-Msg05`: four zero bytes, then the label.
pub fn label_nonce(label: &[u8; 8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(label);
    n
}

/// The 12-byte nonce for message `counter` of a session: four zero bytes, then the counter,
/// little-endian.
pub fn counter_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

/// Encrypts `msg`, appending the 16-byte tag.
pub fn seal(key: &[u8; 32], nonce: [u8; 12], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    // Encryption only fails for messages beyond ChaCha20's 256 GiB limit.
    cipher
        .encrypt(&Nonce::from(nonce), Payload { msg, aad })
        .unwrap_or_default()
}

/// Decrypts and authenticates `ciphertext`, which ends in its 16-byte tag.
pub fn open(
    key: &[u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error)
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn matches_rfc8439_aead_vector() -> Result<()> {
        // RFC 8439 section 2.8.2.
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [
            0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let sealed = seal(&key, nonce, &aad, msg);

        expect_that!(hex(&sealed[..16]), eq("d31a8d34648e60db7b86afbc53ef7ec2"));
        expect_that!(
            hex(&sealed[sealed.len() - 16..]),
            eq("1ae10b594f09e26a7e902ecbd0600691")
        );
        expect_that!(open(&key, nonce, &aad, &sealed).or_fail()?, eq(&msg[..]));
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        expect_that!(open(&key, nonce, &aad, &tampered), err(anything()));
        Ok(())
    }

    #[gtest]
    fn builds_hap_nonces() {
        expect_that!(
            label_nonce(b"PS-Msg05"),
            eq([0, 0, 0, 0, b'P', b'S', b'-', b'M', b's', b'g', b'0', b'5'])
        );
        expect_that!(counter_nonce(258), eq([0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0]));
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
