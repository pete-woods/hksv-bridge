//! SRP-6a as HAP uses it for pair-setup: the 3072-bit group of RFC 5054, SHA-512, with A, B and
//! S padded to the group size, and M1 = H(H(N) xor H(g), H(I), s, A, B, K).

use num_bigint::BigUint;
use sha2::{Digest, Sha512};

/// The group's size in bytes.
const LEN: usize = 384;

/// The 3072-bit prime of RFC 5054 appendix A.
const N_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";
const G: u32 = 5;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Error {
    #[error("invalid public key")]
    PublicKey,
    #[error("wrong setup code")]
    Proof,
}

/// The accessory's side of an SRP exchange.
pub struct Server {
    username: Vec<u8>,
    salt: Vec<u8>,
    v: BigUint,
    b: BigUint,
    public: Vec<u8>,
}

/// The result of a successful exchange.
pub struct Session {
    /// The shared session key, K = H(S).
    pub key: [u8; 64],
    /// The accessory's proof, M2 = H(A, M1, K).
    pub proof: [u8; 64],
}

impl Server {
    /// Starts an exchange for `username` (`Pair-Setup` in HAP) and `password` (the setup code),
    /// with a random salt and private key.
    pub fn new(username: &[u8], password: &[u8]) -> Self {
        let salt = crate::random::bytes::<16>();
        let b = crate::random::bytes::<32>();
        Self::with(username, password, &salt, &b)
    }

    /// Starts an exchange with a given salt and private key, for tests.
    pub fn with(username: &[u8], password: &[u8], salt: &[u8], b: &[u8]) -> Self {
        let n = n();
        let v = BigUint::from(G).modpow(&x(salt, username, password), &n);
        let b = BigUint::from_bytes_be(b);
        let public = (k() * &v + BigUint::from(G).modpow(&b, &n)) % &n;
        Self {
            username: username.to_vec(),
            salt: salt.to_vec(),
            v,
            b,
            public: pad(&public),
        }
    }

    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// B, padded to the group size.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Checks the controller's public key A and proof M1.
    pub fn verify(&self, a_pub: &[u8], m1: &[u8]) -> Result<Session, Error> {
        let n = n();
        let a = BigUint::from_bytes_be(a_pub);
        if (&a % &n) == BigUint::ZERO {
            return Err(Error::PublicKey);
        }
        let u = u(a_pub, &self.public);
        let s = (a * self.v.modpow(&u, &n)).modpow(&self.b, &n);
        let key = hash(&[&pad(&s)]);
        let expected = m1_proof(&self.username, &self.salt, a_pub, &self.public, &key);
        if !constant_time_eq(&expected, m1) {
            return Err(Error::Proof);
        }
        let proof = hash(&[a_pub, &expected, &key]);
        Ok(Session { key, proof })
    }
}

/// The controller's half of an exchange.
pub struct ClientProof {
    /// A, padded to the group size.
    pub public_key: Vec<u8>,
    /// M1.
    pub proof: [u8; 64],
    /// The M2 the server must answer with.
    pub server_proof: [u8; 64],
    /// K.
    pub key: [u8; 64],
}

/// The controller's side, for tests and the test controller: from the server's salt and B, and
/// the private key `a`.
pub fn client(
    username: &[u8],
    password: &[u8],
    salt: &[u8],
    b_pub: &[u8],
    a: &[u8],
) -> Result<ClientProof, Error> {
    let n = n();
    let b = BigUint::from_bytes_be(b_pub);
    if (&b % &n) == BigUint::ZERO {
        return Err(Error::PublicKey);
    }
    let a = BigUint::from_bytes_be(a);
    let a_pub = pad(&BigUint::from(G).modpow(&a, &n));
    let u = u(&a_pub, b_pub);
    let x = x(salt, username, password);
    let gx = BigUint::from(G).modpow(&x, &n);
    let kgx = (k() * gx) % &n;
    // (B - kg^x) mod N, kept non-negative.
    let base = ((&b + &n) - kgx) % &n;
    let s = base.modpow(&(&a + &u * &x), &n);
    let key = hash(&[&pad(&s)]);
    let m1 = m1_proof(username, salt, &a_pub, b_pub, &key);
    let m2 = hash(&[&a_pub, &m1, &key]);
    Ok(ClientProof {
        public_key: a_pub,
        proof: m1,
        server_proof: m2,
        key,
    })
}

fn n() -> BigUint {
    // The constant is valid hex.
    BigUint::parse_bytes(N_HEX.as_bytes(), 16).unwrap_or_default()
}

/// k = H(N, PAD(g)).
fn k() -> BigUint {
    BigUint::from_bytes_be(&hash(&[&pad(&n()), &pad(&BigUint::from(G))]))
}

/// x = H(s, H(I ":" P)).
fn x(salt: &[u8], username: &[u8], password: &[u8]) -> BigUint {
    let inner = hash(&[username, b":", password]);
    BigUint::from_bytes_be(&hash(&[salt, &inner]))
}

/// u = H(PAD(A), PAD(B)).
fn u(a_pub: &[u8], b_pub: &[u8]) -> BigUint {
    let a = pad(&BigUint::from_bytes_be(a_pub));
    let b = pad(&BigUint::from_bytes_be(b_pub));
    BigUint::from_bytes_be(&hash(&[&a, &b]))
}

/// M1 = H(H(N) xor H(g), H(I), s, A, B, K).
fn m1_proof(username: &[u8], salt: &[u8], a_pub: &[u8], b_pub: &[u8], key: &[u8]) -> [u8; 64] {
    let hn = hash(&[&n().to_bytes_be()]);
    let hg = hash(&[&BigUint::from(G).to_bytes_be()]);
    let xor: Vec<u8> = hn.iter().zip(hg.iter()).map(|(a, b)| a ^ b).collect();
    hash(&[&xor, &hash(&[username]), salt, a_pub, b_pub, key])
}

fn hash(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Big-endian, left-padded with zeros to the group size.
fn pad(v: &BigUint) -> Vec<u8> {
    let b = v.to_bytes_be();
    let mut out = vec![0u8; LEN.saturating_sub(b.len())];
    out.extend_from_slice(&b);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use googletest::prelude::*;

    use super::*;

    fn vectors() -> BTreeMap<&'static str, Vec<u8>> {
        include_str!("testdata/srp_vectors.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once(' '))
            .map(|(k, v)| {
                (
                    k,
                    (0..v.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap_or_default())
                        .collect(),
                )
            })
            .collect()
    }

    #[gtest]
    fn matches_hap_test_vectors() -> Result<()> {
        let v = vectors();
        let n = n();

        expect_that!(k().to_bytes_be(), eq(&v["k"]));
        let x = x(&v["s"], &v["I"], &v["p"]);
        expect_that!(x.to_bytes_be(), eq(&v["x"]));

        let server = Server::with(&v["I"], &v["p"], &v["s"], &v["b"]);
        expect_that!(pad(&server.v), eq(&v["v"]));
        expect_that!(server.public_key(), eq(&v["B"][..]));

        let a = BigUint::from_bytes_be(&v["a"]);
        let a_pub = pad(&BigUint::from(G).modpow(&a, &n));
        expect_that!(a_pub, eq(&v["A"]));
        expect_that!(
            pad(&u(&a_pub, server.public_key())),
            eq(&pad(&BigUint::from_bytes_be(&v["u"])))
        );

        let c = client(&v["I"], &v["p"], &v["s"], &v["B"], &v["a"]).or_fail()?;
        expect_that!(c.key.to_vec(), eq(&v["K"]));
        expect_that!(c.proof.to_vec(), eq(&v["M1"]));

        let session = server.verify(&c.public_key, &c.proof).or_fail()?;
        expect_that!(session.key.to_vec(), eq(&v["K"]));
        expect_that!(session.proof, eq(c.server_proof));
        Ok(())
    }

    #[gtest]
    fn refuses_a_wrong_code() -> Result<()> {
        let server = Server::new(b"Pair-Setup", b"031-45-154");
        let c = client(
            b"Pair-Setup",
            b"031-45-155",
            server.salt(),
            server.public_key(),
            &crate::random::bytes::<32>(),
        )
        .or_fail()?;

        expect_that!(
            server.verify(&c.public_key, &c.proof).err(),
            some(eq(&Error::Proof))
        );
        expect_that!(
            server.verify(&[0u8; 384], &c.proof).err(),
            some(eq(&Error::PublicKey))
        );
        Ok(())
    }
}
