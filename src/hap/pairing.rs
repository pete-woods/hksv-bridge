//! Pair-setup, pair-verify and pairing management: HAP's pairing protocol.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};

use super::crypto::{self, hkdf, label_nonce};
use super::srp;
use super::store::{Pairing, Store};
use super::tlv8::{Items, Writer};
use crate::config::SetupCode;

/// TLV types.
pub mod tag {
    pub const METHOD: u8 = 0x00;
    pub const IDENTIFIER: u8 = 0x01;
    pub const SALT: u8 = 0x02;
    pub const PUBLIC_KEY: u8 = 0x03;
    pub const PROOF: u8 = 0x04;
    pub const ENCRYPTED_DATA: u8 = 0x05;
    pub const STATE: u8 = 0x06;
    pub const ERROR: u8 = 0x07;
    pub const SIGNATURE: u8 = 0x0a;
    pub const PERMISSIONS: u8 = 0x0b;
}

/// Error codes.
pub mod error {
    pub const UNKNOWN: u8 = 0x01;
    pub const AUTHENTICATION: u8 = 0x02;
    pub const MAX_TRIES: u8 = 0x05;
    pub const UNAVAILABLE: u8 = 0x06;
    pub const BUSY: u8 = 0x07;
}

/// Pair-setup attempts allowed before the accessory refuses more, as HAP requires.
const MAX_TRIES: u32 = 100;

/// What every connection to one accessory shares about pairing.
pub struct Identity {
    pub store: Mutex<Store>,
    setup_code: SetupCode,
    failed_attempts: AtomicU32,
    /// The connection running a pair-setup, if any: only one may at a time.
    setup_owner: Mutex<Option<u64>>,
}

impl Identity {
    pub fn new(store: Store, setup_code: SetupCode) -> Self {
        Self {
            store: Mutex::new(store),
            setup_code,
            failed_attempts: AtomicU32::new(0),
            setup_owner: Mutex::new(None),
        }
    }

    pub fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Frees the pair-setup slot if `connection` holds it, e.g. when it disconnects.
    pub fn release_setup(&self, connection: u64) {
        let mut owner = self.setup_owner.lock().unwrap_or_else(|e| e.into_inner());
        if *owner == Some(connection) {
            *owner = None;
        }
    }
}

/// One connection's pair-setup in progress.
#[derive(Default)]
pub struct PairSetup {
    srp: Option<srp::Server>,
    key: Option<[u8; 64]>,
}

/// The outcome of a pair-setup step.
pub enum SetupOutcome {
    Reply(Vec<u8>),
    /// The final reply: the controller is now paired.
    Paired(Vec<u8>, String),
}

impl PairSetup {
    pub fn handle(&mut self, body: &[u8], identity: &Identity, connection: u64) -> SetupOutcome {
        let req = match Items::parse(body) {
            Ok(r) => r,
            Err(_) => return SetupOutcome::Reply(fail(2, error::UNKNOWN)),
        };
        match req.u8(tag::STATE) {
            Some(1) => SetupOutcome::Reply(self.m1(identity, connection)),
            Some(3) => SetupOutcome::Reply(self.m3(&req, identity, connection)),
            Some(5) => match self.m5(&req, identity) {
                Ok((reply, controller)) => {
                    identity.release_setup(connection);
                    SetupOutcome::Paired(reply, controller)
                }
                Err(code) => {
                    identity.release_setup(connection);
                    SetupOutcome::Reply(fail(6, code))
                }
            },
            other => {
                SetupOutcome::Reply(fail(other.unwrap_or(1).saturating_add(1), error::UNKNOWN))
            }
        }
    }

    /// M1 → M2: the salt and our SRP public key.
    fn m1(&mut self, identity: &Identity, connection: u64) -> Vec<u8> {
        if identity.store().is_paired() {
            return fail(2, error::UNAVAILABLE);
        }
        if identity.failed_attempts.load(Ordering::Relaxed) >= MAX_TRIES {
            return fail(2, error::MAX_TRIES);
        }
        {
            let mut owner = identity
                .setup_owner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match *owner {
                Some(other) if other != connection => return fail(2, error::BUSY),
                _ => *owner = Some(connection),
            }
        }
        let server = srp::Server::new(b"Pair-Setup", identity.setup_code.as_str().as_bytes());
        let reply = Writer::new()
            .u8(tag::STATE, 2)
            .bytes(tag::SALT, server.salt())
            .bytes(tag::PUBLIC_KEY, server.public_key())
            .finish();
        self.srp = Some(server);
        self.key = None;
        reply
    }

    /// M3 → M4: check the controller's proof, and send ours.
    fn m3(&mut self, req: &Items, identity: &Identity, connection: u64) -> Vec<u8> {
        let (Some(server), Some(a_pub), Some(proof)) =
            (&self.srp, req.get(tag::PUBLIC_KEY), req.get(tag::PROOF))
        else {
            return fail(4, error::UNKNOWN);
        };
        match server.verify(a_pub, proof) {
            Ok(session) => {
                self.key = Some(session.key);
                Writer::new()
                    .u8(tag::STATE, 4)
                    .bytes(tag::PROOF, &session.proof)
                    .finish()
            }
            Err(_) => {
                identity.failed_attempts.fetch_add(1, Ordering::Relaxed);
                identity.release_setup(connection);
                self.srp = None;
                fail(4, error::AUTHENTICATION)
            }
        }
    }

    /// M5 → M6: exchange long-term keys, signed with keys derived from the SRP session.
    fn m5(&mut self, req: &Items, identity: &Identity) -> Result<(Vec<u8>, String), u8> {
        let key = self.key.take().ok_or(error::UNKNOWN)?;
        let encrypted = req.get(tag::ENCRYPTED_DATA).ok_or(error::UNKNOWN)?;
        let enc_key = hkdf(&key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info");
        let plain = crypto::open(&enc_key, label_nonce(b"PS-Msg05"), &[], encrypted)
            .map_err(|_| error::AUTHENTICATION)?;
        let sub = Items::parse(&plain).map_err(|_| error::UNKNOWN)?;
        let controller = sub.get(tag::IDENTIFIER).ok_or(error::UNKNOWN)?;
        let ltpk: [u8; 32] = sub
            .get(tag::PUBLIC_KEY)
            .and_then(|k| k.try_into().ok())
            .ok_or(error::UNKNOWN)?;
        let signature = sub
            .get(tag::SIGNATURE)
            .and_then(|s| Signature::from_slice(s).ok())
            .ok_or(error::UNKNOWN)?;

        let x = hkdf(
            &key,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        );
        let info = [&x[..], controller, &ltpk].concat();
        VerifyingKey::from_bytes(&ltpk)
            .and_then(|vk| vk.verify(&info, &signature))
            .map_err(|_| error::AUTHENTICATION)?;

        let controller = String::from_utf8_lossy(controller).into_owned();
        let (device_id, signing) = {
            let mut store = identity.store();
            store
                .add(Pairing {
                    id: controller.clone(),
                    public_key: ltpk,
                    admin: true,
                })
                .map_err(|e| {
                    tracing::error!(error = %e, "saving pairing");
                    error::UNKNOWN
                })?;
            (store.device_id().to_string(), store.signing_key())
        };

        let x = hkdf(
            &key,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        );
        let public = signing.verifying_key().to_bytes();
        let info = [&x[..], device_id.as_bytes(), &public].concat();
        let sub = Writer::new()
            .bytes(tag::IDENTIFIER, device_id.as_bytes())
            .bytes(tag::PUBLIC_KEY, &public)
            .bytes(tag::SIGNATURE, &signing.sign(&info).to_bytes())
            .finish();
        let sealed = crypto::seal(&enc_key, label_nonce(b"PS-Msg06"), &[], &sub);
        let reply = Writer::new()
            .u8(tag::STATE, 6)
            .bytes(tag::ENCRYPTED_DATA, &sealed)
            .finish();
        Ok((reply, controller))
    }
}

/// The keys of a verified session.
pub struct Verified {
    pub controller: String,
    /// Encrypts what the accessory sends.
    pub read_key: [u8; 32],
    /// Decrypts what the controller sends.
    pub write_key: [u8; 32],
    pub shared_secret: [u8; 32],
}

/// One connection's pair-verify in progress.
#[derive(Default)]
pub struct PairVerify {
    pending: Option<Pending>,
}

struct Pending {
    shared: [u8; 32],
    accessory_public: [u8; 32],
    controller_public: [u8; 32],
    session_key: [u8; 32],
}

pub enum VerifyOutcome {
    Reply(Vec<u8>),
    /// The final reply; once it is sent, the session is encrypted with these keys.
    Verified(Vec<u8>, Verified),
}

impl PairVerify {
    pub fn handle(&mut self, body: &[u8], identity: &Identity) -> VerifyOutcome {
        let req = match Items::parse(body) {
            Ok(r) => r,
            Err(_) => return VerifyOutcome::Reply(fail(2, error::UNKNOWN)),
        };
        match req.u8(tag::STATE) {
            Some(1) => VerifyOutcome::Reply(self.m1(&req, identity)),
            Some(3) => match self.m3(&req, identity) {
                Ok(v) => VerifyOutcome::Verified(Writer::new().u8(tag::STATE, 4).finish(), v),
                Err(code) => VerifyOutcome::Reply(fail(4, code)),
            },
            _ => VerifyOutcome::Reply(fail(2, error::UNKNOWN)),
        }
    }

    /// M1 → M2: an ephemeral key exchange, signed with our long-term key.
    fn m1(&mut self, req: &Items, identity: &Identity) -> Vec<u8> {
        let Some(controller_public) = req
            .get(tag::PUBLIC_KEY)
            .and_then(|k| <[u8; 32]>::try_from(k).ok())
        else {
            return fail(2, error::UNKNOWN);
        };
        let secret = StaticSecret::from(crate::random::bytes::<32>());
        let accessory_public = PublicKey::from(&secret).to_bytes();
        let shared = secret
            .diffie_hellman(&PublicKey::from(controller_public))
            .to_bytes();
        let (device_id, signing): (String, SigningKey) = {
            let store = identity.store();
            (store.device_id().to_string(), store.signing_key())
        };
        let info = [
            &accessory_public[..],
            device_id.as_bytes(),
            &controller_public,
        ]
        .concat();
        let sub = Writer::new()
            .bytes(tag::IDENTIFIER, device_id.as_bytes())
            .bytes(tag::SIGNATURE, &signing.sign(&info).to_bytes())
            .finish();
        let session_key = hkdf(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        );
        let sealed = crypto::seal(&session_key, label_nonce(b"PV-Msg02"), &[], &sub);
        self.pending = Some(Pending {
            shared,
            accessory_public,
            controller_public,
            session_key,
        });
        Writer::new()
            .u8(tag::STATE, 2)
            .bytes(tag::PUBLIC_KEY, &accessory_public)
            .bytes(tag::ENCRYPTED_DATA, &sealed)
            .finish()
    }

    /// M3 → M4: check the controller is one we are paired with.
    fn m3(&mut self, req: &Items, identity: &Identity) -> Result<Verified, u8> {
        let p = self.pending.take().ok_or(error::UNKNOWN)?;
        let encrypted = req.get(tag::ENCRYPTED_DATA).ok_or(error::UNKNOWN)?;
        let plain = crypto::open(&p.session_key, label_nonce(b"PV-Msg03"), &[], encrypted)
            .map_err(|_| error::AUTHENTICATION)?;
        let sub = Items::parse(&plain).map_err(|_| error::UNKNOWN)?;
        let controller = sub.get(tag::IDENTIFIER).ok_or(error::UNKNOWN)?;
        let signature = sub
            .get(tag::SIGNATURE)
            .and_then(|s| Signature::from_slice(s).ok())
            .ok_or(error::UNKNOWN)?;
        let controller = String::from_utf8_lossy(controller).into_owned();
        let ltpk = identity
            .store()
            .pairing(&controller)
            .map(|p| p.public_key)
            .ok_or(error::AUTHENTICATION)?;
        let info = [
            &p.controller_public[..],
            controller.as_bytes(),
            &p.accessory_public,
        ]
        .concat();
        VerifyingKey::from_bytes(&ltpk)
            .and_then(|vk| vk.verify(&info, &signature))
            .map_err(|_| error::AUTHENTICATION)?;
        Ok(Verified {
            controller,
            read_key: hkdf(&p.shared, b"Control-Salt", b"Control-Read-Encryption-Key"),
            write_key: hkdf(&p.shared, b"Control-Salt", b"Control-Write-Encryption-Key"),
            shared_secret: p.shared,
        })
    }
}

/// What a `/pairings` request did, for the server to act on.
pub enum PairingsOutcome {
    Reply(Vec<u8>),
    /// A pairing was removed: its connections must close once the reply is sent.
    Removed(Vec<u8>, String),
}

/// Handles `/pairings` for an admin controller: add (3), remove (4) and list (5).
pub fn pairings(body: &[u8], identity: &Identity, is_admin: bool) -> PairingsOutcome {
    let Ok(req) = Items::parse(body) else {
        return PairingsOutcome::Reply(fail(2, error::UNKNOWN));
    };
    if !is_admin {
        return PairingsOutcome::Reply(fail(2, error::AUTHENTICATION));
    }
    let mut store = identity.store();
    match req.u8(tag::METHOD) {
        Some(3) => {
            let (Some(id), Some(key)) = (
                req.get(tag::IDENTIFIER),
                req.get(tag::PUBLIC_KEY)
                    .and_then(|k| <[u8; 32]>::try_from(k).ok()),
            ) else {
                return PairingsOutcome::Reply(fail(2, error::UNKNOWN));
            };
            let id = String::from_utf8_lossy(id).into_owned();
            if store.pairing(&id).is_some_and(|p| p.public_key != key) {
                return PairingsOutcome::Reply(fail(2, error::UNKNOWN));
            }
            let admin = req.u8(tag::PERMISSIONS) == Some(1);
            match store.add(Pairing {
                id,
                public_key: key,
                admin,
            }) {
                Ok(()) => PairingsOutcome::Reply(Writer::new().u8(tag::STATE, 2).finish()),
                Err(_) => PairingsOutcome::Reply(fail(2, error::UNKNOWN)),
            }
        }
        Some(4) => {
            let Some(id) = req.get(tag::IDENTIFIER) else {
                return PairingsOutcome::Reply(fail(2, error::UNKNOWN));
            };
            let id = String::from_utf8_lossy(id).into_owned();
            match store.remove(&id) {
                Ok(()) => PairingsOutcome::Removed(Writer::new().u8(tag::STATE, 2).finish(), id),
                Err(_) => PairingsOutcome::Reply(fail(2, error::UNKNOWN)),
            }
        }
        Some(5) => {
            let mut w = Writer::new().u8(tag::STATE, 2);
            for (i, p) in store.pairings().iter().enumerate() {
                if i > 0 {
                    w = w.separator();
                }
                w = w
                    .bytes(tag::IDENTIFIER, p.id.as_bytes())
                    .bytes(tag::PUBLIC_KEY, &p.public_key)
                    .u8(tag::PERMISSIONS, u8::from(p.admin));
            }
            PairingsOutcome::Reply(w.finish())
        }
        _ => PairingsOutcome::Reply(fail(2, error::UNKNOWN)),
    }
}

fn fail(state: u8, code: u8) -> Vec<u8> {
    Writer::new()
        .u8(tag::STATE, state)
        .u8(tag::ERROR, code)
        .finish()
}
