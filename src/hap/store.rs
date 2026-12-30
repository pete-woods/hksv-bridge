//! What an accessory must remember across restarts: its identity, its long-term key, and the
//! controllers paired with it. One JSON file per accessory in the state directory, private to its
//! owner and replaced atomically.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::config::SetupCode;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pairing {
    /// The controller's pairing identifier.
    pub id: String,
    /// Its Ed25519 long-term public key.
    #[serde(with = "hex32")]
    pub public_key: [u8; 32],
    pub admin: bool,
}

#[derive(Serialize, Deserialize)]
struct File {
    device_id: String,
    #[serde(with = "hex32")]
    secret_key: [u8; 32],
    config_number: u32,
    /// A hash of the accessory database the config number was last bumped for.
    #[serde(default)]
    database_hash: u64,
    pairings: Vec<Pairing>,
}

/// One accessory's state.
pub struct Store {
    path: PathBuf,
    file: File,
}

impl Store {
    /// Loads `<dir>/<id>.json`, creating a new identity if there is none.
    pub fn open(dir: &Path, id: &str) -> Result<Self, Error> {
        let path = dir.join(format!("{id}.json"));
        match std::fs::read(&path) {
            Ok(bytes) => {
                let file = serde_json::from_slice(&bytes).map_err(|source| Error::Json {
                    path: path.clone(),
                    source,
                })?;
                Ok(Self { path, file })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mac = crate::random::bytes::<6>();
                let store = Self {
                    path,
                    file: File {
                        device_id: mac
                            .iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<Vec<_>>()
                            .join(":"),
                        secret_key: crate::random::bytes::<32>(),
                        config_number: 1,
                        database_hash: 0,
                        pairings: Vec::new(),
                    },
                };
                store.save()?;
                Ok(store)
            }
            Err(source) => Err(Error::Io { path, source }),
        }
    }

    /// The accessory's pairing identifier, a MAC-address-like string that is stable for its life.
    pub fn device_id(&self) -> &str {
        &self.file.device_id
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.file.secret_key)
    }

    /// The `c#` the accessory advertises; it must change whenever the database does.
    pub fn config_number(&self) -> u32 {
        self.file.config_number
    }

    /// Bumps the config number if the database's hash changed since last time.
    pub fn track_database(&mut self, hash: u64) -> Result<(), Error> {
        if self.file.database_hash != hash {
            if self.file.database_hash != 0 {
                self.file.config_number = self.file.config_number.wrapping_add(1).max(1);
            }
            self.file.database_hash = hash;
            self.save()?;
        }
        Ok(())
    }

    pub fn pairings(&self) -> &[Pairing] {
        &self.file.pairings
    }

    pub fn pairing(&self, id: &str) -> Option<&Pairing> {
        self.file.pairings.iter().find(|p| p.id == id)
    }

    pub fn is_paired(&self) -> bool {
        !self.file.pairings.is_empty()
    }

    /// Adds or updates a pairing.
    pub fn add(&mut self, pairing: Pairing) -> Result<(), Error> {
        match self.file.pairings.iter_mut().find(|p| p.id == pairing.id) {
            Some(existing) => existing.admin = pairing.admin,
            None => self.file.pairings.push(pairing),
        }
        self.save()
    }

    /// Removes a pairing. Removing the last admin removes every pairing, as HAP requires.
    pub fn remove(&mut self, id: &str) -> Result<(), Error> {
        self.file.pairings.retain(|p| p.id != id);
        if !self.file.pairings.iter().any(|p| p.admin) {
            self.file.pairings.clear();
        }
        self.save()
    }

    fn save(&self) -> Result<(), Error> {
        let bytes = serde_json::to_vec_pretty(&self.file).map_err(|source| Error::Json {
            path: self.path.clone(),
            source,
        })?;
        write_private(&self.path, &bytes)
    }
}

/// The setup code and setup ID shared by every accessory: from the config, or generated once and
/// kept in `<dir>/setup.json`.
pub fn setup(dir: &Path, configured: Option<&SetupCode>) -> Result<(SetupCode, String), Error> {
    #[derive(Serialize, Deserialize)]
    struct Setup {
        code: String,
        setup_id: String,
    }
    let path = dir.join("setup.json");
    let existing: Option<Setup> = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b).ok(),
        Err(_) => None,
    };
    let stored_code = existing
        .as_ref()
        .and_then(|s| SetupCode::parse(&s.code).ok());
    let setup_id = existing
        .as_ref()
        .map(|s| s.setup_id.clone())
        .filter(|s| s.len() == 4)
        .unwrap_or_else(random_setup_id);
    let code = match (configured, stored_code) {
        (Some(c), _) => c.clone(),
        (None, Some(c)) => c,
        (None, None) => random_code(),
    };
    let setup = Setup {
        code: code.as_str().to_string(),
        setup_id: setup_id.clone(),
    };
    let bytes = serde_json::to_vec_pretty(&setup).map_err(|source| Error::Json {
        path: path.clone(),
        source,
    })?;
    write_private(&path, &bytes)?;
    Ok((code, setup_id))
}

fn random_code() -> SetupCode {
    loop {
        let r = u32::from_le_bytes(crate::random::bytes::<4>()) % 100_000_000;
        let d = format!("{r:08}");
        if let Ok(code) = SetupCode::parse(&format!("{}-{}-{}", &d[..3], &d[3..5], &d[5..])) {
            return code;
        }
    }
}

fn random_setup_id() -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    crate::random::bytes::<4>()
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect()
}

/// Writes `bytes` to `path` via a temporary file, readable only by the owner.
/// Writes `bytes` to `path` atomically, readable only by its owner.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let io = |source| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    let tmp = path.with_extension("json.tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    std::fs::rename(&tmp, path).map_err(io)
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let mut out = [0u8; 32];
        if s.len() != 64 {
            return Err(serde::de::Error::custom("expected 32 bytes of hex"));
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(serde::de::Error::custom)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn keeps_identity_and_pairings() -> Result<()> {
        let dir = tempfile::tempdir().or_fail()?;
        let mut store = Store::open(dir.path(), "front").or_fail()?;
        let id = store.device_id().to_string();
        let key = store.signing_key().verifying_key();
        store
            .add(Pairing {
                id: "controller".into(),
                public_key: [7; 32],
                admin: true,
            })
            .or_fail()?;

        let reopened = Store::open(dir.path(), "front").or_fail()?;
        expect_that!(reopened.device_id(), eq(&id));
        expect_that!(id, contains_regex("^([0-9A-F]{2}:){5}[0-9A-F]{2}$"));
        expect_that!(reopened.signing_key().verifying_key(), eq(key));
        expect_that!(
            reopened.pairing("controller").map(|p| p.public_key),
            some(eq([7; 32]))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("front.json"))
                .map(|m| m.permissions().mode() & 0o777);
            expect_that!(mode.ok(), some(eq(0o600)));
        }
        Ok(())
    }

    #[gtest]
    fn removing_the_last_admin_unpairs() -> Result<()> {
        let dir = tempfile::tempdir().or_fail()?;
        let mut store = Store::open(dir.path(), "front").or_fail()?;
        for (id, admin) in [("admin", true), ("guest", false)] {
            store
                .add(Pairing {
                    id: id.into(),
                    public_key: [1; 32],
                    admin,
                })
                .or_fail()?;
        }

        store.remove("admin").or_fail()?;

        expect_false!(store.is_paired());
        Ok(())
    }

    #[gtest]
    fn bumps_the_config_number_when_the_database_changes() -> Result<()> {
        let dir = tempfile::tempdir().or_fail()?;
        let mut store = Store::open(dir.path(), "front").or_fail()?;
        store.track_database(1).or_fail()?;
        expect_that!(store.config_number(), eq(1));
        store.track_database(1).or_fail()?;
        expect_that!(store.config_number(), eq(1));
        store.track_database(2).or_fail()?;
        expect_that!(store.config_number(), eq(2));
        Ok(())
    }

    #[gtest]
    fn generates_and_keeps_a_setup_code() -> Result<()> {
        let dir = tempfile::tempdir().or_fail()?;
        let (code, setup_id) = setup(dir.path(), None).or_fail()?;
        let (again, again_id) = setup(dir.path(), None).or_fail()?;
        expect_that!(again, eq(&code));
        expect_that!(again_id, eq(&setup_id));
        expect_that!(setup_id, contains_regex("^[0-9A-Z]{4}$"));

        let configured = SetupCode::parse("031-45-154").or_fail()?;
        let (chosen, _) = setup(dir.path(), Some(&configured)).or_fail()?;
        expect_that!(chosen, eq(&configured));
        Ok(())
    }
}
