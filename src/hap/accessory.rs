//! The accessory database: services and characteristics, their values, and the handlers that
//! read and write the ones backed by live state.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::sync::broadcast;

/// HAP status codes for characteristic operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    InsufficientPrivileges = -70401,
    Communication = -70402,
    Busy = -70403,
    ReadOnly = -70404,
    WriteOnly = -70405,
    NotificationNotSupported = -70406,
    OutOfResources = -70407,
    Timeout = -70408,
    NotFound = -70409,
    InvalidValue = -70410,
    InsufficientAuthorization = -70411,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Bool,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Int,
    Float,
    String,
    Tlv8,
    Data,
}

impl Format {
    fn as_str(self) -> &'static str {
        match self {
            Format::Bool => "bool",
            Format::Uint8 => "uint8",
            Format::Uint16 => "uint16",
            Format::Uint32 => "uint32",
            Format::Uint64 => "uint64",
            Format::Int => "int",
            Format::Float => "float",
            Format::String => "string",
            Format::Tlv8 => "tlv8",
            Format::Data => "data",
        }
    }
}

/// Characteristic permissions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub events: bool,
    /// The write's response carries a value (`wr`).
    pub write_response: bool,
    pub hidden: bool,
}

impl Perms {
    pub const R: Perms = Perms {
        read: true,
        write: false,
        events: false,
        write_response: false,
        hidden: false,
    };
    pub const RE: Perms = Perms {
        read: true,
        write: false,
        events: true,
        write_response: false,
        hidden: false,
    };
    pub const W: Perms = Perms {
        read: false,
        write: true,
        events: false,
        write_response: false,
        hidden: false,
    };
    pub const RW: Perms = Perms {
        read: true,
        write: true,
        events: false,
        write_response: false,
        hidden: false,
    };
    pub const RWE: Perms = Perms {
        read: true,
        write: true,
        events: true,
        write_response: false,
        hidden: false,
    };
    /// Read and write, with the write's response carrying a value.
    pub const RWR: Perms = Perms {
        read: true,
        write: true,
        events: false,
        write_response: true,
        hidden: false,
    };

    fn list(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.read {
            out.push("pr");
        }
        if self.write {
            out.push("pw");
        }
        if self.events {
            out.push("ev");
        }
        if self.write_response {
            out.push("wr");
        }
        if self.hidden {
            out.push("hd");
        }
        out
    }
}

/// Who is asking: passed to handlers.
#[derive(Debug, Clone)]
pub struct Context {
    /// The connection, unique for the life of the process.
    pub connection: u64,
    pub controller: String,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    /// The pair-verify shared secret, from which the HomeKit Data Stream's keys are derived.
    pub shared_secret: [u8; 32],
}

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type ReadFn = Arc<dyn Fn(Context) -> BoxFuture<Result<Value, Status>> + Send + Sync>;
type WriteFn =
    Arc<dyn Fn(Value, Context) -> BoxFuture<Result<Option<Value>, Status>> + Send + Sync>;

pub struct Characteristic {
    pub iid: u64,
    /// The type, in HAP's short form for Apple-defined types (e.g. `23` for Name).
    pub kind: &'static str,
    pub format: Format,
    pub perms: Perms,
    pub value: Option<Value>,
    pub meta: BTreeMap<&'static str, Value>,
    read: Option<ReadFn>,
    write: Option<WriteFn>,
}

impl Characteristic {
    pub fn new(kind: &'static str, format: Format, perms: Perms) -> Self {
        Self {
            iid: 0,
            kind,
            format,
            perms,
            value: None,
            meta: BTreeMap::new(),
            read: None,
            write: None,
        }
    }

    pub fn value(mut self, v: impl Into<Value>) -> Self {
        self.value = Some(v.into());
        self
    }

    /// Adds metadata: `minValue`, `maxValue`, `minStep`, `maxLen`, `valid-values`, `unit`...
    pub fn meta(mut self, key: &'static str, v: impl Into<Value>) -> Self {
        self.meta.insert(key, v.into());
        self
    }

    /// Reads come from `f` rather than the stored value.
    pub fn on_read<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, Status>> + Send + 'static,
    {
        self.read = Some(Arc::new(move |c| Box::pin(f(c))));
        self
    }

    /// Writes go to `f`, which returns the value for a write response, if any. Without a write
    /// handler, a write stores the value.
    pub fn on_write<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(Value, Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<Value>, Status>> + Send + 'static,
    {
        self.write = Some(Arc::new(move |v, c| Box::pin(f(v, c))));
        self
    }
}

pub struct Service {
    pub iid: u64,
    pub kind: &'static str,
    pub primary: bool,
    pub hidden: bool,
    /// A name other services link to this one by.
    pub tag: Option<&'static str>,
    /// The tags of linked services.
    pub links: Vec<&'static str>,
    /// The iids of linked services, resolved from `links`.
    linked: Vec<u64>,
    pub characteristics: Vec<Characteristic>,
}

impl Service {
    pub fn new(kind: &'static str) -> Self {
        Self {
            iid: 0,
            kind,
            primary: false,
            hidden: false,
            tag: None,
            links: Vec::new(),
            linked: Vec::new(),
            characteristics: Vec::new(),
        }
    }

    pub fn primary(mut self) -> Self {
        self.primary = true;
        self
    }

    pub fn hidden(mut self) -> Self {
        self.hidden = true;
        self
    }

    pub fn tag(mut self, tag: &'static str) -> Self {
        self.tag = Some(tag);
        self
    }

    pub fn link(mut self, tag: &'static str) -> Self {
        self.links.push(tag);
        self
    }

    pub fn with(mut self, c: Characteristic) -> Self {
        self.characteristics.push(c);
        self
    }
}

/// A characteristic's value changed.
#[derive(Debug, Clone)]
pub struct Change {
    pub aid: u64,
    pub iid: u64,
    pub value: Value,
    /// The connection whose write caused it, which is not told about its own change.
    pub origin: Option<u64>,
}

/// One accessory's services, with instance IDs assigned, and the current values.
pub struct Database {
    pub aid: u64,
    services: Vec<Service>,
    values: Mutex<BTreeMap<u64, Value>>,
    changes: broadcast::Sender<Change>,
}

/// A handle for setting a characteristic's value from outside, e.g. motion.
#[derive(Clone)]
pub struct Handle {
    db: Arc<Database>,
    pub iid: u64,
}

impl Handle {
    pub fn set(&self, v: impl Into<Value>) {
        self.db.set(self.iid, v.into(), None);
    }
}

impl Database {
    /// Builds the database, numbering services and characteristics from 1 in order.
    pub fn new(mut services: Vec<Service>) -> Arc<Self> {
        let mut next = 1;
        let mut values = BTreeMap::new();
        for s in &mut services {
            s.iid = next;
            next += 1;
            for c in &mut s.characteristics {
                c.iid = next;
                next += 1;
                if let Some(v) = &c.value {
                    values.insert(c.iid, v.clone());
                }
            }
        }
        let tags: BTreeMap<&str, u64> = services
            .iter()
            .filter_map(|s| s.tag.map(|t| (t, s.iid)))
            .collect();
        for s in &mut services {
            s.linked = s
                .links
                .iter()
                .filter_map(|t| tags.get(t).copied())
                .collect();
        }
        let (changes, _) = broadcast::channel(64);
        Arc::new(Self {
            aid: 1,
            services,
            values: Mutex::new(values),
            changes,
        })
    }

    /// The iid of the first characteristic of `kind` in the first service of `service`.
    pub fn find(&self, service: &str, kind: &str) -> Option<u64> {
        self.services
            .iter()
            .filter(|s| s.kind == service)
            .flat_map(|s| s.characteristics.iter())
            .find(|c| c.kind == kind)
            .map(|c| c.iid)
    }

    pub fn handle(self: &Arc<Self>, service: &str, kind: &str) -> Option<Handle> {
        self.find(service, kind).map(|iid| Handle {
            db: self.clone(),
            iid,
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Change> {
        self.changes.subscribe()
    }

    /// A stable hash of the database's shape, which bumps the config number when it changes.
    pub fn shape_hash(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for s in &self.services {
            s.kind.hash(&mut h);
            s.linked.hash(&mut h);
            for c in &s.characteristics {
                c.kind.hash(&mut h);
                c.format.as_str().hash(&mut h);
                c.perms.list().hash(&mut h);
                // Fixed values, such as a camera's supported stream configurations, are part of
                // what controllers cache.
                c.value.as_ref().map(Value::to_string).hash(&mut h);
            }
        }
        h.finish().max(1)
    }

    fn characteristic(&self, iid: u64) -> Option<&Characteristic> {
        self.services
            .iter()
            .flat_map(|s| s.characteristics.iter())
            .find(|c| c.iid == iid)
    }

    /// The fields `GET /characteristics` adds for its `type`, `perms` and `meta` flags.
    pub fn describe(&self, iid: u64, kind: bool, perms: bool, meta: bool) -> Option<Value> {
        let c = self.characteristic(iid)?;
        let mut out = json!({});
        if kind {
            out["type"] = json!(c.kind);
        }
        if perms {
            out["perms"] = json!(c.perms.list());
        }
        if meta {
            out["format"] = json!(c.format.as_str());
            for (k, v) in &c.meta {
                out[*k] = v.clone();
            }
        }
        Some(out)
    }

    /// The characteristic's format, if there is one at `iid`.
    pub fn format(&self, iid: u64) -> Option<Format> {
        self.characteristic(iid).map(|c| c.format)
    }

    pub fn has_events(&self, iid: u64) -> Result<(), Status> {
        let c = self.characteristic(iid).ok_or(Status::NotFound)?;
        if c.perms.events {
            Ok(())
        } else {
            Err(Status::NotificationNotSupported)
        }
    }

    pub fn set(&self, iid: u64, value: Value, origin: Option<u64>) {
        let changed = {
            let mut values = self.values.lock().unwrap_or_else(|e| e.into_inner());
            values.insert(iid, value.clone()) != Some(value.clone())
        };
        if changed {
            let _ = self.changes.send(Change {
                aid: self.aid,
                iid,
                value,
                origin,
            });
        }
    }

    pub async fn read(&self, iid: u64, ctx: &Context) -> Result<Value, Status> {
        let c = self.characteristic(iid).ok_or(Status::NotFound)?;
        if !c.perms.read {
            return Err(Status::WriteOnly);
        }
        if let Some(read) = &c.read {
            return read(ctx.clone()).await;
        }
        Ok(self.stored(iid))
    }

    pub async fn write(
        &self,
        iid: u64,
        value: Value,
        ctx: &Context,
    ) -> Result<Option<Value>, Status> {
        let c = self.characteristic(iid).ok_or(Status::NotFound)?;
        if !c.perms.write {
            return Err(Status::ReadOnly);
        }
        let value = coerce(c.format, value).ok_or(Status::InvalidValue)?;
        match &c.write {
            Some(write) => write(value, ctx.clone()).await,
            None => {
                self.set(iid, value, Some(ctx.connection));
                Ok(None)
            }
        }
    }

    /// The stored value of `iid`, or null.
    pub fn value(&self, iid: u64) -> Value {
        self.stored(iid)
    }

    fn stored(&self, iid: u64) -> Value {
        self.values
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&iid)
            .cloned()
            .unwrap_or(Value::Null)
    }

    /// The `/accessories` document, with current values of readable characteristics.
    pub async fn to_json(&self, ctx: &Context) -> Value {
        let mut services = Vec::new();
        for s in &self.services {
            let mut chars = Vec::new();
            for c in &s.characteristics {
                let mut obj = json!({
                    "iid": c.iid,
                    "type": c.kind,
                    "format": c.format.as_str(),
                    "perms": c.perms.list(),
                });
                if c.perms.read {
                    // A read that fails (say, a camera that is down) still lists the
                    // characteristic, without a value.
                    let v = match &c.read {
                        Some(read) => read(ctx.clone()).await.unwrap_or(Value::Null),
                        None => self.stored(c.iid),
                    };
                    obj["value"] = v;
                }
                for (k, v) in &c.meta {
                    obj[*k] = v.clone();
                }
                chars.push(obj);
            }
            let mut svc = json!({
                "iid": s.iid,
                "type": s.kind,
                "characteristics": chars,
            });
            if s.primary {
                svc["primary"] = json!(true);
            }
            if s.hidden {
                svc["hidden"] = json!(true);
            }
            if !s.linked.is_empty() {
                svc["linked"] = json!(s.linked);
            }
            services.push(svc);
        }
        json!({ "accessories": [{ "aid": self.aid, "services": services }] })
    }
}

/// Accepts the JSON forms controllers send for a format: booleans as 0/1, numbers as floats.
fn coerce(format: Format, v: Value) -> Option<Value> {
    match format {
        Format::Bool => match v {
            Value::Bool(b) => Some(Value::Bool(b)),
            Value::Number(n) => n.as_u64().map(|n| Value::Bool(n != 0)),
            _ => None,
        },
        Format::Uint8 | Format::Uint16 | Format::Uint32 | Format::Uint64 | Format::Int => match v {
            Value::Bool(b) => Some(json!(u8::from(b))),
            Value::Number(n) if n.is_i64() || n.is_u64() => Some(Value::Number(n)),
            Value::Number(n) => n.as_f64().map(|f| json!(f.round() as i64)),
            _ => None,
        },
        Format::Float => v.is_number().then_some(v),
        Format::String | Format::Tlv8 | Format::Data => v.is_string().then_some(v),
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    fn ctx(connection: u64) -> Context {
        Context {
            connection,
            controller: "c".into(),
            peer: "127.0.0.1:1".parse().unwrap_or_else(|_| unreachable!()),
            local: "127.0.0.1:2".parse().unwrap_or_else(|_| unreachable!()),
            shared_secret: [0; 32],
        }
    }

    fn db() -> Arc<Database> {
        Database::new(vec![
            Service::new("3E")
                .with(Characteristic::new("23", Format::String, Perms::R).value("Front"))
                .with(Characteristic::new("14", Format::Bool, Perms::W)),
            Service::new("85")
                .primary()
                .with(Characteristic::new("22", Format::Bool, Perms::RE).value(false)),
        ])
    }

    #[gtest]
    #[tokio::test]
    async fn numbers_and_describes_the_database() {
        let db = db();
        let doc = db.to_json(&ctx(1)).await;

        let services = &doc["accessories"][0]["services"];
        expect_that!(services[0]["iid"], eq(&json!(1)));
        expect_that!(
            services[0]["characteristics"][0],
            eq(
                &json!({"iid": 2, "type": "23", "format": "string", "perms": ["pr"], "value": "Front"})
            )
        );
        expect_that!(
            services[0]["characteristics"][1].get("value"),
            none(),
            "write-only has no value"
        );
        expect_that!(services[1]["iid"], eq(&json!(4)));
        expect_that!(services[1]["primary"], eq(&json!(true)));
        expect_that!(db.find("85", "22"), some(eq(5)));
    }

    #[gtest]
    #[tokio::test]
    async fn tells_other_connections_about_changes() -> Result<()> {
        let db = db();
        let mut changes = db.subscribe();

        db.write(3, json!(1), &ctx(7)).await.or_fail()?;
        db.handle("85", "22").or_fail()?.set(true);

        let first = changes.recv().await.or_fail()?;
        expect_that!(
            (first.iid, first.value, first.origin),
            eq((3, json!(true), Some(7)))
        );
        let second = changes.recv().await.or_fail()?;
        expect_that!((second.iid, second.origin), eq((5, None)));
        Ok(())
    }

    #[gtest]
    #[tokio::test]
    async fn enforces_permissions() {
        let db = db();
        expect_that!(
            db.write(2, json!("x"), &ctx(1)).await,
            err(eq(&Status::ReadOnly))
        );
        expect_that!(db.read(3, &ctx(1)).await, err(eq(&Status::WriteOnly)));
        expect_that!(db.read(99, &ctx(1)).await, err(eq(&Status::NotFound)));
        expect_that!(
            db.write(3, json!("nope"), &ctx(1)).await,
            err(eq(&Status::InvalidValue))
        );
    }

    #[gtest]
    fn changes_the_hash_with_fixed_values() {
        let with = |v: &str| {
            Database::new(vec![
                Service::new("110")
                    .with(Characteristic::new("114", Format::Tlv8, Perms::R).value(v)),
            ])
            .shape_hash()
        };
        expect_that!(with("AQE="), eq(with("AQE=")));
        expect_that!(
            with("AQE="),
            not(eq(with("AQI="))),
            "controllers must refetch a database whose fixed values changed"
        );
    }
}
