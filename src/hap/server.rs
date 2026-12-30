//! The HAP server for one accessory: HTTP/1.1 over TCP, encrypted after pair-verify, with
//! characteristic events pushed to the connections that asked for them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

use super::accessory::{BoxFuture, Context, Database, Format, Status};
use super::crypto::{self, counter_nonce};
use super::pairing::{
    self, Identity, PairSetup, PairVerify, PairingsOutcome, SetupOutcome, VerifyOutcome,
};

/// Largest encrypted frame payload, as HAP sets it.
const FRAME: usize = 1024;
/// Largest request we accept.
const MAX_REQUEST: usize = 1 << 20;

pub type ResourceFn = Arc<dyn Fn(Value) -> BoxFuture<Option<Vec<u8>>> + Send + Sync>;

/// One HAP accessory: its identity, database and live connections.
pub struct Accessory {
    pub name: String,
    pub id: String,
    pub identity: Arc<Identity>,
    pub db: Arc<Database>,
    /// Serves `/resource`: snapshots.
    pub resource: Option<ResourceFn>,
    /// Ticks when the set of pairings changes, so the mDNS advertisement can follow.
    pub paired: watch::Sender<bool>,
    connections: Mutex<BTreeMap<u64, Live>>,
}

struct Live {
    controller: Option<String>,
    close: CancellationToken,
}

impl Accessory {
    pub fn new(
        name: String,
        id: String,
        identity: Arc<Identity>,
        db: Arc<Database>,
        resource: Option<ResourceFn>,
    ) -> Arc<Self> {
        let paired = identity.store().is_paired();
        Arc::new(Self {
            name,
            id,
            identity,
            db,
            resource,
            paired: watch::channel(paired).0,
            connections: Mutex::new(BTreeMap::new()),
        })
    }

    fn connections(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Live>> {
        self.connections.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Closes the connections of `controller`, or every connection if nothing is paired any more.
    fn drop_controller(&self, controller: &str) {
        let unpaired = !self.identity.store().is_paired();
        for live in self.connections().values() {
            if unpaired || live.controller.as_deref() == Some(controller) {
                live.close.cancel();
            }
        }
        self.paired.send_replace(!unpaired);
    }
}

/// Serves `accessory` on `listener` until `shutdown`.
pub async fn serve(listener: TcpListener, accessory: Arc<Accessory>, shutdown: CancellationToken) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let id = NEXT.fetch_add(1, Ordering::Relaxed);
                    let close = shutdown.child_token();
                    accessory.connections().insert(id, Live { controller: None, close: close.clone() });
                    let acc = accessory.clone();
                    tasks.spawn(async move {
                        let _ = stream.set_nodelay(true);
                        if let Err(e) = connection(stream, peer, id, acc.clone(), close).await {
                            tracing::debug!(accessory = %acc.id, %peer, error = %e, "connection ended");
                        }
                        acc.connections().remove(&id);
                        acc.identity.release_setup(id);
                    });
                }
                Err(e) => {
                    tracing::warn!(accessory = %accessory.id, error = %e, "accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    tasks.shutdown().await;
}

#[derive(Debug, thiserror::Error)]
enum ConnError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("decryption failed")]
    Decrypt,
}

struct Request {
    method: String,
    path: String,
    query: String,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Response {
    fn tlv(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_type: "application/pairing+tlv8",
            body,
        }
    }

    fn json(status: u16, v: &Value) -> Self {
        Self {
            status,
            content_type: "application/hap+json",
            body: v.to_string().into_bytes(),
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            content_type: "application/hap+json",
            body: Vec::new(),
        }
    }

    fn hap_status(http: u16, status: i32) -> Self {
        Self::json(http, &json!({ "status": status }))
    }
}

/// Reads requests, decrypting once the session is verified. All its state lives in the struct
/// and the only await is a cancel-safe read, so `next` can be raced against events.
struct Reader {
    rd: OwnedReadHalf,
    raw: Vec<u8>,
    plain: Vec<u8>,
    key: Option<[u8; 32]>,
    counter: u64,
}

impl Reader {
    async fn next(&mut self) -> Result<Option<Request>, ConnError> {
        loop {
            if let Some(req) = self.parse()? {
                return Ok(Some(req));
            }
            if self.raw.len() > MAX_REQUEST || self.plain.len() > MAX_REQUEST {
                return Err(ConnError::BadRequest("request too large"));
            }
            let n = self.rd.read_buf(&mut self.raw).await?;
            if n == 0 {
                return Ok(None);
            }
            self.decrypt()?;
        }
    }

    fn decrypt(&mut self) -> Result<(), ConnError> {
        let Some(key) = self.key else {
            self.plain.append(&mut self.raw);
            return Ok(());
        };
        while self.raw.len() >= 2 {
            let len = usize::from(u16::from_le_bytes([self.raw[0], self.raw[1]]));
            if len > FRAME {
                return Err(ConnError::BadRequest("frame too large"));
            }
            if self.raw.len() < 2 + len + 16 {
                break;
            }
            let frame: Vec<u8> = self.raw.drain(..2 + len + 16).collect();
            let plain = crypto::open(&key, counter_nonce(self.counter), &frame[..2], &frame[2..])
                .map_err(|_| ConnError::Decrypt)?;
            self.counter += 1;
            self.plain.extend_from_slice(&plain);
        }
        Ok(())
    }

    fn parse(&mut self) -> Result<Option<Request>, ConnError> {
        let Some(head_end) = self.plain.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Ok(None);
        };
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        req.parse(&self.plain[..head_end + 4])
            .map_err(|_| ConnError::BadRequest("unparseable request"))?;
        let length = req
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-length"))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if self.plain.len() < head_end + 4 + length {
            return Ok(None);
        }
        let method = req.method.unwrap_or_default().to_string();
        let target = req.path.unwrap_or_default().to_string();
        let (path, query) = target
            .split_once('?')
            .map_or((target.clone(), String::new()), |(p, q)| {
                (p.to_string(), q.to_string())
            });
        let body = self.plain[head_end + 4..head_end + 4 + length].to_vec();
        self.plain.drain(..head_end + 4 + length);
        Ok(Some(Request {
            method,
            path,
            query,
            body,
        }))
    }
}

struct Writer {
    wr: OwnedWriteHalf,
    key: Option<[u8; 32]>,
    counter: u64,
}

impl Writer {
    async fn send(&mut self, head: &str, content_type: &str, body: &[u8]) -> std::io::Result<()> {
        let mut msg = format!(
            "{head}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        msg.extend_from_slice(body);
        match self.key {
            None => self.wr.write_all(&msg).await,
            Some(key) => {
                let mut out = Vec::with_capacity(msg.len() + msg.len() / FRAME * 18 + 18);
                for chunk in msg.chunks(FRAME) {
                    let aad = (chunk.len() as u16).to_le_bytes();
                    out.extend_from_slice(&aad);
                    out.extend_from_slice(&crypto::seal(
                        &key,
                        counter_nonce(self.counter),
                        &aad,
                        chunk,
                    ));
                    self.counter += 1;
                }
                self.wr.write_all(&out).await
            }
        }
    }

    async fn respond(&mut self, r: &Response) -> std::io::Result<()> {
        self.send(
            &format!("HTTP/1.1 {} {}", r.status, reason(r.status)),
            r.content_type,
            &r.body,
        )
        .await
    }
}

/// What a connection knows about itself.
struct Session {
    id: u64,
    peer: SocketAddr,
    local: SocketAddr,
    verified: Option<pairing::Verified>,
    setup: PairSetup,
    verify: PairVerify,
    events: BTreeSet<u64>,
}

impl Session {
    fn context(&self) -> Option<Context> {
        let v = self.verified.as_ref()?;
        Some(Context {
            connection: self.id,
            controller: v.controller.clone(),
            peer: self.peer,
            local: self.local,
            shared_secret: v.shared_secret,
        })
    }
}

/// What handling a request asks the connection to do next.
enum After {
    Nothing,
    /// Switch to encryption with the verified session's keys.
    Encrypt,
    /// Close once the response is sent.
    Close,
}

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    id: u64,
    acc: Arc<Accessory>,
    close: CancellationToken,
) -> Result<(), ConnError> {
    let local = stream.local_addr()?;
    let (rd, wr) = stream.into_split();
    let mut reader = Reader {
        rd,
        raw: Vec::new(),
        plain: Vec::new(),
        key: None,
        counter: 0,
    };
    let mut writer = Writer {
        wr,
        key: None,
        counter: 0,
    };
    let mut session = Session {
        id,
        peer,
        local,
        verified: None,
        setup: PairSetup::default(),
        verify: PairVerify::default(),
        events: BTreeSet::new(),
    };
    let mut changes = acc.db.subscribe();
    tracing::debug!(accessory = %acc.id, %peer, "connected");
    loop {
        tokio::select! {
            () = close.cancelled() => return Ok(()),
            req = reader.next() => {
                let Some(req) = req? else { return Ok(()) };
                tracing::trace!(accessory = %acc.id, method = %req.method, path = %req.path, query = %req.query, "request");
                let (resp, after) = handle(&req, &mut session, &acc).await;
                writer.respond(&resp).await?;
                match after {
                    After::Nothing => {}
                    After::Encrypt => {
                        if let Some(v) = &session.verified {
                            reader.key = Some(v.write_key);
                            writer.key = Some(v.read_key);
                            acc.connections().entry(id).and_modify(|l| l.controller = Some(v.controller.clone()));
                            tracing::debug!(accessory = %acc.id, %peer, "session verified");
                        }
                    }
                    After::Close => return Ok(()),
                }
            }
            change = changes.recv() => match change {
                Ok(c) => {
                    if session.verified.is_some() && session.events.contains(&c.iid) && c.origin != Some(id) {
                        let body = json!({"characteristics": [{"aid": c.aid, "iid": c.iid, "value": c.value}]});
                        writer.send("EVENT/1.0 200 OK", "application/hap+json", body.to_string().as_bytes()).await?;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(accessory = %acc.id, missed = n, "connection fell behind on events");
                }
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
        }
    }
}

async fn handle(req: &Request, session: &mut Session, acc: &Accessory) -> (Response, After) {
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/pair-setup") => match session.setup.handle(&req.body, &acc.identity, session.id)
        {
            SetupOutcome::Reply(b) => (Response::tlv(b), After::Nothing),
            SetupOutcome::Paired(b, controller) => {
                tracing::info!(accessory = %acc.id, %controller, "paired");
                acc.paired.send_replace(true);
                (Response::tlv(b), After::Nothing)
            }
        },
        ("POST", "/pair-verify") => match session.verify.handle(&req.body, &acc.identity) {
            VerifyOutcome::Reply(b) => (Response::tlv(b), After::Nothing),
            VerifyOutcome::Verified(b, v) => {
                session.verified = Some(v);
                (Response::tlv(b), After::Encrypt)
            }
        },
        ("POST", "/identify") if !acc.identity.store().is_paired() => {
            tracing::info!(accessory = %acc.id, "identify");
            (Response::empty(204), After::Nothing)
        }
        ("POST", "/identify") => (
            Response::hap_status(400, Status::InsufficientPrivileges as i32),
            After::Nothing,
        ),
        _ => {
            let Some(ctx) = session.context() else {
                return (
                    Response::hap_status(470, Status::InsufficientPrivileges as i32),
                    After::Nothing,
                );
            };
            verified(req, session, acc, ctx).await
        }
    }
}

async fn verified(
    req: &Request,
    session: &mut Session,
    acc: &Accessory,
    ctx: Context,
) -> (Response, After) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/accessories") => (
            Response::json(200, &acc.db.to_json(&ctx).await),
            After::Nothing,
        ),
        ("GET", "/characteristics") => (
            get_characteristics(&req.query, session, acc, &ctx).await,
            After::Nothing,
        ),
        ("PUT", "/characteristics") => (
            put_characteristics(&req.body, session, acc, &ctx).await,
            After::Nothing,
        ),
        ("PUT", "/prepare") => (Response::json(200, &json!({"status": 0})), After::Nothing),
        ("POST", "/pairings") => {
            let admin = acc
                .identity
                .store()
                .pairing(&ctx.controller)
                .is_some_and(|p| p.admin);
            match pairing::pairings(&req.body, &acc.identity, admin) {
                PairingsOutcome::Reply(b) => (Response::tlv(b), After::Nothing),
                PairingsOutcome::Removed(b, removed) => {
                    tracing::info!(accessory = %acc.id, controller = %removed, "pairing removed");
                    let ourselves = removed == ctx.controller || !acc.identity.store().is_paired();
                    acc.drop_controller(&removed);
                    (
                        Response::tlv(b),
                        if ourselves {
                            After::Close
                        } else {
                            After::Nothing
                        },
                    )
                }
            }
        }
        ("POST", "/resource") => {
            let Some(resource) = &acc.resource else {
                return (Response::empty(404), After::Nothing);
            };
            let query: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            match resource(query).await {
                Some(jpeg) => (
                    Response {
                        status: 200,
                        content_type: "image/jpeg",
                        body: jpeg,
                    },
                    After::Nothing,
                ),
                None => (
                    Response::hap_status(500, Status::Communication as i32),
                    After::Nothing,
                ),
            }
        }
        _ => (Response::empty(404), After::Nothing),
    }
}

async fn get_characteristics(
    query: &str,
    session: &Session,
    acc: &Accessory,
    ctx: &Context,
) -> Response {
    let params: BTreeMap<&str, &str> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .collect();
    let Some(ids) = params.get("id") else {
        return Response::hap_status(400, Status::InvalidValue as i32);
    };
    let flag = |name| params.get(name) == Some(&"1");
    let (want_ev, want_type, want_perms, want_meta) =
        (flag("ev"), flag("type"), flag("perms"), flag("meta"));
    let mut out = Vec::new();
    let mut failed = false;
    for id in ids.split(',') {
        let Some((aid, iid)) = id
            .split_once('.')
            .and_then(|(a, i)| Some((a.parse::<u64>().ok()?, i.parse::<u64>().ok()?)))
        else {
            return Response::hap_status(400, Status::InvalidValue as i32);
        };
        let result = if aid == acc.db.aid {
            acc.db.read(iid, ctx).await
        } else {
            Err(Status::NotFound)
        };
        tracing::trace!(accessory = %acc.id, aid, iid, status = ?result.as_ref().err(), "read");
        let mut item = json!({"aid": aid, "iid": iid});
        match result {
            Ok(v) => {
                item["value"] = v;
                if want_ev {
                    item["ev"] = json!(session.events.contains(&iid));
                }
                if let Some(Value::Object(fields)) =
                    acc.db.describe(iid, want_type, want_perms, want_meta)
                {
                    for (k, v) in fields {
                        item[k] = v;
                    }
                }
            }
            Err(s) => {
                failed = true;
                item["status"] = json!(s as i32);
            }
        }
        out.push(item);
    }
    if failed {
        for item in &mut out {
            if item.get("status").is_none() {
                item["status"] = json!(0);
            }
        }
        Response::json(207, &json!({"characteristics": out}))
    } else {
        Response::json(200, &json!({"characteristics": out}))
    }
}

async fn put_characteristics(
    body: &[u8],
    session: &mut Session,
    acc: &Accessory,
    ctx: &Context,
) -> Response {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return Response::hap_status(400, Status::InvalidValue as i32);
    };
    let Some(items) = req.get("characteristics").and_then(Value::as_array) else {
        return Response::hap_status(400, Status::InvalidValue as i32);
    };
    let mut out = Vec::new();
    let mut multi = false;
    for item in items {
        let aid = item.get("aid").and_then(Value::as_u64).unwrap_or_default();
        let iid = item.get("iid").and_then(Value::as_u64).unwrap_or_default();
        let mut result: Result<Option<Value>, Status> = if aid == acc.db.aid {
            Ok(None)
        } else {
            Err(Status::NotFound)
        };
        if result.is_ok()
            && let Some(ev) = item
                .get("ev")
                .and_then(|v| v.as_bool().or_else(|| v.as_u64().map(|n| n != 0)))
        {
            result = acc.db.has_events(iid).map(|()| {
                if ev {
                    session.events.insert(iid);
                } else {
                    session.events.remove(&iid);
                }
                None
            });
        }
        if result.is_ok()
            && let Some(v) = item.get("value")
        {
            result = acc.db.write(iid, v.clone(), ctx).await;
        }
        // TLV8 values stay out of the log: some carry keys, such as SetupEndpoints' SRTP key.
        let logged = match (item.get("value"), acc.db.format(iid)) {
            (None, _) => "-".to_string(),
            (Some(_), Some(Format::Tlv8)) => "<tlv8>".to_string(),
            (Some(v), _) => v.to_string(),
        };
        tracing::trace!(
            accessory = %acc.id,
            aid,
            iid,
            ev = ?item.get("ev"),
            value = %logged,
            status = ?result.as_ref().err(),
            "write"
        );
        let wants_response = item.get("r").and_then(Value::as_bool).unwrap_or(false);
        let mut entry = json!({"aid": aid, "iid": iid});
        match result {
            Ok(value) => {
                entry["status"] = json!(0);
                if wants_response && let Some(v) = value {
                    entry["value"] = v;
                    multi = true;
                }
            }
            Err(s) => {
                entry["status"] = json!(s as i32);
                multi = true;
            }
        }
        out.push(entry);
    }
    if multi {
        Response::json(207, &json!({"characteristics": out}))
    } else {
        Response::empty(204)
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        207 => "Multi-Status",
        400 => "Bad Request",
        404 => "Not Found",
        470 => "Connection Authorization Required",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}
