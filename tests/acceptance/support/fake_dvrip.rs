//! A fake Xiongmai camera's DVRIP service: it takes logins, answers keepalives and pushes
//! alarms to whoever asked for them. Its framing is its own, not the bridge's.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

use super::fake_camera::USERNAME;

/// `fake_camera::PASSWORD` as DVRIP's "Sofia" hash, worked out outside Rust (Python's hashlib),
/// so the fake does not share the bridge's code for it.
const PASSWORD_HASH: &str = "5XNUlzDI";
const SESSION: u32 = 0x1b;

pub struct FakeDvrip {
    port: u16,
    state: Arc<State>,
    _server: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct State {
    inner: Mutex<Inner>,
    changed: Notify,
}

#[derive(Default)]
struct Inner {
    /// Connections that asked for alarms.
    subscribers: Vec<mpsc::UnboundedSender<Vec<u8>>>,
    refused: u32,
    keepalives: u32,
}

impl FakeDvrip {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake DVRIP");
        let port = listener.local_addr().expect("fake DVRIP address").port();
        let state = Arc::new(State::default());
        let server = tokio::spawn({
            let state = state.clone();
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve(stream, state.clone()));
                }
            }
        });
        Self {
            port,
            state,
            _server: server,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Pushes a `VideoMotion` alarm, starting or stopping, to every subscriber.
    pub fn motion(&self, active: bool) {
        self.alarm("VideoMotion", active);
    }

    pub fn alarm(&self, event: &str, active: bool) {
        let body = json!({
            "AlarmInfo": {
                "Channel": 0,
                "Event": event,
                "StartTime": "2026-12-30 10:00:00",
                "Status": if active { "Start" } else { "Stop" },
            },
            "Name": "AlarmInfo",
            "SessionID": format!("0x{SESSION:08X}"),
        });
        let message = frame(1504, &body);
        let mut inner = self.state.inner.lock().expect("lock");
        inner
            .subscribers
            .retain(|s| s.send(message.clone()).is_ok());
    }

    /// Waits until `n` connections are following alarms.
    pub async fn wait_for_subscribers(&self, n: usize) -> bool {
        self.wait(|i| i.subscribers.iter().filter(|s| !s.is_closed()).count() >= n)
            .await
    }

    /// Waits until a login has been refused.
    pub async fn wait_for_refusal(&self) -> bool {
        self.wait(|i| i.refused > 0).await
    }

    pub fn keepalives(&self) -> u32 {
        self.state.inner.lock().expect("lock").keepalives
    }

    async fn wait(&self, done: impl Fn(&Inner) -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let changed = self.state.changed.notified();
            if done(&self.state.inner.lock().expect("lock")) {
                return true;
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return false;
            }
        }
    }
}

async fn serve(stream: TcpStream, state: Arc<State>) {
    let (mut read, mut write) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer = tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if write.write_all(&message).await.is_err() {
                return;
            }
        }
    });
    let mut logged_in = false;
    while let Some((id, body)) = read_frame(&mut read).await {
        let reply = match id {
            1000 => {
                let ok = body["UserName"] == USERNAME
                    && body["PassWord"] == PASSWORD_HASH
                    && body["EncryptType"] == "MD5";
                logged_in = ok;
                if !ok {
                    state.inner.lock().expect("lock").refused += 1;
                    state.changed.notify_waiters();
                }
                // 205: the password is wrong.
                let ret = if ok { 100 } else { 205 };
                let session = format!("0x{SESSION:08X}");
                let reply =
                    json!({"AliveInterval": 1, "ChannelNum": 1, "Ret": ret, "SessionID": session});
                Some(frame(1001, &reply))
            }
            1500 if logged_in => {
                state
                    .inner
                    .lock()
                    .expect("lock")
                    .subscribers
                    .push(tx.clone());
                state.changed.notify_waiters();
                Some(frame(1501, &json!({"Name": "", "Ret": 100})))
            }
            1006 if logged_in => {
                state.inner.lock().expect("lock").keepalives += 1;
                Some(frame(1007, &json!({"Name": "", "Ret": 100})))
            }
            _ => None,
        };
        if let Some(reply) = reply
            && tx.send(reply).is_err()
        {
            break;
        }
        if id == 1000 && !logged_in {
            break;
        }
    }
    drop(tx);
    let _ = writer.await;
}

/// Reads one message: its id and JSON body.
async fn read_frame(read: &mut (impl AsyncReadExt + Unpin)) -> Option<(u16, Value)> {
    let mut header = [0u8; 20];
    read.read_exact(&mut header).await.ok()?;
    if header[0] != 0xff {
        return None;
    }
    let id = u16::from_le_bytes([header[14], header[15]]);
    let len = u32::from_le_bytes([header[16], header[17], header[18], header[19]]) as usize;
    let mut payload = vec![0u8; len];
    read.read_exact(&mut payload).await.ok()?;
    let text = String::from_utf8_lossy(&payload);
    let body = serde_json::from_str(text.trim_end_matches(['\0', '\n'])).unwrap_or(Value::Null);
    Some((id, body))
}

/// One message from the camera, its JSON ending `\n\0` as Xiongmai's do.
fn frame(id: u16, body: &Value) -> Vec<u8> {
    let mut payload = body.to_string().into_bytes();
    payload.extend(b"\n\0");
    let mut m = vec![0xff, 1, 0, 0];
    m.extend(SESSION.to_le_bytes());
    m.extend(0u32.to_le_bytes());
    m.extend([0, 0]);
    m.extend(id.to_le_bytes());
    m.extend((payload.len() as u32).to_le_bytes());
    m.extend(payload);
    m
}
