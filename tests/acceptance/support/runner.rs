//! Runs the hksv-bridge binary for a test, with a config and state directory of its own, and
//! collects its logs.

use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use super::fake_camera::{self, FakeCamera};

/// A config for one run. Build it, then [`Config::start`] the binary with it.
pub struct Config {
    dir: tempfile::TempDir,
    yaml: String,
}

impl Config {
    /// A config with `yaml` as its text. The setup code, mDNS and the state directory are filled
    /// in unless `yaml` sets them.
    pub fn new(yaml: &str) -> Self {
        Self {
            dir: tempfile::tempdir().expect("temp dir"),
            yaml: yaml.to_string(),
        }
    }

    /// A config with one camera, `front`, at `camera`. `extra` is more YAML for the camera's
    /// settings, indented to sit under it (six spaces).
    pub fn for_camera(camera: &FakeCamera, password: &str, extra: &str) -> Self {
        Self::new(&format!(
            "homekit:\n  setup_code: 031-45-154\n  mdns: false\n  base_port: {port}\n  stream_address: 127.0.0.1:0\ncameras:\n  - front:\n      address: {address}\n      username: {user}\n      password: \"{password}\"\n{extra}",
            port = free_port(),
            address = camera.address(),
            user = fake_camera::USERNAME,
        ))
    }

    pub fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    pub async fn start(self) -> Bridge {
        let path = self.dir.path().join("config.yml");
        std::fs::write(&path, &self.yaml).expect("write config");
        Bridge::spawn(self, &path)
    }
}

pub struct Bridge {
    config: Config,
    child: Child,
    logs: Logs,
    /// The tasks reading stdout and stderr, which end when the bridge closes them.
    readers: JoinSet<()>,
}

impl Bridge {
    fn spawn(config: Config, path: &Path) -> Self {
        let home = config.dir.path().join("home");
        std::fs::create_dir_all(&home).expect("home dir");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hksv-bridge"));
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &home)
            .env("TMPDIR", config.dir.path())
            .env("RUST_LOG", "debug,hksv_bridge=trace")
            .env("NO_COLOR", "1")
            .arg("--config")
            .arg(path)
            .arg("--state-dir")
            .arg(config.state_dir())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().expect("start hksv-bridge");
        let logs = Logs::default();
        let mut readers = JoinSet::new();
        readers.spawn(logs.clone().follow(child.stdout.take().expect("stdout")));
        readers.spawn(logs.clone().follow(child.stderr.take().expect("stderr")));
        Self {
            config,
            child,
            logs,
            readers,
        }
    }

    pub fn state_dir(&self) -> PathBuf {
        self.config.state_dir()
    }

    /// The HAP address of the first camera, once it is listening.
    pub async fn hap_addr(&self) -> std::net::SocketAddr {
        let line = self.wait_for_log("camera configured").await;
        let port: u16 = line
            .split_whitespace()
            .find_map(|w| w.strip_prefix("port="))
            .and_then(|p| p.parse().ok())
            .expect("port in camera configured line");
        std::net::SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// Stops the bridge and starts it again with the same config and state.
    pub async fn restart(self) -> Bridge {
        let Bridge {
            config, mut child, ..
        } = self;
        if let Some(pid) = child.id() {
            // SAFETY: as in `stop`.
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
        let path = config.dir.path().join("config.yml");
        Bridge::spawn(config, &path)
    }

    pub fn logs(&self) -> &Logs {
        &self.logs
    }

    /// Waits for a log line containing `needle`, and returns it.
    pub async fn wait_for_log(&self, needle: &str) -> String {
        self.logs.wait_for(needle, Duration::from_secs(20)).await
    }

    /// Asks the bridge to stop, as systemd would, and waits for it to exit.
    pub async fn stop(mut self) -> ExitStatus {
        if let Some(pid) = self.child.id() {
            // SAFETY: kill(2) on a child we own; the worst case is a stale pid, which is harmless.
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
        let status = tokio::time::timeout(Duration::from_secs(10), self.child.wait())
            .await
            .expect("bridge did not stop within 10s of SIGTERM")
            .expect("wait for bridge");
        self.read_to_end().await;
        status
    }

    /// Waits for the bridge to exit on its own.
    pub async fn exit(mut self) -> ExitStatus {
        let status = tokio::time::timeout(Duration::from_secs(20), self.child.wait())
            .await
            .expect("bridge did not exit")
            .expect("wait for bridge");
        self.read_to_end().await;
        status
    }

    /// Waits for the last of the bridge's output to reach the logs: its process can be seen to
    /// exit before the readers have taken in what it wrote.
    async fn read_to_end(&mut self) {
        let all = async { while self.readers.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(Duration::from_secs(5), all).await;
    }
}

/// Every line the bridge wrote to stdout and stderr, echoed to the test's output as it arrives.
#[derive(Clone, Default)]
pub struct Logs {
    lines: Arc<Mutex<Vec<String>>>,
    changed: Arc<Notify>,
}

impl Logs {
    pub fn all(&self) -> String {
        self.lines.lock().expect("logs lock").join("\n")
    }

    pub async fn wait_for(&self, needle: &str, timeout: Duration) -> String {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let changed = self.changed.notified();
            if let Some(line) = self
                .lines
                .lock()
                .expect("logs lock")
                .iter()
                .find(|l| l.contains(needle))
            {
                return line.clone();
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                panic!("no log line containing {needle:?} within {timeout:?}");
            }
        }
    }

    /// Takes in the lines of `out` until it closes.
    async fn follow(self, out: impl tokio::io::AsyncRead + Unpin + Send + 'static) {
        let mut lines = BufReader::new(out).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            eprintln!("bridge| {line}");
            self.lines.lock().expect("logs lock").push(line);
            self.changed.notify_waiters();
        }
    }
}

/// A TCP port that was free a moment ago.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port()
}
