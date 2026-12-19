use std::{
    fs::File,
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::{TestDb, ports::free_port};

/// How long a start may take before the test fails.
const START_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a stop waits for SIGTERM before SIGKILL.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// A control plane binary (`$MIGGIDNS_CP_BIN`) running on its own database,
/// directory (node CA, DNSSEC master key) and ports, all on 127.0.0.1. It
/// can be stopped and started again on the same of each, and is killed on drop.
pub struct ControlPlane {
    bin: PathBuf,
    dir: TempDir,
    db_url: String,
    http: u16,
    grpc: u16,
    dns_update: u16,
    options: Options,
    child: Option<Child>,
}

/// Settings of a control plane beyond the defaults every test gets.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// How long a node connection lives before the control plane retires
    /// it, with as long again to finish (hidden `--grpc-max-connection-age`,
    /// for tests only); `None`: the default, 30 minutes.
    pub grpc_max_connection_age: Option<Duration>,
    /// Further arguments of `miggidns-cp start` (lower quotas, say).
    pub extra_args: Vec<String>,
}

impl ControlPlane {
    /// Starts it on `db` and waits until it answers.
    pub async fn start(db: &TestDb) -> ControlPlane {
        ControlPlane::start_with(db, Options::default()).await
    }

    /// [`ControlPlane::start`] with `options`.
    pub async fn start_with(db: &TestDb, options: Options) -> ControlPlane {
        let bin = crate::env(
            "MIGGIDNS_CP_BIN",
            "path of the control plane binary under test",
        );
        let mut cp = ControlPlane {
            bin: bin.into(),
            dir: tempfile::Builder::new()
                .prefix("miggidns-e2e-")
                .tempdir()
                .unwrap(),
            db_url: db.url(),
            http: free_port(),
            grpc: free_port(),
            dns_update: free_port(),
            options,
            child: None,
        };
        cp.start_again().await;
        cp
    }

    /// Starts it again after [`stop`](Self::stop), and waits until it
    /// answers.
    pub async fn start_again(&mut self) {
        assert!(self.child.is_none(), "the control plane is running");
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.log_path())
            .unwrap();
        let mut command = Command::new(&self.bin);
        // Only what is set here: nothing from the developer's shell.
        command.env_clear().env("DATABASE_DSN", &self.db_url);
        command.arg("start");
        if let Some(age) = self.options.grpc_max_connection_age {
            command.arg(format!("--grpc-max-connection-age={}ms", age.as_millis()));
        }
        command.args(&self.options.extra_args);
        let child = command
            .args(["--port", &self.http.to_string()])
            .args(["--grpc-port", &self.grpc.to_string()])
            .args(["--grpc-url", &self.grpc_url()])
            .arg("--pki-dir")
            .arg(self.pki_dir())
            .args(["--dns-update-listen", &self.dns_update_addr().to_string()])
            // Nothing answers there: DS lookups fail instead of leaving the
            // machine.
            .args(["--dnssec-resolver", "127.0.0.1:9"])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap_or_else(|e| panic!("start {}: {e}", self.bin.display()));
        self.child = Some(child);
        self.wait_ready().await;
    }

    async fn wait_ready(&mut self) {
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                self.child = None;
                panic!(
                    "the control plane exited ({status}) while starting:\n{}",
                    self.log_tail()
                );
            }
            if http_get(self.http, "/healthz", None)
                .await
                .is_ok_and(|(s, _)| s == 200)
                && TcpStream::connect(("127.0.0.1", self.grpc)).await.is_ok()
            {
                return;
            }
            if Instant::now() > deadline {
                panic!(
                    "the control plane did not answer within {START_TIMEOUT:?}:\n{}",
                    self.log_tail()
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Stop the process and wait for it to exit.
    pub async fn stop(&mut self) {
        stop_child(&mut self.child).await;
    }

    /// Stops and starts it on the same database, directory and ports.
    pub async fn restart(&mut self) {
        self.stop().await;
        self.start_again().await;
    }

    fn root_url_of(&self, port: u16) -> String {
        format!("http://127.0.0.1:{port}")
    }

    /// Base URL of the HTTP API as production serves it (behind `/api`).
    pub fn api_url(&self) -> String {
        format!("{}/api", self.root_url_of(self.http))
    }

    /// A client of the API (under `/api`) without a session.
    pub fn client(&self) -> miggidns_api::Client {
        miggidns_api::Client::builder(self.api_url())
            .build()
            .expect("API client")
    }

    /// Base URL of the HTTP port itself; the API
    /// also answers at its root.
    pub fn root_url(&self) -> String {
        self.root_url_of(self.http)
    }

    /// The mTLS gRPC endpoint nodes sync with (also in join tokens).
    pub fn grpc_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.grpc)
    }

    /// Where it takes RFC 2136 updates (UDP and TCP).
    pub fn dns_update_addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.dns_update))
    }

    /// Its directory of the node CA and the DNSSEC master key.
    pub fn pki_dir(&self) -> PathBuf {
        self.dir.path().join("pki")
    }

    fn log_path(&self) -> PathBuf {
        self.dir.path().join("control-plane.log")
    }

    /// Combined output from all starts of this control plane.
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.log_path()).unwrap_or_default()
    }

    /// The last lines of the control plane's log.
    fn log_tail(&self) -> String {
        let tail = |path: PathBuf| {
            let log = std::fs::read_to_string(path).unwrap_or_default();
            let lines: Vec<&str> = log.lines().collect();
            lines[lines.len().saturating_sub(40)..].join("\n")
        };
        tail(self.log_path())
    }

    /// Status and body of a plain GET on the API's HTTP port (`path` from
    /// its root, e.g. `/api/instance`), without any credentials.
    pub async fn get(&self, path: &str) -> std::io::Result<(u16, String)> {
        http_get(self.http, path, None).await
    }

    /// Status and raw body of a GET on the HTTP port with a session's
    /// bearer token: what the API sends, before a typed client drops what
    /// it does not know.
    pub async fn get_as(&self, path: &str, token: &str) -> std::io::Result<(u16, String)> {
        http_get(self.http, path, Some(token)).await
    }

    /// Status and raw body of a `method` request with a JSON `body` and a
    /// bearer token: the status a typed client does not show (201 or 200).
    pub async fn request_as(
        &self,
        method: &str,
        path: &str,
        body: &str,
        token: &str,
    ) -> std::io::Result<(u16, String)> {
        let auth = format!("Authorization: Bearer {token}\r\n");
        http_request(self.http, method, path, &auth, body).await
    }

    /// Status and raw body of a `method` request with a JSON `body` (none if
    /// empty) and exactly `headers`: header values a typed client refuses to
    /// send.
    pub async fn request_with_headers(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> std::io::Result<(u16, String)> {
        let extra: String = headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\r\n"))
            .collect();
        http_request(self.http, method, path, &extra, body).await
    }

    /// Status, head (status line and headers) and body of a `method` request
    /// with exactly `headers` and `body`, sent as they are: no Content-Type
    /// is added, Content-Length is.
    pub async fn request_raw(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> std::io::Result<(u16, String, String)> {
        let mut extra: String = headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\r\n"))
            .collect();
        if !body.is_empty() {
            extra.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        let port = self.http;
        let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
        s.write_all(
            format!("{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n{body}")
                .as_bytes(),
        )
        .await?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf);
        let bad = || std::io::Error::other(format!("not an HTTP answer: {text:.80}"));
        let (head, body) = text.split_once("\r\n\r\n").ok_or_else(bad)?;
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad)?;
        Ok((status, head.to_string(), body.to_string()))
    }

    /// Status and raw body of a GET with exactly `headers`: combinations a
    /// typed client never sends.
    pub async fn get_with_headers(
        &self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> std::io::Result<(u16, String)> {
        let extra: String = headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\r\n"))
            .collect();
        http_request(self.http, "GET", path, &extra, "").await
    }

    /// A new instance admin token, made as an operator makes the first one:
    /// `miggidns-cp admin-token create` on the control plane's database.
    pub async fn admin_token(&self) -> String {
        let out = tokio::process::Command::new(&self.bin)
            .env_clear()
            .env("DATABASE_DSN", &self.db_url)
            .args(["admin-token", "create", "--name", "e2e"])
            .output()
            .await
            .unwrap_or_else(|e| panic!("run {} admin-token create: {e}", self.bin.display()));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "admin-token create: {}\n{stdout}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let token = stdout.trim();
        assert!(
            token.starts_with("miggidns_") && !token.contains('\n'),
            "admin-token create printed {stdout:?}"
        );
        token.to_string()
    }
}

impl Drop for ControlPlane {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if std::thread::panicking() {
            eprintln!(
                "--- control plane log ({}):\n{}",
                self.dir.path().display(),
                self.log_tail()
            );
        }
    }
}

/// A GET over HTTP/1.0 (no chunked answers), with a bearer token or none.
pub async fn http_get(
    port: u16,
    path: &str,
    token: Option<&str>,
) -> std::io::Result<(u16, String)> {
    let auth = token.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
    http_request(port, "GET", path, &auth, "").await
}

/// A request over HTTP/1.0 with `headers` (each line ending in CRLF) and
/// `body` (none if empty).
async fn http_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> std::io::Result<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    let length = if body.is_empty() {
        String::new()
    } else {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    };
    s.write_all(
        format!(
            "{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n{headers}{length}\r\n{body}"
        )
        .as_bytes(),
    )
    .await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf);
    let bad = || std::io::Error::other(format!("not an HTTP answer: {text:.80}"));
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(bad)?;
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    Ok((status, body.to_string()))
}

/// Stops `child`, if any: SIGTERM, SIGKILL after a while.
pub async fn stop_child(child: &mut Option<Child>) {
    let Some(mut child) = child.take() else {
        return;
    };
    // SAFETY: kill(2) with a pid of our own child that was not reaped yet.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let deadline = Instant::now() + STOP_TIMEOUT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
