//! End-to-end tests of tunnel mode: a real listener, a real upstream, a real client socket.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use contained_broker::audit::{AuditLog, Redactor};
use contained_broker::config::Config;
use contained_broker::policy::Allowlist;
use contained_broker::proxy::{Broker, Dial, TcpDialer};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Dials for real, and remembers every host it was asked to reach.
#[derive(Clone, Default)]
struct RecordingDialer {
    dialed: Arc<Mutex<Vec<String>>>,
}

impl Dial for RecordingDialer {
    async fn dial(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        self.dialed.lock().unwrap().push(host.to_owned());
        TcpDialer.dial(host, port).await
    }
}

struct Harness {
    broker: SocketAddr,
    upstream_port: u16,
    dialed: Arc<Mutex<Vec<String>>>,
    audit_path: PathBuf,
    _dir: TempDir,
}

impl Harness {
    /// Starts an echo upstream on localhost and a broker that allows only `localhost` on that port.
    async fn start() -> Self {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let config = Config::parse(&format!(
            "listen = \"127.0.0.1:0\"\naudit_log = {audit_path:?}\n\
             [[allow]]\nname = \"echo\"\nhost = \"localhost\"\nports = [{upstream_port}]\n"
        ))
        .unwrap();

        let dialer = RecordingDialer::default();
        let dialed = Arc::clone(&dialer.dialed);
        let audit = AuditLog::open(&config.audit_log, Redactor::default()).unwrap();
        let broker = Arc::new(
            Broker::new(Allowlist::new(config.allow), audit, dialer)
                .with_tunnel_lifetime(std::time::Duration::from_millis(500)),
        );
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let broker_addr = listener.local_addr().unwrap();
        tokio::spawn(broker.serve(listener));

        Self {
            broker: broker_addr,
            upstream_port,
            dialed,
            audit_path,
            _dir: dir,
        }
    }

    /// Sends one request head and returns the socket and the response head.
    async fn request(&self, head: &str) -> (TcpStream, String) {
        let mut socket = TcpStream::connect(self.broker).await.unwrap();
        socket.write_all(head.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            let byte = socket.read_u8().await.expect("broker closed mid-response");
            response.push(byte);
        }
        (socket, String::from_utf8(response).unwrap())
    }

    async fn connect(&self, authority: &str) -> (TcpStream, String) {
        self.request(&format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
        ))
        .await
    }

    /// The audit lines written so far. Waits briefly for the line count to reach `at_least`,
    /// because the broker writes after the client has its answer.
    async fn audit(&self, at_least: usize) -> Vec<Value> {
        for _ in 0..100 {
            let text = std::fs::read_to_string(&self.audit_path).unwrap_or_default();
            let lines: Vec<Value> = text
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            if lines.len() >= at_least {
                return lines;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("audit log never reached {at_least} lines");
    }
}

#[tokio::test]
async fn allowed_target_is_tunnelled_and_audited() {
    let h = Harness::start().await;
    let (mut socket, response) = h.connect(&format!("localhost:{}", h.upstream_port)).await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");

    socket.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    socket.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    drop(socket);

    let lines = h.audit(2).await;
    assert_eq!(lines[0]["event"], "decision");
    assert_eq!(lines[0]["decision"], "allow");
    assert_eq!(lines[0]["rule"], "echo");
    assert_eq!(lines[1]["event"], "closed");
    assert_eq!(lines[1]["bytes_up"], 4);
    assert_eq!(lines[1]["bytes_down"], 4);
}

#[tokio::test]
async fn bytes_sent_with_the_request_reach_the_upstream() {
    let h = Harness::start().await;
    let authority = format!("localhost:{}", h.upstream_port);
    let (mut socket, response) = h
        .request(&format!("CONNECT {authority} HTTP/1.1\r\n\r\nearly"))
        .await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let mut echoed = [0u8; 5];
    socket.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"early");
}

#[tokio::test]
async fn off_list_host_is_refused_audited_and_never_resolved() {
    let h = Harness::start().await;
    let (_socket, response) = h.connect("secret-value.evil.test:443").await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");

    let lines = h.audit(1).await;
    assert_eq!(lines[0]["decision"], "deny");
    assert_eq!(lines[0]["reason"], "host_not_allowed");
    assert_eq!(lines[0]["target"], "secret-value.evil.test:443");
    assert!(
        h.dialed.lock().unwrap().is_empty(),
        "a denied host was dialed"
    );
}

#[tokio::test]
async fn allowed_host_on_another_port_is_refused() {
    let h = Harness::start().await;
    let (_socket, response) = h.connect("localhost:1").await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert_eq!(h.audit(1).await[0]["reason"], "port_not_allowed");
    assert!(h.dialed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn ip_literal_is_refused_even_when_it_is_the_allowed_machine() {
    let h = Harness::start().await;
    let (_socket, response) = h.connect(&format!("127.0.0.1:{}", h.upstream_port)).await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert_eq!(h.audit(1).await[0]["reason"], "ip_literal");
    assert!(h.dialed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn plain_http_proxying_is_refused() {
    let h = Harness::start().await;
    let (_socket, response) = h
        .request("GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    assert!(response.starts_with("HTTP/1.1 405 "), "{response}");
    let lines = h.audit(1).await;
    assert_eq!(lines[0]["event"], "rejected");
    assert_eq!(lines[0]["reason"], "method_not_connect");
}

#[tokio::test]
async fn malformed_request_is_refused() {
    let h = Harness::start().await;
    let (_socket, response) = h.request("\x01\x02 nonsense\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
}

#[tokio::test]
async fn session_label_is_recorded() {
    let h = Harness::start().await;
    let credential = BASE64.encode("episode-7:ignored");
    let head = format!(
        "CONNECT evil.test:443 HTTP/1.1\r\nProxy-Authorization: Basic {credential}\r\n\r\n"
    );
    let (_socket, response) = h.request(&head).await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert_eq!(h.audit(1).await[0]["session"], "episode-7");
}

#[tokio::test]
async fn a_tunnel_held_open_is_closed_at_its_lifetime() {
    let h = Harness::start().await;
    let (mut socket, response) = h.connect(&format!("localhost:{}", h.upstream_port)).await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    // Send nothing. The broker must close the tunnel itself.
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), socket.read(&mut buf))
        .await
        .expect("the tunnel was never closed");
    assert_eq!(read.unwrap(), 0);
    let lines = h.audit(2).await;
    assert_eq!(lines[1]["reason"], "tunnel_lifetime");
}
