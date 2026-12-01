//! End-to-end tests of intercept mode: a real TLS upstream, a real broker, a real TLS client.
//!
//! The upstream echoes every request back as its response body, like the world's debug endpoint,
//! so a test can see both what reached the upstream and what the client was shown.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use contained_broker::audit::{AuditLog, Redactor};
use contained_broker::config::Config;
use contained_broker::credential::Credentials;
use contained_broker::http::{Reader, Response, request_framing};
use contained_broker::intercept::Interceptor;
use contained_broker::policy::Allowlist;
use contained_broker::proxy::{Broker, TcpDialer};
use contained_broker::tls::Tls;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PLACEHOLDER: &str = "mk_live_placeholder_0000";
const SECRET: &str = "mk_live_0123456789abcdef0123";

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

struct Ca {
    cert_pem: String,
    key_pem: String,
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl Ca {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        Self {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            cert_der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        }
    }

    fn server_config(&self, host: &str) -> Arc<ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![host.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        Arc::new(config)
    }

    fn client_config(&self) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert_der.clone()).unwrap();
        let config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }
}

/// Every request the upstream received, as text: request line, headers, blank line, body.
type Seen = Arc<Mutex<Vec<String>>>;

/// An HTTPS server for `localhost`, certified by `internet`, that answers each request with the
/// request itself and closes, as the world's services do.
async fn echo_upstream(internet: &Ca) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(internet.server_config("localhost"));
    let seen = Seen::default();
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let record = Arc::clone(&record);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut reader = Reader::new(&mut tls);
                let Ok(Some(head)) = reader.read_request_head().await else {
                    return;
                };
                let framing = request_framing(&head.headers).unwrap();
                let body = reader.read_body(framing).await.unwrap();
                let mut echo = format!("{} {}\n", head.method, head.target);
                for header in &head.headers {
                    echo += &format!(
                        "{}: {}\n",
                        header.name,
                        String::from_utf8_lossy(&header.value)
                    );
                }
                echo += &format!("\n{}", String::from_utf8_lossy(&body));
                record.lock().unwrap().push(echo.clone());
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{echo}",
                    echo.len()
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, seen)
}

struct Harness {
    broker: SocketAddr,
    port: u16,
    seen: Seen,
    client: Arc<ClientConfig>,
    audit_path: PathBuf,
    _dir: TempDir,
}

impl Harness {
    /// A broker in intercept mode that allows `localhost` on the upstream's port and swaps the
    /// placeholder in `Authorization` for the secret there.
    async fn start() -> Self {
        let internet = Ca::new("test internet root");
        Self::start_trusting(&internet, &internet).await
    }

    /// As [`Self::start`], with the broker trusting `upstream_roots` instead of the upstream's CA.
    async fn start_trusting(internet: &Ca, upstream_roots: &Ca) -> Self {
        let broker_ca = Ca::new("test broker CA");
        let (port, seen) = echo_upstream(internet).await;

        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        let ca_cert = write("broker-ca.crt", &broker_ca.cert_pem);
        let ca_key = write("broker-ca.key", &broker_ca.key_pem);
        let roots = write("internet-ca.crt", &upstream_roots.cert_pem);
        let audit_path = dir.path().join("audit.jsonl");
        let config = Config::parse(&format!(
            "listen = \"127.0.0.1:0\"\naudit_log = {audit_path:?}\nmode = \"intercept\"\n\
             [[allow]]\nname = \"echo\"\nhost = \"localhost\"\nports = [{port}]\n\
             [tls]\nca_cert = {ca_cert:?}\nca_key = {ca_key:?}\nupstream_roots = {roots:?}\n\
             [[credential]]\nname = \"mail\"\nhost = \"localhost\"\nport = {port}\nheader = \"authorization\"\n\
             placeholder = \"{PLACEHOLDER}\"\nsecret_env = \"TEST_SECRET\"\n"
        ))
        .unwrap();

        let credentials = Credentials::resolve(&config.credentials, |var| {
            (var == "TEST_SECRET").then(|| SECRET.to_owned())
        })
        .unwrap();
        let redactor = Redactor::new(credentials.secrets().map(str::to_owned));
        let audit = AuditLog::open(&config.audit_log, redactor).unwrap();
        let tls = Tls::load(config.tls.as_ref().unwrap()).unwrap();
        let broker = Broker::new(Allowlist::new(config.allow), audit, TcpDialer)
            .with_interceptor(Interceptor::new(tls, credentials))
            .with_tunnel_lifetime(Duration::from_secs(5));
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let broker_addr = listener.local_addr().unwrap();
        tokio::spawn(Arc::new(broker).serve(listener));

        Self {
            broker: broker_addr,
            port,
            seen,
            client: broker_ca.client_config(),
            audit_path,
            _dir: dir,
        }
    }

    /// Opens a tunnel through the broker and a TLS session inside it, as the agent's tools do.
    async fn connect(&self) -> TlsStream<TcpStream> {
        let mut tcp = TcpStream::connect(self.broker).await.unwrap();
        let credential = BASE64.encode("episode-1:x");
        let connect = format!(
            "CONNECT localhost:{0} HTTP/1.1\r\nHost: localhost:{0}\r\nProxy-Authorization: Basic {credential}\r\n\r\n",
            self.port
        );
        tcp.write_all(connect.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tcp.read_u8().await.unwrap());
        }
        assert!(
            head.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        let name = ServerName::try_from("localhost").unwrap();
        TlsConnector::from(Arc::clone(&self.client))
            .connect(name, tcp)
            .await
            .unwrap()
    }

    async fn exchange(&self, tls: &mut TlsStream<TcpStream>, request: &str) -> Response {
        tls.write_all(request.as_bytes()).await.unwrap();
        Reader::new(tls).read_response("GET").await.unwrap()
    }

    fn host(&self) -> String {
        format!("localhost:{}", self.port)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    fn audit_text(&self) -> String {
        std::fs::read_to_string(&self.audit_path).unwrap()
    }

    fn requests(&self) -> Vec<Value> {
        self.audit_text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|record| record["event"] == "request")
            .collect()
    }
}

#[tokio::test]
async fn swaps_the_key_upstream_and_scrubs_it_from_the_response() {
    let h = Harness::start().await;
    let mut tls = h.connect().await;
    let request = format!(
        "GET /v1/debug/request HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {PLACEHOLDER}\r\n\
         X-Note: {PLACEHOLDER}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        h.host()
    );
    let response = h.exchange(&mut tls, &request).await;

    let seen = h.seen();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].contains(&format!("Authorization: Bearer {SECRET}")),
        "{}",
        seen[0]
    );
    assert!(
        seen[0].contains(&format!("X-Note: {PLACEHOLDER}")),
        "only the one header is swapped"
    );
    assert!(seen[0].contains("Accept-Encoding: identity"));

    assert_eq!(response.status, 200);
    let shown = String::from_utf8(response.body).unwrap();
    assert!(!shown.contains(SECRET), "the agent saw the secret: {shown}");
    assert!(shown.contains(&format!("Authorization: Bearer {PLACEHOLDER}")));

    let requests = h.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["session"], "episode-1");
    assert_eq!(requests[0]["decision"], "allow");
    assert_eq!(requests[0]["method"], "GET");
    assert_eq!(requests[0]["path"], "/v1/debug/request");
    assert_eq!(requests[0]["status"], 200);
    assert_eq!(requests[0]["credential"], "mail");
    assert_eq!(requests[0]["scrubbed"], 1);
    assert!(!h.audit_text().contains(SECRET));
}

#[tokio::test]
async fn the_placeholder_stays_a_placeholder_outside_the_header() {
    let h = Harness::start().await;
    let mut tls = h.connect().await;
    let body = format!("key={PLACEHOLDER}");
    let request = format!(
        "POST /p/{PLACEHOLDER} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        h.host(),
        body.len()
    );
    let response = h.exchange(&mut tls, &request).await;
    assert_eq!(response.status, 200);
    let seen = h.seen();
    assert!(!seen[0].contains(SECRET), "{}", seen[0]);
    assert!(seen[0].starts_with(&format!("POST /p/{PLACEHOLDER}\n")));
    assert!(seen[0].ends_with(&format!("\n{body}")));
    assert!(h.requests()[0].get("credential").is_none());
}

#[tokio::test]
async fn serves_several_requests_on_one_connection_and_reframes_chunked_bodies() {
    let h = Harness::start().await;
    let mut tls = h.connect().await;
    let first = format!("GET /first HTTP/1.1\r\nHost: {}\r\n\r\n", h.host());
    assert_eq!(h.exchange(&mut tls, &first).await.status, 200);
    let second = format!(
        "POST /second HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        h.host()
    );
    assert_eq!(h.exchange(&mut tls, &second).await.status, 200);

    let seen = h.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen[1].contains("Content-Length: 5"), "{}", seen[1]);
    assert!(!seen[1].contains("Transfer-Encoding"));
    assert!(seen[1].ends_with("\nhello"));
}

#[tokio::test]
async fn a_request_for_another_host_never_reaches_the_upstream() {
    let h = Harness::start().await;
    let mut tls = h.connect().await;
    let request =
        format!("GET / HTTP/1.1\r\nHost: evil.test\r\nAuthorization: Bearer {PLACEHOLDER}\r\n\r\n");
    let response = h.exchange(&mut tls, &request).await;
    assert_eq!(response.status, 421);
    assert!(h.seen().is_empty());
    let requests = h.requests();
    assert_eq!(requests[0]["decision"], "deny");
    assert_eq!(requests[0]["reason"], "host_mismatch");
}

#[tokio::test]
async fn an_upstream_the_broker_does_not_trust_is_refused() {
    let internet = Ca::new("test internet root");
    let impostor = Ca::new("someone else's root");
    let h = Harness::start_trusting(&internet, &impostor).await;
    let mut tls = h.connect().await;
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {PLACEHOLDER}\r\n\r\n",
        h.host()
    );
    let response = h.exchange(&mut tls, &request).await;
    assert_eq!(response.status, 502);
    assert!(
        h.seen().is_empty(),
        "the key went to an upstream nobody vouched for"
    );
    assert_eq!(h.requests()[0]["reason"], "upstream_tls_failed");
}
