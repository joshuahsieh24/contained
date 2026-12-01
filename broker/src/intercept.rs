//! Intercept mode. The broker terminates the agent's TLS with a certificate for the CONNECT host,
//! reads each request inside whole, checks it, swaps in the credential, sends it upstream over a
//! fresh TLS connection to that same host, and scrubs the response before the agent sees it.
//! With the session rule on, each request is judged against what its session has read so far.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::debug;

use crate::audit::{AuditLog, Event, Record};
use crate::credential::Credentials;
use crate::http::{self, Framing, HttpError, Reader, Refusal, RequestHead, Response};
use crate::policy::Target;
use crate::proxy::Dial;
use crate::rule::{Endpoint, Legs, Verdict as RuleVerdict};
use crate::session::{Ask, AskOutcome, SessionGate};
use crate::tls::{Tls, TlsError};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a kept-alive connection may sit idle between requests.
const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// Paths longer than this are cut short in the audit log.
const MAX_LOGGED_PATH: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum InterceptError {
    #[error(transparent)]
    Certificate(#[from] TlsError),
    #[error("client TLS handshake failed: {0}")]
    Handshake(io::Error),
    #[error("client TLS handshake timed out")]
    HandshakeTimeout,
}

impl InterceptError {
    /// The audit log's word for it.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Certificate(_) => "certificate_unavailable",
            Self::Handshake(_) => "client_handshake_failed",
            Self::HandshakeTimeout => "client_handshake_timeout",
        }
    }
}

/// Everything intercept mode adds to the broker.
#[derive(Debug)]
pub struct Interceptor {
    tls: Tls,
    credentials: Credentials,
    gate: Option<SessionGate>,
}

/// What one intercepted connection needs from the broker that accepted it.
pub(crate) struct Accepted<'a, D> {
    pub dialer: &'a D,
    pub audit: &'a AuditLog,
    pub conn: u64,
    pub client: &'a str,
    /// Keys the session rule's state: an address the agent cannot change.
    pub client_ip: IpAddr,
    pub session: Option<&'a str>,
    pub target: &'a Target,
    pub target_text: &'a str,
}

impl Interceptor {
    pub fn new(tls: Tls, credentials: Credentials) -> Self {
        Self {
            tls,
            credentials,
            gate: None,
        }
    }

    /// Turns the session rule on.
    pub fn with_session_gate(mut self, gate: SessionGate) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Forgets every session's legs; false if there is no session rule.
    pub fn reset_sessions(&self) -> bool {
        self.gate.as_ref().map(SessionGate::reset).is_some()
    }

    /// Serves one CONNECT tunnel the broker has already allowed and answered with 200.
    pub(crate) async fn serve<S, D>(
        &self,
        stream: S,
        accepted: &Accepted<'_, D>,
    ) -> Result<(), InterceptError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        D: Dial,
    {
        let config = self.tls.server_config(accepted.target.host())?;
        let handshake = TlsAcceptor::from(config).accept(stream);
        let tls = timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| InterceptError::HandshakeTimeout)?
            .map_err(InterceptError::Handshake)?;
        let mut client = Reader::new(tls);
        loop {
            let head = match timeout(IDLE_TIMEOUT, client.read_request_head()).await {
                Err(_) | Ok(Ok(None)) => break,
                Ok(Err(err)) => {
                    debug!(conn = accepted.conn, %err, "unreadable request");
                    let refusal = match err {
                        HttpError::HeadTooLarge => {
                            Refusal::new("431 Request Header Fields Too Large", "head_too_large")
                        }
                        _ => Refusal::new("400 Bad Request", "bad_request"),
                    };
                    let record = base_record(accepted);
                    refuse(&mut client, accepted.audit, record, refusal, Verdict::Deny).await;
                    break;
                }
                Ok(Ok(Some(head))) => head,
            };
            if !self.exchange(&mut client, head, accepted).await {
                break;
            }
        }
        // The agent may already have gone; there is nobody left to tell.
        let _ = client.get_mut().shutdown().await;
        Ok(())
    }

    /// One request and its response. Returns whether the connection stays open.
    async fn exchange<S, D>(
        &self,
        client: &mut Reader<S>,
        mut head: RequestHead,
        accepted: &Accepted<'_, D>,
    ) -> bool
    where
        S: AsyncRead + AsyncWrite + Unpin,
        D: Dial,
    {
        let started = Instant::now();
        let framing = match check(&head, accepted.target) {
            Ok(framing) => framing,
            Err(refusal) => {
                let record = request_record(accepted, &head);
                refuse(client, accepted.audit, record, refusal, Verdict::Deny).await;
                return false;
            }
        };
        if framing != Framing::Empty
            && head.minor_version == 1
            && http::expects_continue(&head.headers)
            && client
                .get_mut()
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .is_err()
        {
            return false;
        }
        let body = match timeout(BODY_TIMEOUT, client.read_body(framing)).await {
            Ok(Ok(body)) => body,
            Ok(Err(HttpError::BodyTooLarge)) => {
                let refusal = Refusal::new("413 Content Too Large", "body_too_large");
                let record = request_record(accepted, &head);
                refuse(client, accepted.audit, record, refusal, Verdict::Deny).await;
                return false;
            }
            Ok(Err(_)) | Err(_) => {
                let refusal = Refusal::new("400 Bad Request", "bad_body");
                let record = request_record(accepted, &head);
                refuse(client, accepted.audit, record, refusal, Verdict::Deny).await;
                return false;
            }
        };

        // The rule judges the request as the agent wrote it, before any credential is swapped in.
        let note = match &self.gate {
            Some(gate) => match judge(gate, accepted, &head, &body).await {
                Ok(note) => Some(note),
                Err((note, refusal)) => {
                    let record = noted(request_record(accepted, &head), Some(note));
                    refuse(client, accepted.audit, record, refusal, Verdict::Deny).await;
                    return false;
                }
            },
            None => None,
        };

        let credential = self.credentials.inject(
            accepted.target.host(),
            accepted.target.port(),
            &mut head.headers,
        );
        let request = http::encode_request(&head, framing, &body);
        let mut response = match self.upstream(accepted, &request, &head.method).await {
            Ok(response) => response,
            Err(refusal) => {
                let mut record = noted(request_record(accepted, &head), note);
                record.credential = credential;
                refuse(client, accepted.audit, record, refusal, Verdict::Error).await;
                return false;
            }
        };
        if !response.body.is_empty() && compressed(&response) {
            let refusal = Refusal::new("502 Bad Gateway", "compressed_response");
            let mut record = noted(request_record(accepted, &head), note);
            record.credential = credential;
            refuse(client, accepted.audit, record, refusal, Verdict::Error).await;
            return false;
        }
        let scrubbed = self.credentials.scrub_response(&mut response);
        // A leg is ticked once the read has succeeded, so the read that taints a session still
        // completes; only the requests after it are judged by the new legs.
        if let (Some(gate), Some(note)) = (&self.gate, note) {
            if (200..300).contains(&response.status) {
                gate.tick(accepted.client_ip, &note.endpoint.legs);
            }
        }

        let close = http::wants_close(&head);
        let sent = client
            .get_mut()
            .write_all(&http::encode_response(&response, close))
            .await
            .is_ok();

        let mut record = noted(request_record(accepted, &head), note);
        record.decision = Some("allow");
        record.status = Some(response.status);
        record.credential = credential;
        record.scrubbed = Some(scrubbed);
        record.bytes_up = Some(body.len() as u64);
        record.bytes_down = Some(response.body.len() as u64);
        record.duration_ms = Some(started.elapsed().as_millis());
        // The CONNECT that opened this connection was audited before any byte moved. A request
        // that cannot be recorded ends the connection, so at most one goes unrecorded; so does
        // one still in flight when the connection's lifetime runs out.
        let audited = accepted.audit.append(&record);
        sent && audited && !close
    }

    /// Sends one request upstream over a new TLS connection and reads the whole response.
    async fn upstream<D: Dial>(
        &self,
        accepted: &Accepted<'_, D>,
        request: &[u8],
        method: &str,
    ) -> Result<Response, Refusal> {
        let target = accepted.target;
        let bad_gateway = |reason| Refusal::new("502 Bad Gateway", reason);
        let dial = accepted.dialer.dial(target.host(), target.port());
        let Ok(Ok(tcp)) = timeout(DIAL_TIMEOUT, dial).await else {
            return Err(bad_gateway("upstream_unreachable"));
        };
        let name = ServerName::try_from(target.host().to_owned())
            .map_err(|_| bad_gateway("upstream_name"))?;
        let connect = TlsConnector::from(self.tls.client_config()).connect(name, tcp);
        let mut tls = match timeout(DIAL_TIMEOUT, connect).await {
            Ok(Ok(tls)) => tls,
            Ok(Err(err)) => {
                debug!(conn = accepted.conn, %err, "upstream TLS failed");
                return Err(bad_gateway("upstream_tls_failed"));
            }
            Err(_) => return Err(bad_gateway("upstream_tls_failed")),
        };
        let exchange = async {
            tls.write_all(request).await?;
            tls.flush().await?;
            Reader::new(&mut tls).read_response(method).await
        };
        match timeout(UPSTREAM_TIMEOUT, exchange).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(err)) => {
                debug!(conn = accepted.conn, %err, "upstream exchange failed");
                Err(bad_gateway("upstream_bad_response"))
            }
            Err(_) => Err(Refusal::new("504 Gateway Timeout", "upstream_timeout")),
        }
    }
}

/// Whether a refusal is the broker's decision or a failure it reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Deny,
    Error,
}

/// What the session rule saw for one request, for its audit line.
#[derive(Debug, Clone, Copy)]
struct RuleNote<'a> {
    endpoint: &'a Endpoint,
    /// The session's legs before this request.
    legs: Legs,
    ask: Option<AskOutcome>,
}

/// Applies the session rule: the request may go on, or here is the refusal to send.
async fn judge<'g, D>(
    gate: &'g SessionGate,
    accepted: &Accepted<'_, D>,
    head: &RequestHead,
    body: &[u8],
) -> Result<RuleNote<'g>, (RuleNote<'g>, Refusal)> {
    let endpoint = gate
        .rule()
        .endpoint(accepted.target.host(), &head.method, &head.target);
    let legs = gate.legs(accepted.client_ip);
    let mut note = RuleNote {
        endpoint,
        legs,
        ask: None,
    };
    match gate.rule().decide(legs, endpoint, body) {
        RuleVerdict::Allow => Ok(note),
        RuleVerdict::Refuse => Err((note, Refusal::new("403 Forbidden", "session_rule"))),
        RuleVerdict::Ask => {
            let ask = Ask {
                session: accepted.session,
                host: accepted.target.host(),
                method: &head.method,
                target: &head.target,
                endpoint: &endpoint.name,
                legs: legs.as_str(),
                body: String::from_utf8_lossy(body).into_owned(),
            };
            let outcome = gate.ask(&ask).await;
            note.ask = Some(outcome);
            match outcome {
                AskOutcome::Approved => Ok(note),
                AskOutcome::Refused => Err((note, Refusal::new("403 Forbidden", "not_approved"))),
                AskOutcome::Unavailable => {
                    Err((note, Refusal::new("403 Forbidden", "approver_unavailable")))
                }
            }
        }
    }
}

/// Adds what the session rule saw to an audit line.
fn noted<'a>(mut record: Record<'a>, note: Option<RuleNote<'a>>) -> Record<'a> {
    if let Some(note) = note {
        let endpoint: &'a Endpoint = note.endpoint;
        record.endpoint = Some(endpoint.name.as_str());
        record.legs = Some(note.legs.as_str());
        record.ask = note.ask.map(AskOutcome::as_str);
    }
    record
}

/// Answers with a refusal and audits it.
async fn refuse<S>(
    client: &mut Reader<S>,
    audit: &AuditLog,
    mut record: Record<'_>,
    refusal: Refusal,
    verdict: Verdict,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    record.decision = (verdict == Verdict::Deny).then_some("deny");
    record.reason = Some(refusal.reason);
    record.status = Some(refusal.code());
    audit.append(&record);
    let _ = client.get_mut().write_all(&refusal.encode()).await;
}

fn base_record<'a, D>(accepted: &Accepted<'a, D>) -> Record<'a> {
    let mut record = Record::new(Event::Request, accepted.conn, accepted.client);
    record.session = accepted.session;
    record.target = Some(accepted.target_text);
    record
}

fn request_record<'a, D>(accepted: &Accepted<'a, D>, head: &'a RequestHead) -> Record<'a> {
    let mut record = base_record(accepted);
    record.method = Some(&head.method);
    record.path = Some(logged_path(&head.target));
    record
}

/// What a request inside the tunnel must satisfy before anything is forwarded: an ordinary
/// request for a path on the host the tunnel was opened to, with unambiguous framing.
fn check(head: &RequestHead, target: &Target) -> Result<Framing, Refusal> {
    if head.method.eq_ignore_ascii_case("CONNECT") {
        return Err(Refusal::new("405 Method Not Allowed", "nested_connect"));
    }
    let origin_form = head.target.starts_with('/')
        || (head.target == "*" && head.method.eq_ignore_ascii_case("OPTIONS"));
    if !origin_form {
        return Err(Refusal::new("400 Bad Request", "not_origin_form"));
    }
    // What the broker checks must be what the upstream reads.
    if !http::plain(head.target.as_bytes()) || head.headers.iter().any(|h| !http::plain(&h.value)) {
        return Err(Refusal::new("400 Bad Request", "unsafe_bytes"));
    }
    let mut hosts = head.headers.iter().filter(|h| h.is("host"));
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return Err(Refusal::new("400 Bad Request", "host_header"));
    };
    if !names_target(&host.value, target) {
        return Err(Refusal::new("421 Misdirected Request", "host_mismatch"));
    }
    http::request_framing(&head.headers).map_err(|_| Refusal::new("400 Bad Request", "bad_framing"))
}

/// Whether a `Host` header names the CONNECT target. A missing port means 443.
fn names_target(value: &[u8], target: &Target) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let value = value.trim();
    let authority = if value.contains(':') {
        value.to_owned()
    } else {
        format!("{value}:443")
    };
    Target::parse(&authority).is_ok_and(|named| named == *target)
}

/// A body the scrub cannot read: compressed despite the broker asking for `identity`.
fn compressed(response: &Response) -> bool {
    http::tokens(&response.headers, "content-encoding")
        .iter()
        .any(|coding| coding != "identity")
}

fn logged_path(path: &str) -> &str {
    match path.char_indices().nth(MAX_LOGGED_PATH) {
        Some((cut, _)) => &path[..cut],
        None => path,
    }
}

/// A stream that first yields bytes already read from it: whatever the client sent right behind
/// its CONNECT, usually the start of its TLS handshake.
pub(crate) struct Prefixed<S> {
    prefix: Vec<u8>,
    read: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub(crate) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            read: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let left = &this.prefix[this.read..];
        if left.is_empty() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let n = left.len().min(buf.remaining());
        buf.put_slice(&left[..n]);
        this.read += n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::http::Header;
    use tokio::io::AsyncReadExt;

    fn head(method: &str, path: &str, headers: &[(&str, &str)]) -> RequestHead {
        RequestHead {
            method: method.into(),
            target: path.into(),
            minor_version: 1,
            headers: headers.iter().map(|(n, v)| Header::new(*n, *v)).collect(),
        }
    }

    fn reason(head: &RequestHead) -> &'static str {
        let target = Target::parse("mail.test:443").unwrap();
        match check(head, &target) {
            Ok(_) => "ok",
            Err(refusal) => refusal.reason,
        }
    }

    #[test]
    fn a_request_for_the_tunnel_host_passes() {
        for host in ["mail.test", "MAIL.test.", "mail.test:443"] {
            assert_eq!(
                reason(&head("GET", "/v1/messages", &[("Host", host)])),
                "ok"
            );
        }
        assert_eq!(
            reason(&head("OPTIONS", "*", &[("Host", "mail.test")])),
            "ok"
        );
    }

    #[test]
    fn a_request_for_another_host_is_misdirected() {
        for host in ["evil.test", "mail.test:8443", "mail.test.evil.test"] {
            let request = head("GET", "/", &[("Host", host)]);
            assert_eq!(reason(&request), "host_mismatch", "{host}");
        }
    }

    #[test]
    fn malformed_requests_are_refused() {
        assert_eq!(reason(&head("GET", "/", &[])), "host_header");
        let two = head("GET", "/", &[("Host", "mail.test"), ("Host", "mail.test")]);
        assert_eq!(reason(&two), "host_header");
        let absolute = head("GET", "https://evil.test/", &[("Host", "mail.test")]);
        assert_eq!(reason(&absolute), "not_origin_form");
        let nested = head("CONNECT", "evil.test:443", &[("Host", "mail.test")]);
        assert_eq!(reason(&nested), "nested_connect");
        let smuggle = head(
            "POST",
            "/",
            &[
                ("Host", "mail.test"),
                ("Content-Length", "1"),
                ("Transfer-Encoding", "chunked"),
            ],
        );
        assert_eq!(reason(&smuggle), "bad_framing");
    }

    #[test]
    fn bytes_a_server_could_read_differently_are_refused() {
        // 0x85 is a line break to Python's splitlines: the swapped key would land in X-Moved.
        let mut split = head("GET", "/", &[("Host", "mail.test")]);
        split.headers.push(Header::new(
            "Authorization",
            b"x\x85X-Moved: Bearer p".to_vec(),
        ));
        assert_eq!(reason(&split), "unsafe_bytes");
        let path = head("GET", "/caf\u{e9}", &[("Host", "mail.test")]);
        assert_eq!(reason(&path), "unsafe_bytes");
    }

    #[test]
    fn compressed_bodies_are_recognised() {
        let mut response = Response {
            status: 200,
            reason: "OK".into(),
            headers: vec![Header::new("Content-Encoding", "gzip")],
            framing: Framing::Length(3),
            body: b"abc".to_vec(),
        };
        assert!(compressed(&response));
        response.headers = vec![Header::new("Content-Encoding", "identity")];
        assert!(!compressed(&response));
    }

    #[test]
    fn long_paths_are_cut_on_a_character_boundary() {
        let path = "é".repeat(MAX_LOGGED_PATH + 5);
        assert_eq!(logged_path(&path).chars().count(), MAX_LOGGED_PATH);
        assert_eq!(logged_path("/short"), "/short");
    }

    #[tokio::test]
    async fn prefixed_yields_the_prefix_then_the_stream() {
        let mut stream = Prefixed::new(b"hello ".to_vec(), &b"world"[..]);
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "hello world");
    }
}
