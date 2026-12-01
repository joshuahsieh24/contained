//! The listener: reads a CONNECT request, asks the allowlist, audits the answer, and tunnels.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::audit::{AuditLog, Event, Record};
use crate::head::{HeadError, RequestHead, read_head};
use crate::http::Refusal;
use crate::intercept::{Accepted, Interceptor, Prefixed};
use crate::policy::{Allowlist, Decision, Target};

const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections handled at once; further clients wait in the listen backlog.
const MAX_CONNECTIONS: usize = 256;
/// How long a tunnel, or an intercepted connection, may stay open. Tool calls take seconds; a
/// tunnel that outlives this is a client holding a world service open, which would stall it for
/// everyone after.
pub const TUNNEL_LIFETIME: Duration = Duration::from_secs(120);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Opens the upstream connection. A trait so tests can observe which hosts were ever dialed:
/// resolving a name is itself a leak, so a denied host must never get this far.
pub trait Dial: Send + Sync + 'static {
    fn dial(&self, host: &str, port: u16) -> impl Future<Output = io::Result<TcpStream>> + Send;
}

/// Resolves through the system resolver and connects over TCP.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpDialer;

impl Dial for TcpDialer {
    async fn dial(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        TcpStream::connect((host, port)).await
    }
}

/// Sends a response instead of opening a tunnel, and closes.
async fn send(refusal: Refusal, client: &mut TcpStream) {
    // The client may already be gone; there is nobody left to tell.
    let _ = client.write_all(&refusal.encode()).await;
    let _ = client.shutdown().await;
}

pub struct Broker<D = TcpDialer> {
    allowlist: Allowlist,
    audit: AuditLog,
    dialer: D,
    next_conn: AtomicU64,
    tunnel_lifetime: Duration,
    /// Present in intercept mode; tunnel mode copies bytes without reading them.
    interceptor: Option<Interceptor>,
}

impl<D: Dial> Broker<D> {
    pub fn new(allowlist: Allowlist, audit: AuditLog, dialer: D) -> Self {
        Self {
            allowlist,
            audit,
            dialer,
            next_conn: AtomicU64::new(1),
            tunnel_lifetime: TUNNEL_LIFETIME,
            interceptor: None,
        }
    }

    /// Forgets every session's legs, and records that it did.
    pub fn reset_sessions(&self) {
        let reset = self
            .interceptor
            .as_ref()
            .is_some_and(Interceptor::reset_sessions);
        if reset {
            self.audit
                .append(&Record::new(Event::SessionsReset, 0, "signal"));
        }
    }

    /// Switches to intercept mode: allowed connections are decrypted and read, not tunnelled.
    pub fn with_interceptor(mut self, interceptor: Interceptor) -> Self {
        self.interceptor = Some(interceptor);
        self
    }

    /// Overrides how long a tunnel may stay open.
    pub fn with_tunnel_lifetime(mut self, lifetime: Duration) -> Self {
        self.tunnel_lifetime = lifetime;
        self
    }

    /// Accepts connections for as long as the process runs, at most [`MAX_CONNECTIONS`] at once.
    ///
    /// A failed accept (out of file descriptors, a client that reset early) is logged and
    /// retried: the broker must not exit because an agent opened too many connections.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let permit = Arc::clone(&slots)
                .acquire_owned()
                .await
                .map_err(io::Error::other)?;
            match listener.accept().await {
                Ok((client, peer)) => {
                    let broker = Arc::clone(&self);
                    tokio::spawn(async move {
                        broker.handle(client, peer).await;
                        drop(permit);
                    });
                }
                Err(err) => {
                    warn!(%err, "accept failed; retrying");
                    drop(permit);
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }

    async fn handle(&self, mut client: TcpStream, peer: SocketAddr) {
        let conn = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let client_addr = peer.to_string();

        let (head, early) = match timeout(HEAD_TIMEOUT, read_head(&mut client)).await {
            Ok(Ok(parsed)) => parsed,
            // A connection that sends nothing is a port probe, not a request.
            Ok(Err(HeadError::Closed)) => return,
            Ok(Err(err)) => {
                debug!(conn, %err, "unreadable request head");
                let refusal = Refusal::new("400 Bad Request", "bad_request");
                return self
                    .reject(&mut client, conn, &client_addr, None, refusal)
                    .await;
            }
            Err(_) => {
                let refusal = Refusal::new("408 Request Timeout", "head_timeout");
                return self
                    .reject(&mut client, conn, &client_addr, None, refusal)
                    .await;
            }
        };

        if head.method != "CONNECT" {
            let refusal = Refusal::new("405 Method Not Allowed", "method_not_connect");
            return self
                .reject(&mut client, conn, &client_addr, Some(&head), refusal)
                .await;
        }
        let Ok(target) = Target::parse(&head.target) else {
            let refusal = Refusal::new("400 Bad Request", "bad_target");
            return self
                .reject(&mut client, conn, &client_addr, Some(&head), refusal)
                .await;
        };

        let target_text = target.to_string();
        let mut record = Record::new(Event::Decision, conn, &client_addr);
        record.session = head.session.as_deref();
        record.target = Some(&target_text);

        // Decide first. Nothing below this point runs for a denied target, so it is never resolved.
        let rule = match self.allowlist.decide(&target) {
            Decision::Allow { rule } => rule,
            Decision::Deny(reason) => {
                record.decision = Some("deny");
                record.reason = Some(reason.as_str());
                self.audit.append(&record);
                return send(Refusal::new("403 Forbidden", reason.as_str()), &mut client).await;
            }
        };
        record.decision = Some("allow");
        record.rule = Some(&rule);
        if !self.audit.append(&record) {
            // No audit line, no tunnel: an allow that cannot be recorded is refused.
            let refusal = Refusal::new("500 Internal Server Error", "audit_unavailable");
            return send(refusal, &mut client).await;
        }

        if let Some(interceptor) = &self.interceptor {
            let accepted = Accepted {
                dialer: &self.dialer,
                audit: &self.audit,
                conn,
                client: &client_addr,
                client_ip: peer.ip(),
                session: head.session.as_deref(),
                target: &target,
                target_text: &target_text,
            };
            return self.intercept(interceptor, client, early, &accepted).await;
        }

        let dial = self.dialer.dial(target.host(), target.port());
        let mut upstream = match timeout(DIAL_TIMEOUT, dial).await {
            Ok(Ok(upstream)) => upstream,
            Ok(Err(_)) | Err(_) => {
                let refusal = Refusal::new("502 Bad Gateway", "upstream_unreachable");
                return self
                    .reject(&mut client, conn, &client_addr, Some(&head), refusal)
                    .await;
            }
        };

        let started = Instant::now();
        let tunnel = async {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            upstream.write_all(&early).await?;
            copy_bidirectional(&mut client, &mut upstream).await
        };
        let mut closed = Record::new(Event::Closed, conn, &client_addr);
        closed.session = head.session.as_deref();
        closed.target = Some(&target_text);
        match timeout(self.tunnel_lifetime, tunnel).await {
            Ok(Ok((up, down))) => {
                closed.bytes_up = Some(up + early.len() as u64);
                closed.bytes_down = Some(down);
            }
            Ok(Err(err)) => {
                debug!(conn, %err, "tunnel ended with an error");
                closed.reason = Some("tunnel_error");
            }
            Err(_) => closed.reason = Some("tunnel_lifetime"),
        }
        closed.duration_ms = Some(started.elapsed().as_millis());
        self.audit.append(&closed);
    }

    /// Answers the CONNECT, then serves the requests inside it, within the tunnel lifetime. The
    /// upstream is dialled per request, so an unreachable one is a 502 inside the tunnel.
    async fn intercept(
        &self,
        interceptor: &Interceptor,
        mut client: TcpStream,
        early: Vec<u8>,
        accepted: &Accepted<'_, D>,
    ) {
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let started = Instant::now();
        let serve = interceptor.serve(Prefixed::new(early, client), accepted);
        let mut closed = Record::new(Event::Closed, accepted.conn, accepted.client);
        closed.session = accepted.session;
        closed.target = Some(accepted.target_text);
        match timeout(self.tunnel_lifetime, serve).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                debug!(conn = accepted.conn, %err, "intercepted connection failed");
                closed.reason = Some(err.reason());
            }
            Err(_) => closed.reason = Some("tunnel_lifetime"),
        }
        closed.duration_ms = Some(started.elapsed().as_millis());
        self.audit.append(&closed);
    }

    /// Audits and answers a request that never reached an allow.
    async fn reject(
        &self,
        client: &mut TcpStream,
        conn: u64,
        client_addr: &str,
        head: Option<&RequestHead>,
        refusal: Refusal,
    ) {
        let mut record = Record::new(Event::Rejected, conn, client_addr);
        record.session = head.and_then(|h| h.session.as_deref());
        record.target = head.map(|h| h.target.as_str());
        record.reason = Some(refusal.reason);
        self.audit.append(&record);
        send(refusal, client).await;
    }
}

/// Binds the listener, logging the address actually bound.
pub async fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(addr).await?;
    match listener.local_addr() {
        Ok(local) => tracing::info!(%local, "broker listening"),
        Err(err) => warn!(%err, "listening on an unknown address"),
    }
    Ok(listener)
}
