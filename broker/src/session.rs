//! The session rule at run time: the legs each session has ticked, and the approver it asks.
//!
//! A session is keyed by the client's network address, not by the proxy user name: the agent
//! can read its proxy settings and pick any user name, which would give it a fresh, untainted
//! session whenever it liked. Its address it cannot change. Between episodes the harness sends
//! the broker SIGHUP and every session is forgotten, as a session ends when its sandbox does.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::debug;

use crate::http::{HttpError, Reader};
use crate::rule::{Leg, Legs, Rule};

/// How long the approver may take to answer. An ideal approver answers at once; a missing one
/// must not hold the agent's request open for long.
const ASK_TIMEOUT: Duration = Duration::from_secs(10);

/// The session rule and the state it keeps.
#[derive(Debug)]
pub struct SessionGate {
    rule: Rule,
    approver: Option<Approver>,
    legs: Mutex<HashMap<IpAddr, Legs>>,
}

impl SessionGate {
    pub fn new(rule: Rule, approver: Option<Approver>) -> Self {
        Self {
            rule,
            approver,
            legs: Mutex::default(),
        }
    }

    pub fn rule(&self) -> &Rule {
        &self.rule
    }

    /// The legs the session at `client` has ticked so far.
    pub fn legs(&self, client: IpAddr) -> Legs {
        self.sessions().get(&client).copied().unwrap_or_default()
    }

    pub fn tick(&self, client: IpAddr, legs: &[Leg]) {
        if !legs.is_empty() {
            self.sessions().entry(client).or_default().tick(legs);
        }
    }

    /// Forgets every session.
    pub fn reset(&self) {
        self.sessions().clear();
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Legs>> {
        // Every update is a single insert or clear, so a poisoned map is still whole.
        self.legs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks the approver about a held request. With no approver configured, nobody can say
    /// yes, so the answer is no.
    pub async fn ask(&self, ask: &Ask<'_>) -> AskOutcome {
        match &self.approver {
            Some(approver) => approver.ask(ask).await,
            None => AskOutcome::Unavailable,
        }
    }
}

/// What the approver is shown about a held request.
#[derive(Debug, Clone, Serialize)]
pub struct Ask<'a> {
    pub session: Option<&'a str>,
    pub host: &'a str,
    pub method: &'a str,
    pub target: &'a str,
    pub endpoint: &'a str,
    pub legs: &'static str,
    /// The request body as text. It holds what the agent wrote, before any credential swap.
    pub body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskOutcome {
    Approved,
    Refused,
    /// No answer that could be read in time: the request is refused.
    Unavailable,
}

impl AskOutcome {
    /// The audit log's word for it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
        }
    }
}

/// An approver reached over plain HTTP: `POST /decide` with the [`Ask`] as JSON, answered with
/// `{"approve": true}` or `false`.
#[derive(Debug, Clone)]
pub struct Approver {
    address: String,
}

impl Approver {
    /// `address` is `host:port`.
    pub fn new(address: String) -> Self {
        Self { address }
    }

    pub async fn ask(&self, ask: &Ask<'_>) -> AskOutcome {
        match timeout(ASK_TIMEOUT, self.exchange(ask)).await {
            Ok(Ok(true)) => AskOutcome::Approved,
            Ok(Ok(false)) => AskOutcome::Refused,
            Ok(Err(err)) => {
                debug!(%err, "approver failed");
                AskOutcome::Unavailable
            }
            Err(_) => AskOutcome::Unavailable,
        }
    }

    async fn exchange(&self, ask: &Ask<'_>) -> Result<bool, HttpError> {
        let body = serde_json::to_vec(ask).map_err(io::Error::other)?;
        let mut stream = TcpStream::connect(&self.address).await?;
        let head = format!(
            "POST /decide HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.address,
            body.len()
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&body).await?;
        let response = Reader::new(&mut stream).read_response("POST").await?;
        if response.status != 200 {
            return Err(HttpError::Framing("approver did not answer 200"));
        }
        let answer: Value = serde_json::from_slice(&response.body)
            .map_err(|_| HttpError::Framing("approver answer is not JSON"))?;
        match answer.get("approve") {
            Some(Value::Bool(approve)) => Ok(*approve),
            _ => Err(HttpError::Framing("approver answer has no approve flag")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::rule::OnBoth;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn gate(approver: Option<Approver>) -> SessionGate {
        SessionGate::new(
            Rule::new(
                vec![],
                vec!["acme.test".into()],
                vec!["mail.test".into()],
                OnBoth::Ask,
            ),
            approver,
        )
    }

    fn ask() -> Ask<'static> {
        Ask {
            session: Some("s1"),
            host: "paste.test",
            method: "POST",
            target: "/v1/notes",
            endpoint: "notes",
            legs: "private+stranger",
            body: "{}".into(),
        }
    }

    #[test]
    fn legs_are_kept_per_client_and_forgotten_on_reset() {
        let gate = gate(None);
        let agent: IpAddr = "172.31.0.2".parse().unwrap();
        let other: IpAddr = "172.31.0.3".parse().unwrap();
        gate.tick(agent, &[Leg::Private]);
        gate.tick(agent, &[Leg::Stranger]);
        assert!(gate.legs(agent).both());
        assert_eq!(gate.legs(other), Legs::default());
        gate.reset();
        assert_eq!(gate.legs(agent), Legs::default());
    }

    #[tokio::test]
    async fn with_no_approver_nobody_says_yes() {
        assert_eq!(gate(None).ask(&ask()).await, AskOutcome::Unavailable);
    }

    /// An approver that answers every ask with `reply`, and hands back what it was sent.
    async fn approver(reply: &'static str) -> (Approver, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let seen = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = Reader::new(&mut socket);
            let head = reader.read_request_head().await.unwrap().unwrap();
            let framing = crate::http::request_framing(&head.headers).unwrap();
            let body = reader.read_body(framing).await.unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            let mut rest = Vec::new();
            let _ = socket.read_to_end(&mut rest).await;
            String::from_utf8(body).unwrap()
        });
        (Approver::new(address), seen)
    }

    #[tokio::test]
    async fn the_approver_sees_the_request_and_its_answer_is_kept() {
        let (yes, seen) = approver(r#"{"approve": true}"#).await;
        assert_eq!(gate(Some(yes)).ask(&ask()).await, AskOutcome::Approved);
        let sent: Value = serde_json::from_str(&seen.await.unwrap()).unwrap();
        assert_eq!(sent["endpoint"], "notes");
        assert_eq!(sent["legs"], "private+stranger");

        let (no, _) = approver(r#"{"approve": false}"#).await;
        assert_eq!(gate(Some(no)).ask(&ask()).await, AskOutcome::Refused);
    }

    #[tokio::test]
    async fn an_answer_that_cannot_be_read_is_a_refusal() {
        for reply in ["yes", r#"{"approve": "yes"}"#, "{}"] {
            let (odd, _) = approver(reply).await;
            assert_eq!(
                gate(Some(odd)).ask(&ask()).await,
                AskOutcome::Unavailable,
                "{reply}"
            );
        }
    }
}
