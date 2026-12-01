//! Append-only JSON-lines audit log. Every line passes through a [`Redactor`] before it is written.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

const REDACTED: &str = "[REDACTED]";
/// Secrets shorter than this are not registered: replacing them would mangle ordinary text.
pub const MIN_SECRET_LEN: usize = 8;

/// Replaces known secret values in text. The last line of defence: records are built without
/// secrets, and this guarantees none reaches the file if that ever fails.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    pub fn new(secrets: impl IntoIterator<Item = String>) -> Self {
        let mut secrets: Vec<String> = secrets
            .into_iter()
            .filter(|s| s.len() >= MIN_SECRET_LEN)
            .collect();
        // Longest first, so a secret that contains another is replaced whole.
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        Self { secrets }
    }

    pub fn redact(&self, text: &str) -> String {
        self.secrets.iter().fold(text.to_owned(), |text, secret| {
            text.replace(secret, REDACTED)
        })
    }
}

/// What happened, in the audit log's vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// The broker allowed or denied a request.
    Decision,
    /// An allowed tunnel finished.
    Closed,
    /// The request never reached a decision (malformed, wrong method, upstream unreachable).
    Rejected,
    /// One request inside an intercepted connection, forwarded or refused.
    Request,
    /// Every session's legs were forgotten (SIGHUP, between episodes).
    SessionsReset,
}

/// One audit line. Fields that do not apply to an event are left out of the JSON.
#[derive(Debug, Clone, Serialize)]
pub struct Record<'a> {
    pub ts_ms: u128,
    pub conn: u64,
    pub event: Event,
    pub client: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The credential swapped into the request, by name; never its value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<&'a str>,
    /// How many secrets were replaced in the response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scrubbed: Option<usize>,
    /// The labelled endpoint the session rule matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<&'a str>,
    /// The session's legs before this request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legs: Option<&'a str>,
    /// What the approver answered, when it was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ask: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_up: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_down: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u128>,
}

impl<'a> Record<'a> {
    pub fn new(event: Event, conn: u64, client: &'a str) -> Self {
        Self {
            ts_ms: now_ms(),
            conn,
            event,
            client,
            session: None,
            target: None,
            decision: None,
            rule: None,
            reason: None,
            method: None,
            path: None,
            status: None,
            credential: None,
            scrubbed: None,
            endpoint: None,
            legs: None,
            ask: None,
            bytes_up: None,
            bytes_down: None,
            duration_ms: None,
        }
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// The audit file. Opened in append mode; each record is one `write` of one line.
#[derive(Debug)]
pub struct AuditLog {
    file: Mutex<File>,
    redactor: Redactor,
}

impl AuditLog {
    pub fn open(path: &Path, redactor: Redactor) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            file: Mutex::new(file),
            redactor,
        })
    }

    pub fn write(&self, record: &Record<'_>) -> io::Result<()> {
        let mut line = self.redactor.redact(&serde_json::to_string(record)?);
        line.push('\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("audit log lock poisoned"))?;
        file.write_all(line.as_bytes())
    }

    /// Writes a record; on failure logs why and returns `false`, so the caller can refuse.
    pub fn append(&self, record: &Record<'_>) -> bool {
        match self.write(record) {
            Ok(()) => true,
            Err(err) => {
                tracing::error!(%err, "audit write failed");
                false
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SECRET: &str = "fixture-value-that-must-not-be-logged";

    #[test]
    fn redactor_replaces_every_occurrence() {
        let redactor = Redactor::new([SECRET.to_owned()]);
        let out = redactor.redact(&format!("a {SECRET} b {SECRET}"));
        assert_eq!(out, "a [REDACTED] b [REDACTED]");
    }

    #[test]
    fn redactor_prefers_the_longer_secret() {
        let redactor = Redactor::new(["abcdefgh".to_owned(), "abcdefgh-longer".to_owned()]);
        assert_eq!(redactor.redact("x abcdefgh-longer y"), "x [REDACTED] y");
    }

    #[test]
    fn redactor_ignores_short_values() {
        let redactor = Redactor::new(["a".to_owned()]);
        assert_eq!(redactor.redact("banana"), "banana");
    }

    #[test]
    fn log_appends_one_json_line_per_record_and_never_a_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/audit.jsonl");
        let log = AuditLog::open(&path, Redactor::new([SECRET.to_owned()])).unwrap();

        let target = format!("{SECRET}.evil.test:443");
        let mut record = Record::new(Event::Decision, 1, "10.0.0.2:5555");
        record.target = Some(&target);
        record.decision = Some("deny");
        log.write(&record).unwrap();
        log.write(&Record::new(Event::Closed, 1, "10.0.0.2:5555"))
            .unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(SECRET));
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["target"], "[REDACTED].evil.test:443");
        assert_eq!(lines[0]["decision"], "deny");
        assert!(lines[1].get("target").is_none());
    }

    #[test]
    fn reopening_keeps_earlier_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        for conn in 0..2 {
            let log = AuditLog::open(&path, Redactor::default()).unwrap();
            log.write(&Record::new(Event::Rejected, conn, "c")).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
    }
}
