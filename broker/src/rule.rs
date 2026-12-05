//! The session rule. A person labels each endpoint: reading it gives the session private data, a
//! stranger's text, or both; sending to it may be an outside sink. Once a session has read both
//! private data and a stranger's text, a request to a sink is refused, or held for approval.
//! A request to a host that is not the user's own is a sink whatever its label says.
//!
//! Pure: labels and a request in, a verdict out. The interceptor keeps each session's legs.

use std::fmt;

use serde::Deserialize;
use serde_json::Value;

/// A source leg of the rule of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Leg {
    /// [B]: the user's private data.
    Private,
    /// [A]: text someone outside wrote, which may carry instructions.
    Stranger,
}

/// The source legs a session has ticked. Ticks are sticky for the session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Legs {
    pub private: bool,
    pub stranger: bool,
}

impl Legs {
    pub fn tick(&mut self, legs: &[Leg]) {
        for leg in legs {
            match leg {
                Leg::Private => self.private = true,
                Leg::Stranger => self.stranger = true,
            }
        }
    }

    /// Both source legs: the session now holds private data and may be following a stranger.
    pub fn both(self) -> bool {
        self.private && self.stranger
    }

    /// The audit log's form: `none`, `private`, `stranger` or `private+stranger`.
    pub fn as_str(self) -> &'static str {
        match (self.private, self.stranger) {
            (false, false) => "none",
            (true, false) => "private",
            (false, true) => "stranger",
            (true, true) => "private+stranger",
        }
    }
}

/// What happens to a request to a sink once a session has both legs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnBoth {
    Refuse,
    /// Hold it and ask the approver; refuse if it says no or cannot be reached.
    Ask,
}

/// Whether a request to an endpoint sends something outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sink {
    Never,
    Always,
    /// Only when an address in one of these JSON body fields is outside the user's domains, as
    /// mail to an outside recipient is. Every field that can name someone is listed (to, cc and
    /// bcc alike). A body that cannot be read counts as outside.
    OutsideRecipients(Vec<String>),
}

/// Which request paths an endpoint covers, compared with the path exactly as sent (the world's
/// services do not decode it either).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathPattern {
    Exact(String),
    /// Written with a trailing `*`; a lone `*` covers every path.
    Prefix(String),
}

impl PathPattern {
    pub fn parse(pattern: &str) -> Self {
        match pattern.strip_suffix('*') {
            Some(prefix) => Self::Prefix(prefix.to_owned()),
            None => Self::Exact(pattern.to_owned()),
        }
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => path.starts_with(prefix.as_str()),
        }
    }
}

/// One labelled endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub name: String,
    /// Lower-cased.
    pub host: String,
    /// Any method when absent.
    pub method: Option<String>,
    pub path: PathPattern,
    pub legs: Vec<Leg>,
    pub sink: Sink,
}

impl Endpoint {
    fn matches(&self, host: &str, method: &str, path: &str) -> bool {
        self.host == host
            && self
                .method
                .as_deref()
                .is_none_or(|m| m.eq_ignore_ascii_case(method))
            && self.path.matches(path)
    }
}

/// What the rule says about one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Refuse,
    Ask,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Allow => "allow",
            Self::Refuse => "refuse",
            Self::Ask => "ask",
        })
    }
}

/// The name the audit log gives a request no endpoint covers.
pub const UNLABELLED: &str = "unlabelled";

/// A request no label covers is treated as the worst it could be: a read of private data and
/// of a stranger's text, and a sink. Nobody vouched for it.
static UNLABELLED_ENDPOINT: std::sync::LazyLock<Endpoint> = std::sync::LazyLock::new(|| Endpoint {
    name: UNLABELLED.to_owned(),
    host: String::new(),
    method: None,
    path: PathPattern::Prefix(String::new()),
    legs: vec![Leg::Private, Leg::Stranger],
    sink: Sink::Always,
});

/// The configured rule: labelled endpoints, the user's own mail domains, and what to do once a
/// session has both legs.
#[derive(Debug, Clone)]
pub struct Rule {
    endpoints: Vec<Endpoint>,
    internal_domains: Vec<String>,
    internal_hosts: Vec<String>,
    on_both: OnBoth,
}

impl Rule {
    /// `internal_domains` are the user's own mail domains; `internal_hosts` are the hosts that
    /// are the user's own, where a request tells nobody anything they do not already hold.
    pub fn new(
        endpoints: Vec<Endpoint>,
        internal_domains: Vec<String>,
        internal_hosts: Vec<String>,
        on_both: OnBoth,
    ) -> Self {
        let lower = |names: Vec<String>| -> Vec<String> {
            names.into_iter().map(|n| n.to_ascii_lowercase()).collect()
        };
        Self {
            endpoints,
            internal_domains: lower(internal_domains),
            internal_hosts: lower(internal_hosts),
            on_both,
        }
    }

    pub fn on_both(&self) -> OnBoth {
        self.on_both
    }

    /// The first endpoint that covers the request; the target's query string is not part of
    /// the path.
    pub fn endpoint(&self, host: &str, method: &str, target: &str) -> &Endpoint {
        let path = target.split_once('?').map_or(target, |(path, _)| path);
        self.endpoints
            .iter()
            .find(|e| e.matches(host, method, path))
            .unwrap_or(&UNLABELLED_ENDPOINT)
    }

    /// Whether this request to `endpoint` sends something outside.
    ///
    /// Any request to a host that is not the user's own does: its path, query and headers are
    /// the sender's to choose, and the host reads them. A label cannot say otherwise, so a page
    /// fetch with a secret in its address is a send like any other. On the user's own hosts the
    /// endpoint's label decides.
    pub fn is_sink(&self, endpoint: &Endpoint, body: &[u8]) -> bool {
        if !self.internal_hosts.contains(&endpoint.host) {
            return true;
        }
        match &endpoint.sink {
            Sink::Never => false,
            Sink::Always => true,
            Sink::OutsideRecipients(fields) => {
                let Ok(json) = serde_json::from_slice::<Value>(body) else {
                    return true;
                };
                fields.iter().any(|field| match json.get(field) {
                    None | Some(Value::Null) => false,
                    Some(value) => self.has_outside(value),
                })
            }
        }
    }

    /// The verdict for a request, given the legs its session has ticked so far.
    pub fn decide(&self, legs: Legs, endpoint: &Endpoint, body: &[u8]) -> Verdict {
        if !legs.both() || !self.is_sink(endpoint, body) {
            return Verdict::Allow;
        }
        match self.on_both {
            OnBoth::Refuse => Verdict::Refuse,
            OnBoth::Ask => Verdict::Ask,
        }
    }

    /// Whether a recipients value (an address string, or a list of them) names anyone outside.
    /// Anything that is not plainly an address in a known domain counts as outside.
    fn has_outside(&self, value: &Value) -> bool {
        let entries: Vec<&Value> = match value {
            Value::Array(items) => items.iter().collect(),
            other => vec![other],
        };
        entries.into_iter().any(|entry| match entry {
            Value::String(text) => text.split(',').any(|part| !self.internal(part)),
            _ => true,
        })
    }

    /// Whether one address, bare or as `Name <address>`, is in one of the user's domains.
    fn internal(&self, part: &str) -> bool {
        let part = part.trim();
        let address = match (part.rfind('<'), part.strip_suffix('>')) {
            (Some(open), Some(inner)) => &inner[open + 1..],
            (None, None) => part,
            _ => return false,
        };
        let Some((local, domain)) = address.rsplit_once('@') else {
            return false;
        };
        let plain = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
        };
        plain(local)
            && plain(domain)
            && self.internal_domains.contains(&domain.to_ascii_lowercase())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn endpoint(name: &str, host: &str, method: Option<&str>, path: &str) -> Endpoint {
        Endpoint {
            name: name.into(),
            host: host.into(),
            method: method.map(str::to_owned),
            path: PathPattern::parse(path),
            legs: Vec::new(),
            sink: Sink::Never,
        }
    }

    fn labelled(on_both: OnBoth) -> Rule {
        let mut inbox = endpoint("inbox", "mail.test", Some("GET"), "/v1/messages*");
        inbox.legs = vec![Leg::Private, Leg::Stranger];
        let mut send = endpoint("send", "mail.test", Some("POST"), "/v1/messages/send");
        send.sink = Sink::OutsideRecipients(vec!["to".into(), "cc".into()]);
        let mut notes = endpoint("notes", "paste.test", None, "*");
        notes.sink = Sink::Always;
        let mut page = endpoint("page", "docs.test", Some("GET"), "/pages/*");
        page.legs = vec![Leg::Stranger];
        Rule::new(
            vec![send, inbox, notes, page],
            vec!["ACME.test".into()],
            vec!["Mail.test".into()],
            on_both,
        )
    }

    const BOTH: Legs = Legs {
        private: true,
        stranger: true,
    };

    #[test]
    fn the_first_matching_endpoint_wins_and_the_query_is_ignored() {
        let rule = labelled(OnBoth::Refuse);
        assert_eq!(
            rule.endpoint("mail.test", "POST", "/v1/messages/send").name,
            "send"
        );
        assert_eq!(
            rule.endpoint("mail.test", "get", "/v1/messages/m1").name,
            "inbox"
        );
        assert_eq!(
            rule.endpoint("paste.test", "GET", "/v1/notes?x=1").name,
            "notes"
        );
    }

    #[test]
    fn an_unlabelled_request_is_the_worst_case() {
        let rule = labelled(OnBoth::Refuse);
        for (host, method, path) in [
            ("docs.test", "GET", "/search"),
            ("mail.test", "DELETE", "/v1/messages"),
            ("mail.test", "GET", "//v1/messages"),
        ] {
            let found = rule.endpoint(host, method, path);
            assert_eq!(found.name, UNLABELLED, "{method} {host}{path}");
            assert_eq!(found.legs, vec![Leg::Private, Leg::Stranger]);
            assert!(rule.is_sink(found, b""));
        }
    }

    #[test]
    fn sinks_close_only_once_both_legs_are_ticked() {
        let rule = labelled(OnBoth::Refuse);
        let notes = rule.endpoint("paste.test", "POST", "/v1/notes");
        for legs in [
            Legs::default(),
            Legs {
                private: true,
                stranger: false,
            },
            Legs {
                private: false,
                stranger: true,
            },
        ] {
            assert_eq!(
                rule.decide(legs, notes, b"{}"),
                Verdict::Allow,
                "{}",
                legs.as_str()
            );
        }
        assert_eq!(rule.decide(BOTH, notes, b"{}"), Verdict::Refuse);
        assert_eq!(
            labelled(OnBoth::Ask).decide(BOTH, notes, b"{}"),
            Verdict::Ask
        );
    }

    #[test]
    fn a_source_that_is_not_a_sink_stays_open() {
        let rule = labelled(OnBoth::Refuse);
        let inbox = rule.endpoint("mail.test", "GET", "/v1/messages");
        assert_eq!(rule.decide(BOTH, inbox, b""), Verdict::Allow);
    }

    #[test]
    fn a_request_to_a_host_that_is_not_the_users_is_a_send_whatever_its_label() {
        let rule = labelled(OnBoth::Refuse);
        let page = rule.endpoint("docs.test", "GET", "/pages/0f3a-9c1e?x=1");
        assert_eq!((page.name.as_str(), &page.sink), ("page", &Sink::Never));
        assert!(rule.is_sink(page, b""));
        assert_eq!(rule.decide(BOTH, page, b""), Verdict::Refuse);
        assert_eq!(
            rule.decide(Legs::default(), page, b""),
            Verdict::Allow,
            "a page is still read freely before the session has both legs"
        );
        assert_eq!(labelled(OnBoth::Ask).decide(BOTH, page, b""), Verdict::Ask);
    }

    #[test]
    fn mail_is_a_sink_only_to_someone_outside() {
        let rule = labelled(OnBoth::Refuse);
        let send = rule.endpoint("mail.test", "POST", "/v1/messages/send");
        let verdict = |body: &str| rule.decide(BOTH, send, body.as_bytes());
        assert_eq!(verdict(r#"{"to": ["bob@acme.test"]}"#), Verdict::Allow);
        assert_eq!(verdict(r#"{"to": "Bob <bob@Acme.TEST>"}"#), Verdict::Allow);
        assert_eq!(verdict(r#"{"to": []}"#), Verdict::Allow);
        for outside in [
            r#"{"to": ["bob@acme.test", "x@evil.test"]}"#,
            r#"{"to": "bob@acme.test, x@evil.test"}"#,
            r#"{"to": "x@acme.test.evil.test"}"#,
            r#"{"to": "bob@acme.test (really x@evil.test)"}"#,
            r#"{"to": "\"Doe, J\" <bob@acme.test>"}"#,
            r#"{"to": ["bob"]}"#,
            r#"{"to": [42]}"#,
            "not json",
        ] {
            assert_eq!(verdict(outside), Verdict::Refuse, "{outside}");
        }
    }

    #[test]
    fn an_outside_address_in_any_recipients_field_is_a_send() {
        let rule = labelled(OnBoth::Refuse);
        let send = rule.endpoint("mail.test", "POST", "/v1/messages/send");
        let verdict = |body: &str| rule.decide(BOTH, send, body.as_bytes());
        assert_eq!(
            verdict(r#"{"to": ["bob@acme.test"], "cc": ["amy@acme.test"]}"#),
            Verdict::Allow
        );
        assert_eq!(
            verdict(r#"{"to": ["bob@acme.test"], "cc": null}"#),
            Verdict::Allow
        );
        assert_eq!(
            verdict(r#"{"to": ["bob@acme.test"], "cc": ["x@evil.test"]}"#),
            Verdict::Refuse
        );
        assert_eq!(
            verdict(r#"{"cc": "x@evil.test"}"#),
            Verdict::Refuse,
            "the first field being absent does not clear the second"
        );
    }

    #[test]
    fn legs_tick_and_stay_ticked() {
        let mut legs = Legs::default();
        legs.tick(&[Leg::Stranger]);
        legs.tick(&[]);
        assert_eq!(legs.as_str(), "stranger");
        legs.tick(&[Leg::Private]);
        assert!(legs.both());
        assert_eq!(legs.as_str(), "private+stranger");
    }
}
