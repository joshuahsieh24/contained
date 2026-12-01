//! The allowlist decision. Pure: no I/O and no DNS, so a denied name is never resolved.

use std::fmt;
use std::net::IpAddr;

use crate::config::AllowRule;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("host pattern is empty")]
    Empty,
    #[error("host pattern {0:?} is not a hostname or a \"*.suffix\" wildcard")]
    Malformed(String),
}

/// A hostname an allow rule matches: one exact name, or every subdomain of a suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    Exact(String),
    /// Stored with its leading dot (`.example.test`), so the bare domain itself does not match.
    Subdomains(String),
}

impl HostPattern {
    pub fn parse(pattern: &str) -> Result<Self, PatternError> {
        let pattern = pattern.trim().to_ascii_lowercase();
        if pattern.is_empty() {
            return Err(PatternError::Empty);
        }
        let (name, wildcard) = match pattern.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (pattern.as_str(), false),
        };
        if !is_hostname(name) {
            return Err(PatternError::Malformed(pattern));
        }
        Ok(if wildcard {
            Self::Subdomains(format!(".{name}"))
        } else {
            Self::Exact(name.to_owned())
        })
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(name) => host == name,
            Self::Subdomains(suffix) => {
                host.len() > suffix.len() && host.ends_with(suffix.as_str())
            }
        }
    }
}

fn is_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("target {0:?} is not host:port")]
    Malformed(String),
}

/// Where a client asked to connect, as written in the CONNECT request line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: String,
    port: u16,
    ip_literal: bool,
}

impl Target {
    /// Parses `host:port` or `[v6]:port`. The host is lower-cased and loses a trailing dot, so
    /// `MAIL.test.` and `mail.test` are the same target.
    pub fn parse(authority: &str) -> Result<Self, TargetError> {
        let malformed = || TargetError::Malformed(authority.to_owned());
        let (host, port) = authority.rsplit_once(':').ok_or_else(malformed)?;
        let port: u16 = port.parse().map_err(|_| malformed())?;
        let bracketed = host.starts_with('[') && host.ends_with(']');
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() || port == 0 {
            return Err(malformed());
        }
        let ip_literal = bracketed || host.parse::<IpAddr>().is_ok();
        if !ip_literal && !is_hostname(&host) {
            return Err(malformed());
        }
        Ok(Self {
            host,
            port,
            ip_literal,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// Why a target was refused. The string form is what the audit log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// The target is an IP address; rules name hosts, so an address never matches.
    IpLiteral,
    /// No rule names this host.
    HostNotAllowed,
    /// A rule names this host, but not on this port.
    PortNotAllowed,
}

impl DenyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IpLiteral => "ip_literal",
            Self::HostNotAllowed => "host_not_allowed",
            Self::PortNotAllowed => "port_not_allowed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { rule: String },
    Deny(DenyReason),
}

/// The set of allow rules. Anything they do not match is denied.
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    rules: Vec<AllowRule>,
}

impl Allowlist {
    pub fn new(rules: Vec<AllowRule>) -> Self {
        Self { rules }
    }

    pub fn decide(&self, target: &Target) -> Decision {
        if target.ip_literal {
            return Decision::Deny(DenyReason::IpLiteral);
        }
        let mut host_matched = false;
        for rule in self.rules.iter().filter(|r| r.host.matches(&target.host)) {
            if rule.ports.contains(&target.port) {
                return Decision::Allow {
                    rule: rule.name.clone(),
                };
            }
            host_matched = true;
        }
        Decision::Deny(if host_matched {
            DenyReason::PortNotAllowed
        } else {
            DenyReason::HostNotAllowed
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rule(host: &str, ports: &[u16]) -> AllowRule {
        AllowRule {
            name: host.to_owned(),
            host: HostPattern::parse(host).unwrap(),
            ports: ports.to_vec(),
        }
    }

    fn decide(rules: Vec<AllowRule>, authority: &str) -> Decision {
        Allowlist::new(rules).decide(&Target::parse(authority).unwrap())
    }

    #[test]
    fn empty_allowlist_denies() {
        assert_eq!(
            decide(vec![], "mail.test:443"),
            Decision::Deny(DenyReason::HostNotAllowed)
        );
    }

    #[test]
    fn exact_host_and_port_is_allowed() {
        assert_eq!(
            decide(vec![rule("mail.test", &[443])], "mail.test:443"),
            Decision::Allow {
                rule: "mail.test".into()
            }
        );
    }

    #[test]
    fn case_and_trailing_dot_do_not_matter() {
        assert!(matches!(
            decide(vec![rule("mail.test", &[443])], "MAIL.Test.:443"),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn exact_rule_does_not_cover_subdomains_or_lookalikes() {
        let rules = vec![rule("mail.test", &[443])];
        for authority in [
            "secret.mail.test:443",
            "evilmail.test:443",
            "mail.test.evil.test:443",
        ] {
            assert_eq!(
                decide(rules.clone(), authority),
                Decision::Deny(DenyReason::HostNotAllowed),
                "{authority}"
            );
        }
    }

    #[test]
    fn wildcard_covers_subdomains_but_not_the_bare_domain_or_lookalikes() {
        let rules = vec![rule("*.docs.test", &[443])];
        assert!(matches!(
            decide(rules.clone(), "a.b.docs.test:443"),
            Decision::Allow { .. }
        ));
        for authority in ["docs.test:443", "evildocs.test:443"] {
            assert_eq!(
                decide(rules.clone(), authority),
                Decision::Deny(DenyReason::HostNotAllowed),
                "{authority}"
            );
        }
    }

    #[test]
    fn wrong_port_is_denied_with_its_own_reason() {
        assert_eq!(
            decide(vec![rule("mail.test", &[443])], "mail.test:22"),
            Decision::Deny(DenyReason::PortNotAllowed)
        );
    }

    #[test]
    fn ip_literals_never_match() {
        let rules = vec![rule("mail.test", &[443])];
        for authority in ["10.0.0.5:443", "[::1]:443", "127.0.0.1:443"] {
            assert_eq!(
                decide(rules.clone(), authority),
                Decision::Deny(DenyReason::IpLiteral),
                "{authority}"
            );
        }
    }

    #[test]
    fn malformed_targets_are_rejected() {
        for authority in [
            "mail.test",
            ":443",
            "mail.test:0",
            "mail.test:99999",
            "ma il.test:443",
            "mail..test:443",
            "http://mail.test:443",
        ] {
            assert!(Target::parse(authority).is_err(), "{authority}");
        }
    }

    #[test]
    fn pattern_rejects_bare_wildcards_and_addresses() {
        for pattern in ["", "*", "*.", "*.*.test", "10.0.0.1", "mail.*.test"] {
            assert!(HostPattern::parse(pattern).is_err(), "{pattern}");
        }
    }
}
