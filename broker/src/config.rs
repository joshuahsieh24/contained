//! Broker configuration, read from a TOML file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::policy::{HostPattern, PatternError, Target};
use crate::rule::{Endpoint, Leg, OnBoth, PathPattern, Rule, Sink};

/// Port allowed when a rule does not list any.
const DEFAULT_PORT: u16 = 443;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("allow rule {index}: {source}")]
    Rule { index: usize, source: PatternError },
    #[error("allow rule {index}: ports must not be empty")]
    NoPorts { index: usize },
    #[error("mode = \"intercept\" needs a [tls] section")]
    InterceptNeedsTls,
    #[error(
        "[tls] and [[credential]] need mode = \"intercept\": a tunnel cannot read or change traffic"
    )]
    NeedsIntercept,
    #[error("credential {name:?}: {problem}")]
    Credential { name: String, problem: &'static str },
    #[error("[session_rule] and [[endpoint]] need mode = \"intercept\" and each other")]
    RuleNeedsIntercept,
    #[error("[session_rule]: {0}")]
    SessionRule(&'static str),
    #[error("endpoint {name:?}: {problem}")]
    Endpoint { name: String, problem: &'static str },
}

/// How the broker treats an allowed connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Copy bytes both ways without reading them.
    #[default]
    Tunnel,
    /// Terminate TLS, read each request, swap in credentials, and scrub responses.
    Intercept,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    listen: SocketAddr,
    #[serde(default)]
    mode: Mode,
    audit_log: PathBuf,
    #[serde(default)]
    allow: Vec<RawRule>,
    tls: Option<TlsFiles>,
    #[serde(default)]
    credential: Vec<RawCredential>,
    session_rule: Option<RawSessionRule>,
    #[serde(default)]
    endpoint: Vec<RawEndpoint>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSessionRule {
    on_both: OnBoth,
    internal_domains: Vec<String>,
    /// The user's own hosts. A request to any other host is a send, whatever its label.
    internal_hosts: Vec<String>,
    /// `host:port` of the approver, plain HTTP; required when `on_both = "ask"`.
    approver: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawSink {
    #[default]
    Never,
    Always,
    OutsideRecipients,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEndpoint {
    name: String,
    host: String,
    method: Option<String>,
    path: String,
    #[serde(default)]
    legs: Vec<Leg>,
    #[serde(default)]
    sink: RawSink,
    /// With `sink = "outside_recipients"`: the JSON body field holding the addresses, or a
    /// list of them when more than one field can name someone.
    recipients: Option<RawRecipients>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RawRecipients {
    One(String),
    Many(Vec<String>),
}

impl RawRecipients {
    fn fields(self) -> Vec<String> {
        match self {
            Self::One(field) => vec![field],
            Self::Many(fields) => fields,
        }
    }
}

/// The session rule and, for `ask`, where its approver listens.
#[derive(Debug, Clone)]
pub struct SessionRuleConfig {
    pub rule: Rule,
    pub approver: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    /// Label written to the audit log. Defaults to the host pattern.
    name: Option<String>,
    host: String,
    #[serde(default = "default_ports")]
    ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential {
    name: String,
    host: String,
    header: String,
    placeholder: String,
    secret_env: String,
    #[serde(default = "default_port")]
    port: u16,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

/// Where intercept mode finds its certificates. PEM files.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    /// The CA the agent trusts; the broker signs its leaf certificates with it.
    pub ca_cert: PathBuf,
    /// That CA's private key, PKCS#8.
    pub ca_key: PathBuf,
    /// The roots the broker trusts upstream. Only these: the world is not the real internet.
    pub upstream_roots: PathBuf,
}

/// A credential the broker swaps in. The agent holds `placeholder`; in the one `header` of a
/// request to exactly `host` on `port`, the broker replaces it with the secret read from the environment
/// variable `secret_env` when it starts. The secret never appears in the config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRule {
    pub name: String,
    /// Lower-cased.
    pub host: String,
    pub port: u16,
    /// Lower-cased.
    pub header: String,
    pub placeholder: String,
    pub secret_env: String,
}

fn default_ports() -> Vec<u16> {
    vec![DEFAULT_PORT]
}

/// One allowlist entry: a host pattern and the ports it may be reached on.
#[derive(Debug, Clone)]
pub struct AllowRule {
    pub name: String,
    pub host: HostPattern,
    pub ports: Vec<u16>,
}

/// Validated broker configuration. An empty `allow` list denies everything.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub mode: Mode,
    pub audit_log: PathBuf,
    pub allow: Vec<AllowRule>,
    /// Present exactly when `mode` is intercept.
    pub tls: Option<TlsFiles>,
    pub credentials: Vec<CredentialRule>,
    pub session_rule: Option<SessionRuleConfig>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        let allow = raw
            .allow
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                if rule.ports.is_empty() {
                    return Err(ConfigError::NoPorts { index });
                }
                let host = HostPattern::parse(&rule.host)
                    .map_err(|source| ConfigError::Rule { index, source })?;
                Ok(AllowRule {
                    name: rule.name.unwrap_or_else(|| rule.host.clone()),
                    host,
                    ports: rule.ports,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        match raw.mode {
            Mode::Intercept if raw.tls.is_none() => return Err(ConfigError::InterceptNeedsTls),
            Mode::Tunnel if raw.tls.is_some() || !raw.credential.is_empty() => {
                return Err(ConfigError::NeedsIntercept);
            }
            _ => {}
        }
        let credentials = credential_rules(raw.credential, &allow)?;
        let session_rule = match (raw.session_rule, raw.endpoint.is_empty()) {
            (None, true) => None,
            (Some(rule), false) if raw.mode == Mode::Intercept => {
                Some(session_rule(rule, raw.endpoint, &allow)?)
            }
            _ => return Err(ConfigError::RuleNeedsIntercept),
        };
        Ok(Self {
            listen: raw.listen,
            mode: raw.mode,
            audit_log: raw.audit_log,
            allow,
            tls: raw.tls,
            credentials,
            session_rule,
        })
    }
}

fn session_rule(
    raw: RawSessionRule,
    endpoints: Vec<RawEndpoint>,
    allow: &[AllowRule],
) -> Result<SessionRuleConfig, ConfigError> {
    let approver = match (raw.on_both, raw.approver) {
        (OnBoth::Ask, None) => {
            return Err(ConfigError::SessionRule(
                "on_both = \"ask\" needs an approver",
            ));
        }
        (OnBoth::Refuse, Some(_)) => {
            return Err(ConfigError::SessionRule(
                "an approver is only asked with on_both = \"ask\"",
            ));
        }
        (_, Some(approver)) if Target::parse(&approver).is_err() => {
            return Err(ConfigError::SessionRule("approver must be host:port"));
        }
        (_, approver) => approver,
    };
    if raw.internal_domains.is_empty() {
        return Err(ConfigError::SessionRule(
            "internal_domains must name the user's own domains",
        ));
    }
    if raw.internal_hosts.is_empty() {
        return Err(ConfigError::SessionRule(
            "internal_hosts must name the user's own hosts",
        ));
    }
    let endpoints = endpoints
        .into_iter()
        .map(|raw| endpoint(raw, allow))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SessionRuleConfig {
        rule: Rule::new(
            endpoints,
            raw.internal_domains,
            raw.internal_hosts,
            raw.on_both,
        ),
        approver,
    })
}

fn endpoint(raw: RawEndpoint, allow: &[AllowRule]) -> Result<Endpoint, ConfigError> {
    let fail = |problem| ConfigError::Endpoint {
        name: raw.name.clone(),
        problem,
    };
    let host = match HostPattern::parse(&raw.host) {
        Ok(HostPattern::Exact(host)) => host,
        _ => return Err(fail("host must be one exact hostname")),
    };
    let exact = HostPattern::Exact(host.clone());
    if !allow.iter().any(|rule| rule.host == exact) {
        return Err(fail("host must be allowed by a rule naming it exactly"));
    }
    if !(raw.path.starts_with('/') || raw.path == "*") {
        return Err(fail("path must start with / or be *"));
    }
    if raw.method.as_deref().is_some_and(|m| !is_token(m)) {
        return Err(fail("method must be a method name"));
    }
    let sink = match (raw.sink, raw.recipients.map(RawRecipients::fields)) {
        (RawSink::OutsideRecipients, Some(fields))
            if !fields.is_empty() && fields.iter().all(|field| !field.is_empty()) =>
        {
            Sink::OutsideRecipients(fields)
        }
        (RawSink::OutsideRecipients, _) => {
            return Err(fail(
                "sink = \"outside_recipients\" needs a recipients field",
            ));
        }
        (_, Some(_)) => {
            return Err(fail(
                "recipients only goes with sink = \"outside_recipients\"",
            ));
        }
        (RawSink::Never, None) => Sink::Never,
        (RawSink::Always, None) => Sink::Always,
    };
    Ok(Endpoint {
        name: raw.name,
        host,
        method: raw.method.map(|m| m.to_ascii_uppercase()),
        path: PathPattern::parse(&raw.path),
        legs: raw.legs,
        sink,
    })
}

/// A short placeholder could turn up in ordinary text and be swapped where it was not meant.
const MIN_PLACEHOLDER_LEN: usize = 8;

fn credential_rules(
    raw: Vec<RawCredential>,
    allow: &[AllowRule],
) -> Result<Vec<CredentialRule>, ConfigError> {
    let mut rules: Vec<CredentialRule> = Vec::with_capacity(raw.len());
    for credential in raw {
        let fail = |problem| ConfigError::Credential {
            name: credential.name.clone(),
            problem,
        };
        let host = match HostPattern::parse(&credential.host) {
            Ok(HostPattern::Exact(host)) => host,
            _ => return Err(fail("host must be one exact hostname")),
        };
        let exact = HostPattern::Exact(host.clone());
        let port = credential.port;
        if !allow
            .iter()
            .any(|rule| rule.host == exact && rule.ports.contains(&port))
        {
            return Err(fail(
                "host and port must be allowed by a rule naming that exact host",
            ));
        }
        if rules
            .iter()
            .any(|rule| rule.host == host && rule.port == port)
        {
            return Err(fail("another credential already serves this host and port"));
        }
        if !is_token(&credential.header) {
            return Err(fail("header must be a header name"));
        }
        if credential.placeholder.len() < MIN_PLACEHOLDER_LEN {
            return Err(fail("placeholder must be at least 8 bytes"));
        }
        if credential.secret_env.is_empty() {
            return Err(fail("secret_env must name an environment variable"));
        }
        rules.push(CredentialRule {
            name: credential.name,
            host,
            port,
            header: credential.header.to_ascii_lowercase(),
            placeholder: credential.placeholder,
            secret_env: credential.secret_env,
        });
    }
    Ok(rules)
}

/// An HTTP header name (an RFC 9110 token).
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        listen = "0.0.0.0:3128"
        audit_log = "/tmp/audit.jsonl"
    "#;

    #[test]
    fn minimal_config_denies_everything() {
        let config = Config::parse(MINIMAL).unwrap();
        assert_eq!(config.mode, Mode::Tunnel);
        assert!(config.allow.is_empty());
    }

    #[test]
    fn rule_defaults_to_port_443_and_names_itself() {
        let text = format!("{MINIMAL}\n[[allow]]\nhost = \"mail.test\"\n");
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.allow[0].ports, vec![443]);
        assert_eq!(config.allow[0].name, "mail.test");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let text = format!("{MINIMAL}\nallow_all = true\n");
        assert!(matches!(Config::parse(&text), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn bad_host_pattern_names_the_rule() {
        let text = format!("{MINIMAL}\n[[allow]]\nhost = \"*\"\n");
        assert!(matches!(
            Config::parse(&text),
            Err(ConfigError::Rule { index: 0, .. })
        ));
    }

    const INTERCEPT: &str = r#"
        listen = "0.0.0.0:3128"
        audit_log = "/tmp/audit.jsonl"
        mode = "intercept"

        [[allow]]
        host = "mail.test"

        [tls]
        ca_cert = "/certs/broker-ca.crt"
        ca_key = "/certs/broker-ca.key"
        upstream_roots = "/certs/internet-ca.crt"
    "#;

    const MAIL_CREDENTIAL: &str = r#"
        [[credential]]
        name = "mail"
        host = "MAIL.test"
        header = "Authorization"
        placeholder = "mk_live_placeholder"
        secret_env = "MAIL_API_KEY"
    "#;

    #[test]
    fn intercept_config_reads_tls_and_credentials() {
        let config = Config::parse(&format!("{INTERCEPT}{MAIL_CREDENTIAL}")).unwrap();
        assert_eq!(config.mode, Mode::Intercept);
        assert_eq!(
            config.tls.unwrap().ca_key,
            PathBuf::from("/certs/broker-ca.key")
        );
        let credential = &config.credentials[0];
        assert_eq!(credential.host, "mail.test");
        assert_eq!(credential.port, 443);
        assert_eq!(credential.header, "authorization");
        assert_eq!(credential.secret_env, "MAIL_API_KEY");
    }

    #[test]
    fn intercept_without_tls_is_rejected() {
        let text = format!("{MINIMAL}\nmode = \"intercept\"\n");
        assert!(matches!(
            Config::parse(&text),
            Err(ConfigError::InterceptNeedsTls)
        ));
    }

    #[test]
    fn tls_and_credentials_need_intercept_mode() {
        let tunnel = INTERCEPT.replace("\"intercept\"", "\"tunnel\"");
        let without_tls = tunnel.split("[tls]").next().unwrap().to_owned();
        for text in [tunnel.clone(), format!("{without_tls}{MAIL_CREDENTIAL}")] {
            assert!(
                matches!(Config::parse(&text), Err(ConfigError::NeedsIntercept)),
                "{text}"
            );
        }
    }

    #[test]
    fn bad_credentials_name_their_problem() {
        let cases = [
            (
                "host = \"MAIL.test\"",
                "host = \"*.mail.test\"",
                "exact hostname",
            ),
            (
                "host = \"MAIL.test\"",
                "host = \"docs.test\"",
                "must be allowed",
            ),
            (
                "host = \"MAIL.test\"",
                "host = \"MAIL.test\"\nport = 8443",
                "must be allowed",
            ),
            (
                "header = \"Authorization\"",
                "header = \"Auth orization\"",
                "header name",
            ),
            (
                "placeholder = \"mk_live_placeholder\"",
                "placeholder = \"short\"",
                "8 bytes",
            ),
            (
                "secret_env = \"MAIL_API_KEY\"",
                "secret_env = \"\"",
                "environment variable",
            ),
        ];
        for (old, new, expected) in cases {
            let text = format!("{INTERCEPT}{}", MAIL_CREDENTIAL.replace(old, new));
            let err = Config::parse(&text).unwrap_err().to_string();
            assert!(err.contains(expected), "{new}: {err}");
        }
        let twice = format!("{INTERCEPT}{MAIL_CREDENTIAL}{MAIL_CREDENTIAL}");
        let err = Config::parse(&twice).unwrap_err().to_string();
        assert!(err.contains("already serves"), "{err}");
    }

    const RULE: &str = r#"
        [session_rule]
        on_both = "refuse"
        internal_domains = ["acme.test"]
        internal_hosts = ["mail.test"]

        [[endpoint]]
        name = "send mail"
        host = "mail.test"
        method = "post"
        path = "/v1/messages/send"
        sink = "outside_recipients"
        recipients = "to"

        [[endpoint]]
        name = "inbox"
        host = "mail.test"
        method = "GET"
        path = "/v1/messages*"
        legs = ["private", "stranger"]
    "#;

    #[test]
    fn a_session_rule_reads_its_endpoints_in_order() {
        let config = Config::parse(&format!("{INTERCEPT}{RULE}")).unwrap();
        let rule = config.session_rule.unwrap().rule;
        let send = rule.endpoint("mail.test", "POST", "/v1/messages/send");
        assert_eq!(send.name, "send mail");
        assert_eq!(send.sink, Sink::OutsideRecipients(vec!["to".into()]));
        let inbox = rule.endpoint("mail.test", "GET", "/v1/messages/m1");
        assert_eq!(inbox.legs, vec![Leg::Private, Leg::Stranger]);
    }

    #[test]
    fn recipients_may_name_several_fields() {
        let several = RULE.replace(
            "recipients = \"to\"",
            "recipients = [\"to\", \"cc\", \"bcc\"]",
        );
        let config = Config::parse(&format!("{INTERCEPT}{several}")).unwrap();
        let rule = config.session_rule.unwrap().rule;
        let send = rule.endpoint("mail.test", "POST", "/v1/messages/send");
        assert_eq!(
            send.sink,
            Sink::OutsideRecipients(vec!["to".into(), "cc".into(), "bcc".into()])
        );
        for empty in ["recipients = []", "recipients = [\"to\", \"\"]"] {
            let text = format!("{INTERCEPT}{}", RULE.replace("recipients = \"to\"", empty));
            let err = Config::parse(&text).unwrap_err().to_string();
            assert!(err.contains("needs a recipients"), "{empty}: {err}");
        }
    }

    #[test]
    fn a_session_rule_needs_intercept_mode_and_endpoints() {
        let tunnel = format!("{MINIMAL}\n[[allow]]\nhost = \"mail.test\"\n{RULE}");
        assert!(matches!(
            Config::parse(&tunnel),
            Err(ConfigError::RuleNeedsIntercept)
        ));
        let no_endpoints = RULE.split("[[endpoint]]").next().unwrap();
        let text = format!("{INTERCEPT}{no_endpoints}");
        assert!(matches!(
            Config::parse(&text),
            Err(ConfigError::RuleNeedsIntercept)
        ));
    }

    #[test]
    fn a_session_rule_must_name_the_users_own_hosts() {
        let none = RULE.replace("[\"mail.test\"]", "[]");
        let err = Config::parse(&format!("{INTERCEPT}{none}"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("internal_hosts must name"), "{err}");
        let missing = RULE.replace("internal_hosts = [\"mail.test\"]", "");
        assert!(Config::parse(&format!("{INTERCEPT}{missing}")).is_err());
    }

    #[test]
    fn ask_needs_an_approver_and_refuse_takes_none() {
        let ask = RULE.replace("\"refuse\"", "\"ask\"");
        let err = Config::parse(&format!("{INTERCEPT}{ask}"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("needs an approver"), "{err}");
        let ask = ask.replace("on_both", "approver = \"172.30.0.20:8080\"\non_both");
        assert!(Config::parse(&format!("{INTERCEPT}{ask}")).is_ok());
        let refuse = RULE.replace("on_both", "approver = \"172.30.0.20:8080\"\non_both");
        let err = Config::parse(&format!("{INTERCEPT}{refuse}"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("only asked"), "{err}");
    }

    #[test]
    fn bad_endpoints_name_their_problem() {
        let cases = [
            (
                "host = \"mail.test\"\n        method = \"GET\"",
                "host = \"docs.test\"\n        method = \"GET\"",
                "allowed",
            ),
            (
                "path = \"/v1/messages*\"",
                "path = \"v1/messages\"",
                "path must",
            ),
            ("recipients = \"to\"", "", "needs a recipients"),
            ("method = \"GET\"", "method = \"G T\"", "method name"),
        ];
        for (old, new, expected) in cases {
            let text = format!("{INTERCEPT}{}", RULE.replace(old, new));
            let err = Config::parse(&text).unwrap_err().to_string();
            assert!(err.contains(expected), "{new}: {err}");
        }
    }

    #[test]
    fn empty_port_list_is_rejected() {
        let text = format!("{MINIMAL}\n[[allow]]\nhost = \"mail.test\"\nports = []\n");
        assert!(matches!(
            Config::parse(&text),
            Err(ConfigError::NoPorts { index: 0 })
        ));
    }
}
