//! Broker configuration, read from a TOML file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::policy::{HostPattern, PatternError};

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
}

/// How the broker treats an allowed connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Copy bytes both ways without reading them.
    #[default]
    Tunnel,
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
        Ok(Self {
            listen: raw.listen,
            mode: raw.mode,
            audit_log: raw.audit_log,
            allow,
        })
    }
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

    #[test]
    fn empty_port_list_is_rejected() {
        let text = format!("{MINIMAL}\n[[allow]]\nhost = \"mail.test\"\nports = []\n");
        assert!(matches!(
            Config::parse(&text),
            Err(ConfigError::NoPorts { index: 0 })
        ));
    }
}
