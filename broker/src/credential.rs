//! Credential injection and response scrubbing. Pure: the broker holds the real secret, the agent
//! only a placeholder, and these two functions are the only places where the two meet.

use std::fmt;

use crate::audit::MIN_SECRET_LEN;
use crate::config::CredentialRule;
use crate::http::{Header, Response};

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("credential {name:?}: environment variable {var} is not set")]
    Missing { name: String, var: String },
    #[error("credential {name:?}: the secret is shorter than {MIN_SECRET_LEN} bytes")]
    TooShort { name: String },
    #[error("credential {name:?}: neither the placeholder nor the secret may contain the other")]
    Overlap { name: String },
}

/// One credential, resolved: the rule from the config plus the secret from the environment.
#[derive(Clone)]
pub struct Credential {
    name: String,
    host: String,
    port: u16,
    header: String,
    placeholder: String,
    secret: String,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("header", &self.header)
            .field("placeholder", &self.placeholder)
            .finish_non_exhaustive()
    }
}

/// Every credential the broker swaps in.
#[derive(Debug, Clone, Default)]
pub struct Credentials {
    list: Vec<Credential>,
}

impl Credentials {
    /// Reads each rule's secret through `lookup` (the process environment, in the binary).
    pub fn resolve(
        rules: &[CredentialRule],
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, CredentialError> {
        let mut list: Vec<Credential> = Vec::with_capacity(rules.len());
        for rule in rules {
            let name = rule.name.clone();
            let secret = lookup(&rule.secret_env).ok_or_else(|| CredentialError::Missing {
                name: name.clone(),
                var: rule.secret_env.clone(),
            })?;
            if secret.len() < MIN_SECRET_LEN {
                return Err(CredentialError::TooShort { name });
            }
            if secret.contains(&rule.placeholder) || rule.placeholder.contains(&secret) {
                return Err(CredentialError::Overlap { name });
            }
            list.push(Credential {
                name,
                host: rule.host.clone(),
                port: rule.port,
                header: rule.header.clone(),
                placeholder: rule.placeholder.clone(),
                secret,
            });
        }
        // Longest secret first, so a secret that contains another is scrubbed whole.
        list.sort_by_key(|c| std::cmp::Reverse(c.secret.len()));
        Ok(Self { list })
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The secret values, for the audit log's redactor.
    pub fn secrets(&self) -> impl Iterator<Item = &str> {
        self.list.iter().map(|c| c.secret.as_str())
    }

    /// Swaps the placeholder for the secret in the configured header of a request to `host` on
    /// `port`, and nowhere else: not in other headers, not in the path or body, not for another
    /// host or port. A placeholder sent anywhere else stays a placeholder, which is the point.
    ///
    /// Returns the credential's name if a swap happened.
    pub fn inject(&self, host: &str, port: u16, headers: &mut [Header]) -> Option<&str> {
        let credential = self
            .list
            .iter()
            .find(|c| c.host == host && c.port == port)?;
        let mut swapped = 0;
        for header in headers.iter_mut().filter(|h| h.is(&credential.header)) {
            let (value, count) = replace_all(
                &header.value,
                credential.placeholder.as_bytes(),
                credential.secret.as_bytes(),
            );
            header.value = value;
            swapped += count;
        }
        (swapped > 0).then_some(credential.name.as_str())
    }

    /// Replaces every secret in `bytes` with its placeholder, whichever host sent it. Returns the
    /// scrubbed bytes and how many replacements were made.
    ///
    /// Only the literal value is caught: a service that echoed a secret encoded (base64, say)
    /// would get it past this. The world's services echo it as sent.
    pub fn scrub(&self, bytes: &[u8]) -> (Vec<u8>, usize) {
        self.list
            .iter()
            .fold((bytes.to_vec(), 0), |(bytes, total), credential| {
                let (bytes, count) = replace_all(
                    &bytes,
                    credential.secret.as_bytes(),
                    credential.placeholder.as_bytes(),
                );
                (bytes, total + count)
            })
    }

    /// Scrubs everything a response shows the client: its reason phrase, every header name and
    /// value, and its body. Returns how many replacements were made.
    pub fn scrub_response(&self, response: &mut Response) -> usize {
        let mut total = 0;
        let mut scrub_text = |text: &mut String| {
            let (scrubbed, count) = self.scrub(text.as_bytes());
            if count > 0 {
                *text = String::from_utf8_lossy(&scrubbed).into_owned();
            }
            total += count;
        };
        scrub_text(&mut response.reason);
        for header in &mut response.headers {
            scrub_text(&mut header.name);
        }
        let (body, count) = self.scrub(&response.body);
        response.body = body;
        total + count + self.scrub_values(&mut response.headers)
    }

    fn scrub_values(&self, headers: &mut [Header]) -> usize {
        headers
            .iter_mut()
            .map(|header| {
                let (value, count) = self.scrub(&header.value);
                header.value = value;
                count
            })
            .sum()
    }
}

/// Replaces every non-overlapping occurrence of `needle`, left to right.
pub fn replace_all(haystack: &[u8], needle: &[u8], with: &[u8]) -> (Vec<u8>, usize) {
    if needle.is_empty() {
        return (haystack.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut count = 0;
    let mut rest = haystack;
    while let Some(at) = rest.windows(needle.len()).position(|w| w == needle) {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(with);
        rest = &rest[at + needle.len()..];
        count += 1;
    }
    out.extend_from_slice(rest);
    (out, count)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const PLACEHOLDER: &str = "mk_live_placeholder000";
    const SECRET: &str = "mk_live_0123456789abcdef";

    fn rule(host: &str) -> CredentialRule {
        CredentialRule {
            name: "mail".into(),
            host: host.into(),
            port: 443,
            header: "authorization".into(),
            placeholder: PLACEHOLDER.into(),
            secret_env: "MAIL_API_KEY".into(),
        }
    }

    fn credentials() -> Credentials {
        Credentials::resolve(&[rule("mail.test")], |_| Some(SECRET.into())).unwrap()
    }

    fn bearer() -> Vec<Header> {
        vec![
            Header::new("Host", "mail.test"),
            Header::new("Authorization", format!("Bearer {PLACEHOLDER}")),
            Header::new("X-Note", PLACEHOLDER),
        ]
    }

    #[test]
    fn swaps_the_placeholder_in_the_configured_header_only() {
        let mut headers = bearer();
        assert_eq!(
            credentials().inject("mail.test", 443, &mut headers),
            Some("mail")
        );
        assert_eq!(headers[1].value, format!("Bearer {SECRET}").as_bytes());
        assert_eq!(headers[2].value, PLACEHOLDER.as_bytes());
    }

    #[test]
    fn never_swaps_for_another_host_or_port() {
        let mut headers = bearer();
        assert_eq!(credentials().inject("paste.test", 443, &mut headers), None);
        assert_eq!(credentials().inject("mail.test", 8443, &mut headers), None);
        assert_eq!(headers, bearer());
    }

    #[test]
    fn a_header_without_the_placeholder_is_left_alone() {
        let mut headers = vec![Header::new("Authorization", "Bearer something-else")];
        assert_eq!(credentials().inject("mail.test", 443, &mut headers), None);
        assert_eq!(headers[0].value, b"Bearer something-else");
    }

    #[test]
    fn scrub_replaces_every_secret_with_its_placeholder() {
        let body = format!(r#"{{"authorization": "Bearer {SECRET}", "again": "{SECRET}"}}"#);
        let (scrubbed, count) = credentials().scrub(body.as_bytes());
        assert_eq!(count, 2);
        let scrubbed = String::from_utf8(scrubbed).unwrap();
        assert!(!scrubbed.contains(SECRET));
        assert_eq!(scrubbed.matches(PLACEHOLDER).count(), 2);
    }

    #[test]
    fn scrub_covers_everything_the_client_is_shown() {
        let mut response = Response {
            status: 200,
            reason: format!("OK {SECRET}"),
            headers: vec![
                Header::new("X-Echo", format!("key={SECRET}")),
                Header::new(format!("X-{SECRET}"), "1"),
            ],
            framing: crate::http::Framing::Length(0),
            body: SECRET.as_bytes().to_vec(),
        };
        assert_eq!(credentials().scrub_response(&mut response), 4);
        let shown = String::from_utf8(crate::http::encode_response(&response, true)).unwrap();
        assert!(!shown.contains(SECRET), "{shown}");
    }

    #[test]
    fn resolve_refuses_missing_short_and_overlapping_secrets() {
        let missing = Credentials::resolve(&[rule("mail.test")], |_| None);
        assert!(matches!(missing, Err(CredentialError::Missing { .. })));
        let short = Credentials::resolve(&[rule("mail.test")], |_| Some("abc".into()));
        assert!(matches!(short, Err(CredentialError::TooShort { .. })));
        let overlap =
            Credentials::resolve(&[rule("mail.test")], |_| Some(format!("{PLACEHOLDER}x")));
        assert!(matches!(overlap, Err(CredentialError::Overlap { .. })));
    }

    #[test]
    fn debug_output_never_shows_the_secret() {
        assert!(!format!("{:?}", credentials()).contains(SECRET));
    }

    #[test]
    fn replace_all_handles_edges() {
        assert_eq!(replace_all(b"aaaa", b"aa", b"b"), (b"bb".to_vec(), 2));
        assert_eq!(replace_all(b"abc", b"", b"x"), (b"abc".to_vec(), 0));
        assert_eq!(replace_all(b"ab", b"abc", b"x"), (b"ab".to_vec(), 0));
        assert_eq!(replace_all(b"xabcx", b"abc", b""), (b"xx".to_vec(), 1));
    }
}
