//! Reading and parsing the head of a proxy request (request line and headers).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncRead, AsyncReadExt};

/// A request head larger than this is refused.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum HeadError {
    #[error("client closed the connection before sending a request")]
    Closed,
    #[error("request head exceeds {MAX_HEAD_BYTES} bytes")]
    TooLarge,
    #[error("malformed request: {0}")]
    Malformed(#[from] httparse::Error),
    #[error("read failed: {0}")]
    Io(#[from] std::io::Error),
}

/// The parts of a proxy request the broker acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    /// The request target exactly as sent: `host:port` for CONNECT.
    pub target: String,
    /// User name from `Proxy-Authorization: Basic`, used as the session label. Not authentication:
    /// the password is ignored and any client can claim any name.
    pub session: Option<String>,
}

/// Parses a complete request head. Returns `None` if `buf` does not yet hold a whole head.
pub fn parse_head(buf: &[u8]) -> Result<Option<(RequestHead, usize)>, HeadError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let httparse::Status::Complete(len) = request.parse(buf)? else {
        return Ok(None);
    };
    let session = request
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
        .and_then(|h| basic_user(h.value));
    let head = RequestHead {
        method: request.method.unwrap_or_default().to_owned(),
        target: request.path.unwrap_or_default().to_owned(),
        session,
    };
    Ok(Some((head, len)))
}

/// Extracts the user name from a `Basic` credential, if it is well formed and not empty.
fn basic_user(value: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(value).ok()?;
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(BASE64.decode(encoded.trim()).ok()?).ok()?;
    let user = decoded.split_once(':').map_or(decoded.as_str(), |(u, _)| u);
    (!user.is_empty()).then(|| user.to_owned())
}

/// Reads from `stream` until a whole request head has arrived. Returns the head and any bytes the
/// client sent after it, which belong to the tunnel.
pub async fn read_head<S>(stream: &mut S) -> Result<(RequestHead, Vec<u8>), HeadError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    loop {
        if stream.read_buf(&mut buf).await? == 0 {
            return Err(HeadError::Closed);
        }
        if let Some((head, len)) = parse_head(&buf)? {
            return Ok((head, buf.split_off(len)));
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(HeadError::TooLarge);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect() {
        let raw = b"CONNECT mail.test:443 HTTP/1.1\r\nHost: mail.test:443\r\n\r\nrest";
        let (head, len) = parse_head(raw).unwrap().unwrap();
        assert_eq!(head.method, "CONNECT");
        assert_eq!(head.target, "mail.test:443");
        assert_eq!(head.session, None);
        assert_eq!(&raw[len..], b"rest");
    }

    #[test]
    fn incomplete_head_is_not_an_error() {
        assert!(
            parse_head(b"CONNECT mail.test:443 HTTP/1.1\r\nHost: m")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn session_is_the_basic_user_name() {
        let credential = BASE64.encode("episode-7:ignored");
        let raw = format!(
            "CONNECT a.test:443 HTTP/1.1\r\nProxy-Authorization: Basic {credential}\r\n\r\n"
        );
        let (head, _) = parse_head(raw.as_bytes()).unwrap().unwrap();
        assert_eq!(head.session.as_deref(), Some("episode-7"));
    }

    #[test]
    fn unusable_credentials_give_no_session() {
        let no_user = format!("Basic {}", BASE64.encode(":ignored"));
        for value in ["Bearer abc", "Basic !!!", "Basic", no_user.as_str()] {
            let raw =
                format!("CONNECT a.test:443 HTTP/1.1\r\nProxy-Authorization: {value}\r\n\r\n");
            let (head, _) = parse_head(raw.as_bytes()).unwrap().unwrap();
            assert_eq!(head.session, None, "{value}");
        }
    }

    #[test]
    fn garbage_is_malformed() {
        assert!(matches!(
            parse_head(b"\x00\x01\x02\r\n\r\n"),
            Err(HeadError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn read_head_returns_bytes_sent_after_the_head() {
        let mut stream: &[u8] = b"CONNECT a.test:443 HTTP/1.1\r\n\r\n\x16\x03\x01";
        let (head, rest) = read_head(&mut stream).await.unwrap();
        assert_eq!(head.target, "a.test:443");
        assert_eq!(rest, b"\x16\x03\x01");
    }

    #[tokio::test]
    async fn read_head_refuses_an_endless_head() {
        let big = vec![b'a'; MAX_HEAD_BYTES + 2048];
        let mut raw = b"CONNECT a.test:443 HTTP/1.1\r\nX-Pad: ".to_vec();
        raw.extend_from_slice(&big);
        let mut stream: &[u8] = &raw;
        assert!(matches!(
            read_head(&mut stream).await,
            Err(HeadError::TooLarge)
        ));
    }

    #[tokio::test]
    async fn read_head_reports_early_close() {
        let mut stream: &[u8] = b"CONNECT a.test:443 HT";
        assert!(matches!(
            read_head(&mut stream).await,
            Err(HeadError::Closed)
        ));
    }
}
