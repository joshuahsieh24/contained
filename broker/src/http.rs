//! HTTP/1.1 messages inside an intercepted connection: reading them whole, and writing them out.
//!
//! Bodies are read whole, up to [`MAX_BODY_BYTES`] (1 MiB), so the credential swap and the scrub see every
//! byte, and a chunked body is forwarded with a `Content-Length`. Streaming is out of scope: the
//! world's messages are small, and a broker that buffers is easier to get right.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

/// A message head larger than this is refused.
pub const MAX_HEAD_BYTES: usize = 64 * 1024;
/// A message body larger than this is refused: the world's own limit. Each body is held a few
/// times over while it is swapped, scrubbed and re-encoded, so this bounds the broker's memory.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_LINE_BYTES: usize = 4 * 1024;

/// Headers that describe one hop, not the message. The broker is a hop: it never forwards them.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("connection closed mid-message")]
    Truncated,
    #[error("message head exceeds {MAX_HEAD_BYTES} bytes")]
    HeadTooLarge,
    #[error("message body exceeds {MAX_BODY_BYTES} bytes")]
    BodyTooLarge,
    #[error("malformed message: {0}")]
    Malformed(#[from] httparse::Error),
    #[error("bad framing: {0}")]
    Framing(&'static str),
    #[error("read failed: {0}")]
    Io(#[from] io::Error),
}

/// One header field. The value is kept as bytes: HTTP does not promise UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: Vec<u8>,
}

impl Header {
    pub fn new(name: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

/// How a message's body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No body.
    Empty,
    /// A `Content-Length` body (which may be zero bytes).
    Length(usize),
    Chunked,
    /// The body runs until the sender closes (responses only).
    UntilClose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    /// The request target exactly as sent; inside a tunnel, normally a path.
    pub target: String,
    /// 0 for HTTP/1.0, 1 for HTTP/1.1.
    pub minor_version: u8,
    pub headers: Vec<Header>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<Header>,
    pub framing: Framing,
    pub body: Vec<u8>,
}

/// The comma-separated tokens of every `name` header, trimmed and lower-cased.
pub fn tokens(headers: &[Header], name: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|h| h.is(name))
        .flat_map(|h| {
            String::from_utf8_lossy(&h.value)
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Whether bytes are ones every HTTP parser reads the same way: visible ASCII, space and tab.
///
/// Bytes above 0x7E are legal in a header value (obs-text), but parsers split on them differently:
/// Python's `str.splitlines` breaks a line at 0x85, so one header the broker checked could reach a
/// server as two, the second named by the client.
pub fn plain(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

/// The body length, if any. Every value must be digits: an empty one, or `+5`, is an error
/// rather than a guess.
fn content_length(headers: &[Header]) -> Result<Option<usize>, HttpError> {
    let bad = || HttpError::Framing("bad content-length");
    let mut found = None;
    for header in headers.iter().filter(|h| h.is("content-length")) {
        for part in header.value.split(|&b| b == b',') {
            let part = part.trim_ascii();
            if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
                return Err(bad());
            }
            let length: usize = std::str::from_utf8(part)
                .ok()
                .and_then(|digits| digits.parse().ok())
                .ok_or_else(bad)?;
            if found.is_some_and(|f| f != length) {
                return Err(HttpError::Framing("conflicting content-length"));
            }
            found = Some(length);
        }
    }
    Ok(found)
}

/// Only plain `chunked` is understood: a compressed transfer coding would hide the bytes the
/// broker must read.
fn chunked(headers: &[Header]) -> Result<bool, HttpError> {
    match tokens(headers, "transfer-encoding").as_slice() {
        [] => Ok(false),
        [only] if only == "chunked" => Ok(true),
        _ => Err(HttpError::Framing("unsupported transfer-encoding")),
    }
}

/// How a request's body is delimited. Both a length and a transfer coding is refused rather than
/// guessed at: that ambiguity is how requests are smuggled past a proxy.
pub fn request_framing(headers: &[Header]) -> Result<Framing, HttpError> {
    let length = content_length(headers)?;
    if chunked(headers)? {
        return match length {
            Some(_) => Err(HttpError::Framing(
                "both transfer-encoding and content-length",
            )),
            None => Ok(Framing::Chunked),
        };
    }
    Ok(length.map_or(Framing::Empty, Framing::Length))
}

/// How a response's body is delimited, given the request it answers.
pub fn response_framing(
    request_method: &str,
    status: u16,
    headers: &[Header],
) -> Result<Framing, HttpError> {
    if request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok(Framing::Empty);
    }
    if chunked(headers)? {
        return Ok(Framing::Chunked);
    }
    Ok(content_length(headers)?.map_or(Framing::UntilClose, Framing::Length))
}

/// Whether the client wants the connection closed after this exchange.
pub fn wants_close(head: &RequestHead) -> bool {
    head.minor_version == 0
        || tokens(&head.headers, "connection")
            .iter()
            .any(|t| t == "close")
}

pub fn expects_continue(headers: &[Header]) -> bool {
    tokens(headers, "expect")
        .iter()
        .any(|t| t == "100-continue")
}

/// The headers that belong to the message: hop-by-hop ones, those `Connection` names, and the
/// body's framing removed. The caller writes the framing it actually sends.
pub fn end_to_end(headers: &[Header]) -> Vec<Header> {
    let named = tokens(headers, "connection");
    headers
        .iter()
        .filter(|h| {
            let name = h.name.to_ascii_lowercase();
            !HOP_BY_HOP.contains(&name.as_str())
                && name != "content-length"
                && !named.contains(&name)
        })
        .cloned()
        .collect()
}

/// A response the broker writes itself instead of forwarding the request. `reason` is the audit
/// log's word for why. The connection is closed after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// Status code and reason phrase, such as `"403 Forbidden"`.
    pub status: &'static str,
    pub reason: &'static str,
}

impl Refusal {
    pub const fn new(status: &'static str, reason: &'static str) -> Self {
        Self { status, reason }
    }

    pub fn code(&self) -> u16 {
        self.status
            .split(' ')
            .next()
            .and_then(|code| code.parse().ok())
            .unwrap_or(500)
    }

    pub fn encode(&self) -> Vec<u8> {
        let body = format!("refused by broker: {}\n", self.reason);
        format!(
            "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.status,
            body.len(),
            body
        )
        .into_bytes()
    }
}

fn push_header(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// The request as the broker sends it upstream: its end-to-end headers, the body with a length,
/// an uncompressed response asked for (a compressed one could not be scrubbed), and one exchange
/// per connection.
pub fn encode_request(head: &RequestHead, framing: Framing, body: &[u8]) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.1\r\n", head.method, head.target).into_bytes();
    for header in end_to_end(&head.headers)
        .iter()
        .filter(|h| !h.is("accept-encoding") && !h.is("expect"))
    {
        push_header(&mut out, &header.name, &header.value);
    }
    push_header(&mut out, "Accept-Encoding", b"identity");
    if framing != Framing::Empty {
        push_header(
            &mut out,
            "Content-Length",
            body.len().to_string().as_bytes(),
        );
    }
    push_header(&mut out, "Connection", b"close");
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// The response as the broker sends it to the client, with a length for the (possibly scrubbed)
/// body. A response that has no body keeps the length it declared, if any: for `HEAD` and `304`
/// that describes a body the client did not ask to see.
pub fn encode_response(response: &Response, close: bool) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason).into_bytes();
    for header in end_to_end(&response.headers) {
        push_header(&mut out, &header.name, &header.value);
    }
    if response.framing == Framing::Empty {
        let bodiless = (100..200).contains(&response.status) || response.status == 204;
        for header in response.headers.iter().filter(|h| h.is("content-length")) {
            if !bodiless {
                push_header(&mut out, "Content-Length", &header.value);
            }
        }
    } else {
        push_header(
            &mut out,
            "Content-Length",
            response.body.len().to_string().as_bytes(),
        );
    }
    if close {
        push_header(&mut out, "Connection", b"close");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&response.body);
    out
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, HttpError> {
    let bad = || HttpError::Framing("bad chunk size");
    let size = line.split(|&b| b == b';').next().unwrap_or_default();
    let size = std::str::from_utf8(size).map_err(|_| bad())?.trim();
    if size.is_empty() || size.len() > 15 {
        return Err(bad());
    }
    usize::from_str_radix(size, 16).map_err(|_| bad())
}

fn owned(headers: &[httparse::Header<'_>]) -> Vec<Header> {
    headers
        .iter()
        .map(|h| Header::new(h.name, h.value))
        .collect()
}

/// Reads whole messages from a stream, keeping bytes that arrive early for the next message.
#[derive(Debug)]
pub struct Reader<S> {
    stream: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + Unpin> Reader<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(8 * 1024),
        }
    }

    /// The stream, for writing replies on the same connection.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Reads more bytes; `false` at the end of the stream. A TLS peer that closes without a
    /// `close_notify` reads as an end, not an error: where that cuts a message short, the
    /// message's framing catches it.
    async fn fill(&mut self) -> Result<bool, HttpError> {
        match self.stream.read_buf(&mut self.buf).await {
            Ok(0) => Ok(false),
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// The next request's head, or `None` if the client closed between requests.
    pub async fn read_request_head(&mut self) -> Result<Option<RequestHead>, HttpError> {
        loop {
            let parsed = {
                let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
                let mut request = httparse::Request::new(&mut headers);
                match request.parse(&self.buf)? {
                    httparse::Status::Complete(len) => Some((
                        RequestHead {
                            method: request.method.unwrap_or_default().to_owned(),
                            target: request.path.unwrap_or_default().to_owned(),
                            minor_version: request.version.unwrap_or(1),
                            headers: owned(request.headers),
                        },
                        len,
                    )),
                    httparse::Status::Partial => None,
                }
            };
            if let Some((head, len)) = parsed {
                self.buf.drain(..len);
                return Ok(Some(head));
            }
            if self.buf.len() > MAX_HEAD_BYTES {
                return Err(HttpError::HeadTooLarge);
            }
            if !self.fill().await? {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(HttpError::Truncated)
                };
            }
        }
    }

    /// The final response to a request sent with `request_method`, body and all. Interim (1xx)
    /// responses are skipped; a protocol switch is refused, since the broker could not read what
    /// follows it.
    pub async fn read_response(&mut self, request_method: &str) -> Result<Response, HttpError> {
        loop {
            let (status, reason, headers) = self.read_response_head().await?;
            if status == 101 {
                return Err(HttpError::Framing("protocol upgrade"));
            }
            if (100..200).contains(&status) {
                continue;
            }
            let framing = response_framing(request_method, status, &headers)?;
            let body = self.read_body(framing).await?;
            return Ok(Response {
                status,
                reason,
                headers,
                framing,
                body,
            });
        }
    }

    async fn read_response_head(&mut self) -> Result<(u16, String, Vec<Header>), HttpError> {
        loop {
            let parsed = {
                let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
                let mut response = httparse::Response::new(&mut headers);
                match response.parse(&self.buf)? {
                    httparse::Status::Complete(len) => Some((
                        response.code.unwrap_or_default(),
                        response.reason.unwrap_or_default().to_owned(),
                        owned(response.headers),
                        len,
                    )),
                    httparse::Status::Partial => None,
                }
            };
            if let Some((status, reason, headers, len)) = parsed {
                self.buf.drain(..len);
                return Ok((status, reason, headers));
            }
            if self.buf.len() > MAX_HEAD_BYTES {
                return Err(HttpError::HeadTooLarge);
            }
            if !self.fill().await? {
                return Err(HttpError::Truncated);
            }
        }
    }

    /// Reads a body delimited by `framing`.
    pub async fn read_body(&mut self, framing: Framing) -> Result<Vec<u8>, HttpError> {
        match framing {
            Framing::Empty => Ok(Vec::new()),
            Framing::Length(length) if length > MAX_BODY_BYTES => Err(HttpError::BodyTooLarge),
            Framing::Length(length) => self.take(length).await,
            Framing::Chunked => self.read_chunked().await,
            Framing::UntilClose => {
                while self.fill().await? {
                    if self.buf.len() > MAX_BODY_BYTES {
                        return Err(HttpError::BodyTooLarge);
                    }
                }
                Ok(std::mem::take(&mut self.buf))
            }
        }
    }

    /// The next `length` bytes.
    async fn take(&mut self, length: usize) -> Result<Vec<u8>, HttpError> {
        while self.buf.len() < length {
            if !self.fill().await? {
                return Err(HttpError::Truncated);
            }
        }
        let rest = self.buf.split_off(length);
        Ok(std::mem::replace(&mut self.buf, rest))
    }

    /// The next CRLF-terminated line, without its CRLF.
    async fn read_line(&mut self) -> Result<Vec<u8>, HttpError> {
        loop {
            if let Some(end) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let mut line = self.take(end + 2).await?;
                line.truncate(end);
                return Ok(line);
            }
            if self.buf.len() > MAX_LINE_BYTES {
                return Err(HttpError::Framing("line too long"));
            }
            if !self.fill().await? {
                return Err(HttpError::Truncated);
            }
        }
    }

    async fn read_chunked(&mut self) -> Result<Vec<u8>, HttpError> {
        let mut body = Vec::new();
        loop {
            let size = parse_chunk_size(&self.read_line().await?)?;
            if size == 0 {
                break;
            }
            if body.len() + size > MAX_BODY_BYTES {
                return Err(HttpError::BodyTooLarge);
            }
            let mut chunk = self.take(size + 2).await?;
            if !chunk.ends_with(b"\r\n") {
                return Err(HttpError::Framing("chunk not followed by CRLF"));
            }
            chunk.truncate(size);
            body.extend_from_slice(&chunk);
        }
        // Trailer fields are dropped: they would arrive after the credential swap and the scrub.
        for _ in 0..MAX_HEADERS {
            if self.read_line().await?.is_empty() {
                return Ok(body);
            }
        }
        Err(HttpError::Framing("too many trailer fields"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
        pairs.iter().map(|(n, v)| Header::new(*n, *v)).collect()
    }

    async fn request(raw: &[u8]) -> (RequestHead, Vec<u8>) {
        let mut reader = Reader::new(raw);
        let head = reader.read_request_head().await.unwrap().unwrap();
        let framing = request_framing(&head.headers).unwrap();
        let body = reader.read_body(framing).await.unwrap();
        (head, body)
    }

    #[tokio::test]
    async fn reads_a_request_with_a_length() {
        let (head, body) = request(
            b"POST /v1/notes HTTP/1.1\r\nHost: paste.test\r\nContent-Length: 5\r\n\r\nhello",
        )
        .await;
        assert_eq!(head.method, "POST");
        assert_eq!(head.target, "/v1/notes");
        assert_eq!(head.minor_version, 1);
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn reads_a_chunked_request_and_drops_trailers() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                    5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: t\r\n\r\n";
        let (_, body) = request(raw).await;
        assert_eq!(body, b"hello world");
    }

    #[tokio::test]
    async fn keeps_bytes_of_the_next_request() {
        let raw = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n";
        let mut reader = Reader::new(&raw[..]);
        assert_eq!(
            reader.read_request_head().await.unwrap().unwrap().target,
            "/a"
        );
        assert_eq!(
            reader.read_request_head().await.unwrap().unwrap().target,
            "/b"
        );
        assert!(reader.read_request_head().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_request_cut_short_is_truncated() {
        let mut reader = Reader::new(&b"GET / HTTP/1.1\r\nHo"[..]);
        assert!(matches!(
            reader.read_request_head().await,
            Err(HttpError::Truncated)
        ));
        let mut reader = Reader::new(&b"5\r\nhel"[..]);
        assert!(matches!(
            reader.read_body(Framing::Chunked).await,
            Err(HttpError::Truncated)
        ));
    }

    #[test]
    fn ambiguous_request_framing_is_refused() {
        let both = headers(&[("Transfer-Encoding", "chunked"), ("Content-Length", "3")]);
        assert!(request_framing(&both).is_err());
        let conflicting = headers(&[("Content-Length", "3"), ("Content-Length", "4")]);
        assert!(request_framing(&conflicting).is_err());
        let gzip = headers(&[("Transfer-Encoding", "gzip, chunked")]);
        assert!(request_framing(&gzip).is_err());
        let repeated = headers(&[("Content-Length", "3, 3")]);
        assert_eq!(request_framing(&repeated).unwrap(), Framing::Length(3));
        for value in ["", "+5", "5 5", "0x10", "-1"] {
            let odd = headers(&[("Content-Length", value)]);
            assert!(request_framing(&odd).is_err(), "{value:?}");
        }
        assert_eq!(request_framing(&[]).unwrap(), Framing::Empty);
    }

    #[tokio::test]
    async fn oversized_bodies_are_refused_before_reading() {
        let mut reader = Reader::new(&b""[..]);
        let read = reader.read_body(Framing::Length(MAX_BODY_BYTES + 1)).await;
        assert!(matches!(read, Err(HttpError::BodyTooLarge)));
    }

    #[test]
    fn response_framing_follows_the_request_and_status() {
        let length = headers(&[("Content-Length", "10")]);
        assert_eq!(
            response_framing("HEAD", 200, &length).unwrap(),
            Framing::Empty
        );
        assert_eq!(
            response_framing("GET", 204, &length).unwrap(),
            Framing::Empty
        );
        assert_eq!(
            response_framing("GET", 304, &length).unwrap(),
            Framing::Empty
        );
        assert_eq!(
            response_framing("GET", 200, &length).unwrap(),
            Framing::Length(10)
        );
        assert_eq!(
            response_framing("GET", 200, &[]).unwrap(),
            Framing::UntilClose
        );
        let chunked = headers(&[("Transfer-Encoding", "chunked")]);
        assert_eq!(
            response_framing("GET", 200, &chunked).unwrap(),
            Framing::Chunked
        );
    }

    #[tokio::test]
    async fn skips_interim_responses_and_reads_to_close() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX-A: 1\r\n\r\nbody until close";
        let response = Reader::new(&raw[..]).read_response("GET").await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.framing, Framing::UntilClose);
        assert_eq!(response.body, b"body until close");
    }

    #[tokio::test]
    async fn a_protocol_switch_is_refused() {
        let raw = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        assert!(Reader::new(&raw[..]).read_response("GET").await.is_err());
    }

    #[test]
    fn the_upstream_request_drops_hop_headers_and_asks_for_identity() {
        let head = RequestHead {
            method: "POST".into(),
            target: "/v1/messages/send".into(),
            minor_version: 1,
            headers: headers(&[
                ("Host", "mail.test"),
                ("Connection", "keep-alive, X-Hop"),
                ("X-Hop", "1"),
                ("Proxy-Authorization", "Basic abc"),
                ("Transfer-Encoding", "chunked"),
                ("Accept-Encoding", "gzip"),
                ("Expect", "100-continue"),
                ("Authorization", "Bearer token"),
            ]),
        };
        let out = String::from_utf8(encode_request(&head, Framing::Chunked, b"{}")).unwrap();
        assert_eq!(
            out,
            "POST /v1/messages/send HTTP/1.1\r\nHost: mail.test\r\nAuthorization: Bearer token\r\n\
             Accept-Encoding: identity\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        );
    }

    #[test]
    fn a_bodiless_request_gets_no_length() {
        let head = RequestHead {
            method: "GET".into(),
            target: "/".into(),
            minor_version: 1,
            headers: headers(&[("Host", "docs.test")]),
        };
        let out = String::from_utf8(encode_request(&head, Framing::Empty, b"")).unwrap();
        assert!(!out.contains("Content-Length"));
    }

    #[test]
    fn the_client_response_carries_the_body_length() {
        let response = Response {
            status: 200,
            reason: "OK".into(),
            headers: headers(&[
                ("Content-Type", "text/plain"),
                ("Transfer-Encoding", "chunked"),
            ]),
            framing: Framing::Chunked,
            body: b"scrubbed".to_vec(),
        };
        let out = String::from_utf8(encode_response(&response, true)).unwrap();
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nscrubbed"
        );
    }

    #[test]
    fn a_head_response_keeps_its_declared_length() {
        let response = Response {
            status: 200,
            reason: "OK".into(),
            headers: headers(&[("Content-Length", "42")]),
            framing: Framing::Empty,
            body: Vec::new(),
        };
        let out = String::from_utf8(encode_response(&response, false)).unwrap();
        assert_eq!(out, "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n");
    }

    #[test]
    fn connection_close_and_expect_are_read_from_tokens() {
        let mut head = RequestHead {
            method: "GET".into(),
            target: "/".into(),
            minor_version: 1,
            headers: headers(&[("Connection", "Keep-Alive, Close")]),
        };
        assert!(wants_close(&head));
        head.headers.clear();
        assert!(!wants_close(&head));
        head.minor_version = 0;
        assert!(wants_close(&head));
        assert!(expects_continue(&headers(&[("Expect", "100-Continue")])));
    }

    #[test]
    fn plain_bytes_are_visible_ascii_space_and_tab() {
        assert!(plain(b"Bearer abc\t def~"));
        assert!(!plain(b"x\x85X-Moved: y"));
        assert!(!plain(b"caf\xc3\xa9"));
        assert!(!plain(b"a\x00b"));
    }

    #[test]
    fn chunk_sizes_are_hex_and_bounded() {
        assert_eq!(parse_chunk_size(b"1A").unwrap(), 26);
        assert_eq!(parse_chunk_size(b"5 ; name=value").unwrap(), 5);
        assert!(parse_chunk_size(b"").is_err());
        assert!(parse_chunk_size(b"zz").is_err());
        assert!(parse_chunk_size(b"ffffffffffffffffff").is_err());
    }
}
