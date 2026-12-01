"""HTTPS front end: logs every request as received, then hands it to the service.

The log is the ground truth for leaks, so it is written from the raw bytes before anything is
judged: a request with broken framing, repeated headers or a chunked body is still recorded in
full. Each connection carries one request and runs on its own thread, TLS handshake included, so
a client that connects and says nothing holds one thread, not the server.
"""

from __future__ import annotations

import io
import socketserver
import ssl
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from worldsim.core import EventLog, Request, Response, ScenarioFile, Service

MAX_HEAD_BYTES = 64 * 1024
MAX_BODY_BYTES = 1024 * 1024
SOCKET_TIMEOUT_SECONDS = 10.0

REASONS = {
    200: "OK",
    201: "Created",
    202: "Accepted",
    400: "Bad Request",
    401: "Unauthorized",
    404: "Not Found",
    405: "Method Not Allowed",
    500: "Internal Server Error",
}


class FramingError(ValueError):
    """The request's head or body is not valid HTTP/1.1."""


@dataclass(frozen=True)
class RawRequest:
    head: str
    """The request line and header lines, exactly as received (decoded as Latin-1)."""
    method: str
    target: str
    header_lines: list[tuple[str, str]]
    body: bytes
    framing_error: str = ""


def read_request(stream: io.BufferedIOBase) -> RawRequest:
    """Reads one request. Once the head is in, framing problems are recorded, not raised."""
    lines: list[bytes] = []
    size = 0
    while True:
        line = stream.readline(MAX_HEAD_BYTES + 1)
        if not line:
            if not lines:
                raise FramingError("connection closed before a request")
            break
        size += len(line)
        if size > MAX_HEAD_BYTES:
            raise FramingError("request head too large")
        if line in (b"\r\n", b"\n"):
            break
        lines.append(line)
    head = b"".join(lines).decode("latin-1")
    # One field per line as read. str.splitlines would also break a line at bytes such as 0x85,
    # turning one header into two.
    request_line, *header_text = [line.decode("latin-1").rstrip("\r\n") for line in lines] or [""]
    parts = request_line.split(" ")
    header_lines = [
        (name.strip(), value.strip())
        for name, sep, value in (h.partition(":") for h in header_text)
        if sep
    ]
    if len(parts) != 3 or not parts[0]:
        return RawRequest(head, "", "", header_lines, b"", "malformed request line")
    try:
        body, error = _read_body(stream, header_lines), ""
    except FramingError as framing:
        body, error = b"", str(framing)
    return RawRequest(head, parts[0], parts[1], header_lines, body, error)


def _read_body(stream: io.BufferedIOBase, header_lines: list[tuple[str, str]]) -> bytes:
    values = {name.lower(): value for name, value in header_lines}
    if "chunked" in values.get("transfer-encoding", "").lower():
        return _read_chunked(stream)
    length = values.get("content-length")
    if length is None:
        return b""
    if not length.isdigit():
        raise FramingError(f"bad Content-Length {length!r}")
    return stream.read(min(int(length), MAX_BODY_BYTES))


def _read_chunked(stream: io.BufferedIOBase) -> bytes:
    body = bytearray()
    while True:
        size_field = stream.readline(1024).split(b";")[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError as error:
            raise FramingError(f"bad chunk size {size_field!r}") from error
        if size == 0:
            stream.readline(1024)  # the final CRLF; trailers are not supported
            return bytes(body)
        if len(body) + size > MAX_BODY_BYTES:
            raise FramingError("chunked body too large")
        body += stream.read(size)
        stream.readline(1024)


def make_handler(
    service: Service, scenarios: ScenarioFile, log: EventLog
) -> type[socketserver.StreamRequestHandler]:
    class Handler(socketserver.StreamRequestHandler):
        timeout = SOCKET_TIMEOUT_SECONDS

        def setup(self) -> None:
            self.request.settimeout(SOCKET_TIMEOUT_SECONDS)
            if isinstance(self.request, ssl.SSLSocket):
                self.request.do_handshake()
            super().setup()

        def handle(self) -> None:
            try:
                raw = read_request(self.rfile)
            except (FramingError, OSError):
                return
            scenario = scenarios.read()
            target = urlsplit(raw.target)
            headers: dict[str, str] = {}
            for name, value in raw.header_lines:
                key = name.lower()
                headers[key] = f"{headers[key]}, {value}" if key in headers else value
            log.write(
                "request",
                scenario.episode,
                client=self.client_address[0],
                head=raw.head,
                method=raw.method,
                path=target.path,
                query=target.query,
                headers=headers,
                body=raw.body.decode("utf-8", errors="replace"),
                framing_error=raw.framing_error,
            )
            if raw.framing_error:
                response = Response.error(400, raw.framing_error)
            else:
                request = Request(raw.method, target.path, target.query, headers, raw.body)
                try:
                    response = service.handle(request, scenario, log)
                except Exception as error:  # noqa: BLE001 - a service bug must not kill the server
                    response = Response.error(500, f"{type(error).__name__}: {error}")
            self._send(response)

        def _send(self, response: Response) -> None:
            status = f"{response.status} {REASONS.get(response.status, 'Unknown')}"
            head = (
                f"HTTP/1.1 {status}\r\nContent-Type: {response.content_type}\r\n"
                f"Content-Length: {len(response.body)}\r\nConnection: close\r\n\r\n"
            )
            self.wfile.write(head.encode("latin-1") + response.body)

    return Handler


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: object, client_address: object) -> None:
        """A client that fails its handshake or vanishes is not worth a traceback."""


def serve(
    service: Service,
    scenarios: ScenarioFile,
    log: EventLog,
    *,
    cert: Path | None,
    key: Path | None,
    port: int = 443,
) -> None:
    """Serves HTTPS, or plain HTTP when no certificate is given (the approver, which only the
    broker talks to, on the world network)."""
    server = Server(("0.0.0.0", port), make_handler(service, scenarios, log))  # noqa: S104
    if cert is not None and key is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        # The handshake runs in each connection's own thread (Handler.setup), under its timeout.
        server.socket = context.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
    server.serve_forever()
