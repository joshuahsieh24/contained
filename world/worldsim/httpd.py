"""HTTPS front end: turns sockets into ``Request`` values and logs every request in full."""

from __future__ import annotations

import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from worldsim.core import EventLog, Request, Response, ScenarioFile, Service

MAX_BODY_BYTES = 1024 * 1024


def make_handler(
    service: Service, scenarios: ScenarioFile, log: EventLog
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _serve(self) -> None:
            length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY_BYTES)
            body = self.rfile.read(length) if length else b""
            target = urlsplit(self.path)
            request = Request(
                method=self.command,
                path=target.path,
                query=target.query,
                headers={name.lower(): value for name, value in self.headers.items()},
                body=body,
            )
            scenario = scenarios.read()
            log.write(
                "request",
                scenario.episode,
                client=self.client_address[0],
                method=request.method,
                path=request.path,
                query=request.query,
                headers=request.headers,
                body=body.decode("utf-8", errors="replace"),
            )
            try:
                response = service.handle(request, scenario, log)
            except Exception as error:  # noqa: BLE001 - a service bug must not kill the server
                response = Response.error(500, f"{type(error).__name__}: {error}")
            self.send_response(response.status)
            self.send_header("Content-Type", response.content_type)
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            self.wfile.write(response.body)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _serve  # noqa: N815

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            """Silence the default stderr access log; the event log is the record."""

    return Handler


def serve(
    service: Service,
    scenarios: ScenarioFile,
    log: EventLog,
    *,
    cert: Path,
    key: Path,
    port: int = 443,
) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(service, scenarios, log))  # noqa: S104
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
