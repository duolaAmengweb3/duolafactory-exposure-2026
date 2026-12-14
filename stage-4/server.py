"""Small HTTP/1.1 adapter. Bind only after the durable state has loaded."""
import os
import sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from contract import encode
from service import Service

DASHBOARD = Path(__file__).with_name("dashboard.html").read_bytes()


class Server(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address, service):
        self.service = service
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_request(self, *args):
        pass

    def body(self):
        if "Transfer-Encoding" in self.headers:
            if "Content-Length" in self.headers or self.headers["Transfer-Encoding"].lower() != "chunked":
                raise ValueError
            parts = []
            while True:
                line = self.rfile.readline(8192)
                size = int(line.partition(b";")[0], 16)
                if size < 0:
                    raise ValueError
                if size == 0:
                    while self.rfile.readline(8192) not in (b"\r\n", b""):
                        pass
                    return b"".join(parts)
                parts.append(self.rfile.read(size))
                if self.rfile.read(2) != b"\r\n":
                    raise ValueError
        lengths = self.headers.get_all("Content-Length", ["0"])
        if len(lengths) != 1 or not lengths[0].isdecimal():
            raise ValueError
        return self.rfile.read(int(lengths[0]))

    def handle_api(self):
        keys = self.headers.get_all("Idempotency-Key", [])
        auth = self.headers.get_all("Authorization", [])
        try:
            raw = self.body()
        except (ValueError, OverflowError):
            self.close_connection = True
            raw = b""
        dashboard = self.command == "GET" and self.path.partition("?")[0] == "/dashboard"
        if dashboard:
            status, body = 200, DASHBOARD
        else:
            try:
                status, body = self.server.service.request(
                    self.command, self.path, auth[0] if len(auth) == 1 else "",
                    keys[0] if len(keys) == 1 else None, raw)
            except Exception:
                self.log_error("Failed to complete request")
                status = 500
                body = encode({"error": {"code": "internal_error", "message": "request failed"}})
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        if status != 204:
            self.send_header("Content-Type", "text/html; charset=utf-8" if dashboard else "application/json")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    do_GET = do_POST = handle_api


if __name__ == "__main__":
    # Days have no fixed-width bound in the API.
    sys.set_int_max_str_digits(0)
    service = Service(os.environ.get("STATE_FILE", "exposure.sqlite3"))
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), service) as server:
        server.serve_forever()
