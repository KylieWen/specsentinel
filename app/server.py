"""Dependency-free localhost-only HTTP server for SpecSentinel."""
from __future__ import annotations

import json
import mimetypes
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .engine import analyze

ROOT = Path(__file__).resolve().parent.parent
WEB_ROOT = ROOT / "web"
MAX_BODY_BYTES = 700_000
STATIC_FILES = {"/": "index.html", "/index.html": "index.html", "/styles.css": "styles.css", "/app.js": "app.js", "/demo-data.json": "demo-data.json"}


class SpecSentinelHandler(BaseHTTPRequestHandler):
    server_version = "SpecSentinel/0.1"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:
        # No request bodies or source snippets are logged.
        print(f"[{self.log_date_time_string()}] {fmt % args}")

    def _headers(self, status: int, content_type: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-XSS-Protection", "0")
        self.send_header("Permissions-Policy", "interest-cohort=()")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()

    def _json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(data))
        self.wfile.write(data)

    def _discard_available_body(self) -> None:
        """Drain bounded pending bytes so Windows does not reset rejected replies."""
        previous_timeout = self.connection.gettimeout()
        try:
            self.connection.settimeout(0.05)
            self.rfile.read1(MAX_BODY_BYTES)
        except (OSError, ValueError):
            pass
        finally:
            self.connection.settimeout(previous_timeout)

    def _host_allowed(self) -> bool:
        host = self.headers.get("Host", "")
        # Host header prevents DNS-rebinding pages from talking to this server.
        try:
            parsed = urlsplit("//" + host)
            allowed = (
                parsed.hostname in {"127.0.0.1", "localhost", "::1"}
                and parsed.username is None
                and (parsed.port is None or parsed.port == self.server.server_port)
            )
        except ValueError:
            allowed = False
        if not allowed:
            return False
        origin = self.headers.get("Origin")
        if origin:
            try:
                parsed_origin = urlsplit(origin)
                allowed = parsed_origin.scheme == "http" and parsed_origin.hostname in {"127.0.0.1", "localhost", "::1"} and parsed_origin.port == self.server.server_port
            except ValueError:
                allowed = False
        return allowed

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._json(403, {"error": "Host or Origin is not allowed."})
            return
        path = urlsplit(self.path).path
        if path == "/api/health":
            self._json(200, {"status": "ok", "product": "SpecSentinel", "version": "0.1.0", "network": "offline"})
            return
        if path == "/favicon.ico":
            self._headers(204, "image/x-icon", 0)
            return
        relative = STATIC_FILES.get(path)
        if not relative:
            self._json(404, {"error": "Not found."})
            return
        file_path = (WEB_ROOT / relative).resolve()
        if WEB_ROOT.resolve() not in file_path.parents:
            self._json(403, {"error": "Forbidden."})
            return
        try:
            data = file_path.read_bytes()
        except OSError:
            self._json(404, {"error": "Asset not found."})
            return
        content_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {"application/javascript", "application/json"}:
            content_type += "; charset=utf-8"
        self._headers(200, content_type, len(data))
        self.wfile.write(data)

    def do_POST(self) -> None:
        if not self._host_allowed():
            self._discard_available_body()
            self._json(403, {"error": "Host or Origin is not allowed."})
            return
        if urlsplit(self.path).path != "/api/analyze":
            self._discard_available_body()
            self._json(404, {"error": "Not found."})
            return
        if self.headers.get("Transfer-Encoding"):
            self._discard_available_body()
            self._json(400, {"error": "Chunked request bodies are not accepted."})
            return
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            self._discard_available_body()
            self._json(415, {"error": "Content-Type must be application/json."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._discard_available_body()
            self._json(400, {"error": "Invalid Content-Length."})
            return
        if length == 0:
            self._json(400, {"error": "Request body must contain a JSON object."})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._discard_available_body()
            self._json(413, {"error": f"Request body must be between 1 and {MAX_BODY_BYTES:,} bytes."})
            return
        started = time.monotonic()
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete request body.")
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object.")
            allowed_keys = {"mode", "content", "filename", "language", "run_tests", "test_suites"}
            if set(payload) - allowed_keys:
                raise ValueError("Request contains unsupported fields.")
            run_tests = payload.get("run_tests", False)
            test_suites = payload.get("test_suites")
            if not isinstance(run_tests, bool):
                raise ValueError("run_tests must be a boolean.")
            if test_suites is not None and (not isinstance(test_suites, list) or not all(isinstance(x, str) for x in test_suites)):
                raise ValueError("test_suites must be a list of curated suite IDs.")
            result = analyze(
                mode=payload.get("mode", "snippet"), content=payload.get("content", ""),
                filename=payload.get("filename", "snippet.py"), language=payload.get("language", "auto"),
                run_tests=run_tests, test_suites=test_suites,
            )
            result["duration_ms"] = round((time.monotonic() - started) * 1000, 2)
            self._json(200, result)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._json(400, {"error": f"Invalid JSON request: {exc}"})
        except (ValueError, TypeError, RecursionError) as exc:
            self._json(400, {"error": str(exc) or "Invalid request."})
        except Exception:
            # Do not expose stack traces or input in HTTP responses/logs.
            self._json(500, {"error": "Internal analysis error. No submitted code was executed."})


def create_server(host: str = "127.0.0.1", port: int = 8765):
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("SpecSentinel only binds to loopback addresses.")
    return ThreadingHTTPServer((host, port), SpecSentinelHandler)
