"""Shared fixtures: a fresh vulnerable app and a fresh secure app per test."""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

TEST_JWT_SECRET = "fake-test-secret-at-least-32-chars"


@pytest.fixture
def apps(tmp_path):
    from secure.app import create_app as secure_create_app
    from vulnerable.app import create_app as vulnerable_create_app

    vuln_dir = tmp_path / "vulnerable"
    secure_dir = tmp_path / "secure"

    vulnerable = vulnerable_create_app(
        database=vuln_dir / "app.db", upload_folder=vuln_dir / "uploads"
    )
    secure = secure_create_app(
        database=secure_dir / "app.db",
        upload_folder=secure_dir / "uploads",
        jwt_secret=TEST_JWT_SECRET,
    )
    vulnerable.config.update(TESTING=True)
    secure.config.update(TESTING=True)
    return vulnerable, secure


@pytest.fixture
def internal_server():
    """A tiny local HTTP server used as the SSRF target."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"INTERNAL_ONLY_MARKER"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:%d/admin" % server.server_address[1]
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)
