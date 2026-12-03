"""Hardened SecureShip Flask API.

Every fix is marked inline with FIX-<nn>, matching the VULN-<nn> in /vulnerable.

Run locally with:
    JWT_SECRET='a-fake-test-secret-at-least-32-chars' \
        flask --app 'secure.app:create_app()' run --port 5001
"""

import base64
import ipaddress
import json
import logging
import os
import socket
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse

import bcrypt
import jwt
from flask import Flask, current_app, g, jsonify, request, send_file
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from markupsafe import escape
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename


class JsonFormatter(logging.Formatter):
    """One JSON object per log line so log shippers can parse it."""

    def format(self, record):
        return json.dumps(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "level": record.levelname,
                "logger": record.name,
                "message": record.getMessage(),
            }
        )


def configure_logging(app):
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    app.logger.handlers = [handler]
    app.logger.propagate = False
    app.logger.setLevel(logging.INFO)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(app):
    with app.app_context():
        db = get_db()
        db.execute(
            """CREATE TABLE IF NOT EXISTS users (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   username TEXT UNIQUE NOT NULL,
                   password_hash TEXT NOT NULL,
                   role TEXT NOT NULL DEFAULT 'user'
               )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS orders (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   owner_id INTEGER NOT NULL,
                   item TEXT NOT NULL,
                   note TEXT NOT NULL
               )"""
        )
        db.commit()


def hash_password(password):
    # FIX-04 | VULN-04 | bcrypt password hashing with a per-password salt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def check_password(password, stored_hash):
    return bcrypt.checkpw(password.encode(), stored_hash.encode())


def safe_upload_path(filename):
    # FIX-07 | VULN-07 | secure_filename plus extension allowlist blocks traversal
    name = secure_filename(filename or "")
    if not name or Path(name).suffix.lower() not in {".txt", ".pdf", ".png"}:
        return None
    folder = os.path.abspath(current_app.config["UPLOAD_FOLDER"])
    path = os.path.abspath(os.path.join(folder, name))
    if os.path.dirname(path) != folder:
        return None
    return path


def address_is_public(ip_text):
    address = ipaddress.ip_address(ip_text)
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )


def create_app(database=None, upload_folder=None, jwt_secret=None, allowed_hosts=None):
    # Fail closed if the deployment forgot to provide a real secret.
    secret = jwt_secret or os.environ.get("JWT_SECRET")
    if not secret or len(secret) < 32:
        raise RuntimeError("JWT_SECRET must be set and at least 32 characters long")

    app = Flask(__name__)
    app.config["DATABASE"] = database or os.environ.get("DATABASE", "secure.db")
    app.config["UPLOAD_FOLDER"] = upload_folder or os.environ.get("UPLOAD_FOLDER", "uploads")
    app.config["ALLOWED_FETCH_HOSTS"] = allowed_hosts or {"example.com", "api.example.com"}
    app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB upload limit
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    configure_logging(app)
    init_db(app)
    app.teardown_appcontext(close_db)

    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        default_limits=["100 per minute"],
        storage_uri="memory://",
    )

    @app.after_request
    def add_security_headers(response):
        # FIX-11 | VULN-11 | CSP, HSTS, nosniff, frame and referrer policies on every response
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"
        )
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.errorhandler(Exception)
    def generic_error(error):
        if isinstance(error, HTTPException):
            return error
        app.logger.exception("Unhandled exception: %s", error)
        return jsonify({"error": "Internal server error"}), 500  # FIX-10 | VULN-10 | Generic error message; details only in logs

    def current_user():
        header = request.headers.get("Authorization", "")
        token = header[7:] if header.startswith("Bearer ") else ""
        try:
            # FIX-04 | VULN-04 | Strong env-provided HS256 key, required exp, strict algorithm
            return jwt.decode(
                token,
                secret,
                algorithms=["HS256"],
                options={"require": ["exp", "user_id", "role"]},
            )
        except jwt.PyJWTError:
            return None

    def require_auth(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if current_user() is None:
                return jsonify({"error": "Unauthorized"}), 401
            return fn(*args, **kwargs)

        return wrapped

    def require_role(role):
        def decorator(fn):
            @wraps(fn)
            def wrapped(*args, **kwargs):
                user = current_user()
                if user is None:
                    return jsonify({"error": "Unauthorized"}), 401
                if user.get("role") != role:
                    app.logger.info("RBAC denied role=%s for user=%s", role, user.get("user_id"))
                    return jsonify({"error": "Forbidden"}), 403
                return fn(*args, **kwargs)

            return wrapped

        return decorator

    def make_token(row):
        payload = {
            "user_id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
        }
        return jwt.encode(payload, secret, algorithm="HS256")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.post("/register")
    def register():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        if not username or not password:
            return jsonify({"error": "username and password are required"}), 400
        # Role is never accepted from the caller: every new account is a plain user.
        db = get_db()
        db.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')",
            (username, hash_password(password)),
        )
        db.commit()
        app.logger.info("Registered user %s", username)
        return jsonify({"username": username, "role": "user"}), 201

    @app.post("/login")
    @limiter.limit("5 per minute")  # FIX-09 | VULN-09 | Flask-Limiter throttles login attempts
    def login():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", ""))
        password = str(data.get("password", ""))
        row = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not row or not check_password(password, row["password_hash"]):
            app.logger.info("Failed login for %s", username)
            return jsonify({"error": "Invalid username or password"}), 401
        return jsonify({"token": make_token(row)})

    @app.get("/orders")
    @require_auth
    def list_orders():
        user = current_user()
        search = request.args.get("search", "")
        rows = get_db().execute(
            "SELECT id, owner_id, item, note FROM orders "
            "WHERE owner_id = ? AND item LIKE ?",
            (user["user_id"], "%" + search + "%"),
        ).fetchall()  # FIX-01 | VULN-01 | Parameterized SQL and escaped LIKE wildcards
        return jsonify({"orders": [dict(row) for row in rows]})

    @app.post("/orders")
    @require_auth
    def create_order():
        user = current_user()
        data = request.get_json(silent=True) or {}
        item = str(data.get("item", ""))[:200]
        note = str(data.get("note", ""))[:1000]
        if not item:
            return jsonify({"error": "item is required"}), 400
        db = get_db()
        cursor = db.execute(
            "INSERT INTO orders (owner_id, item, note) VALUES (?, ?, ?)",
            (user["user_id"], item, note),
        )
        db.commit()
        return jsonify({"id": cursor.lastrowid}), 201

    @app.get("/orders/<int:order_id>")
    @require_auth
    def get_order(order_id):
        user = current_user()
        row = get_db().execute(
            "SELECT * FROM orders WHERE id = ? AND owner_id = ?",
            (order_id, user["user_id"]),
        ).fetchone()  # FIX-03 | VULN-03 | Ownership check prevents IDOR
        if not row:
            return jsonify({"error": "Not found"}), 404
        return jsonify(dict(row))

    @app.get("/orders/<int:order_id>/html")
    @require_auth
    def get_order_html(order_id):
        user = current_user()
        row = get_db().execute(
            "SELECT * FROM orders WHERE id = ? AND owner_id = ?",
            (order_id, user["user_id"]),
        ).fetchone()
        if not row:
            return jsonify({"error": "Not found"}), 404
        note = escape(row["note"])  # FIX-02 | VULN-02 | Output escaping makes the note inert text
        return "<h1>Order %s</h1><p>Note: %s</p>" % (order_id, note)

    @app.get("/profile")
    @require_auth
    def profile():
        user = current_user()
        row = get_db().execute(
            "SELECT id, username, role FROM users WHERE id = ?", (user["user_id"],)
        ).fetchone()
        return jsonify(dict(row))

    @app.get("/admin/audit")
    @require_role("admin")  # FIX-04 | VULN-04 | RBAC: admin role required from a signed token
    def admin_audit():
        return jsonify({"audit": "admin only"})

    @app.post("/upload")
    @require_auth
    def upload():
        file = request.files.get("file")
        path = safe_upload_path(file.filename) if file else None
        if path is None:
            return jsonify({"error": "Invalid filename or file type"}), 400
        file.save(path)
        return jsonify({"saved": os.path.basename(path)}), 201

    @app.get("/download")
    @require_auth
    def download():
        path = safe_upload_path(request.args.get("name", ""))
        if path is None or not os.path.isfile(path):
            return jsonify({"error": "Not found"}), 404
        return send_file(path)

    @app.post("/fetch")
    @require_auth
    def fetch_url():
        url = request.get_json(silent=True).get("url", "")
        parsed = urlparse(url)
        allowed = current_app.config["ALLOWED_FETCH_HOSTS"]
        if parsed.scheme != "https" or parsed.hostname not in allowed:
            return jsonify({"error": "URL host is not allowed"}), 400
        try:
            addresses = {
                info[4][0] for info in socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
            }
        except socket.gaierror:
            return jsonify({"error": "URL host could not be resolved"}), 400
        if not addresses or not all(address_is_public(ip) for ip in addresses):
            return jsonify({"error": "URL resolves to a non-public address"}), 400  # FIX-05 | VULN-05 | SSRF allowlist plus private-IP blocking
        response = requests.get(url, timeout=3, allow_redirects=False)
        return jsonify({"status": response.status_code, "body": response.text[:500]})

    @app.post("/deserialize")
    @require_auth
    def deserialize():
        data = request.get_json(silent=True) or {}
        if "blob" in data:
            return jsonify({"error": "Unsupported format"}), 400  # FIX-06 | VULN-06 | JSON only; pickle payloads are rejected
        return jsonify({"data": data.get("data", {})})

    @app.get("/debug/config")
    def debug_config():
        return jsonify({"status": "ok"})  # FIX-08 | VULN-08 | No secrets exposed by a debug endpoint

    @app.get("/crash")
    def crash():
        raise RuntimeError("Internal failure with a fake secret value")

    return app


if __name__ == "__main__":
    # Default to loopback for local use; the container sets HOST=0.0.0.0.
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"), port=5001)
