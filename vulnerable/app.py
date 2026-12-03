"""Intentionally vulnerable Flask API for SecureShip. Education only.

Run locally with:
    flask --app 'vulnerable.app:create_app()' run --port 5000

Every deliberate flaw is marked inline with a VULN-<nn> comment.
"""

import base64
import os
import pickle
import sqlite3
from urllib.parse import urlparse

import jwt
import requests
from flask import Flask, current_app, g, jsonify, request, send_file
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash


# Fake, obvious secrets. These are teaching values, not real credentials.
JWT_SECRET = "supersecret123"  # VULN-04 | CWE-347 | OWASP A02:2021 | Weak JWT secret, no expiry, client-controlled role
API_KEY = "supersecret123"  # VULN-08 | CWE-798 | OWASP A07:2021 | Hardcoded API key committed in source


def get_db():
    """Open one SQLite connection per request and reuse it via Flask's g."""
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
                   role TEXT NOT NULL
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


def upload_path(filename):
    # VULN-07 | CWE-22 | OWASP A01:2021 | Path traversal in upload and download filenames
    return os.path.join(current_app.config["UPLOAD_FOLDER"], filename)


def current_user():
    """Read the JWT without checking expiry and trust whatever role it claims."""
    header = request.headers.get("Authorization", "")
    token = header[7:] if header.startswith("Bearer ") else ""
    try:
        return jwt.decode(
            token,
            JWT_SECRET,
            algorithms=["HS256"],
            options={"verify_exp": False},
        )
    except jwt.PyJWTError:
        return None


def create_app(database=None, upload_folder=None):
    app = Flask(__name__)  # VULN-11 | CWE-693 | OWASP A05:2021 | No security headers (CSP, HSTS, nosniff) on responses
    app.config["DATABASE"] = database or os.environ.get("DATABASE", "vulnerable.db")
    app.config["UPLOAD_FOLDER"] = upload_folder or os.environ.get("UPLOAD_FOLDER", "uploads")
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    init_db(app)
    app.teardown_appcontext(close_db)

    @app.errorhandler(Exception)
    def verbose_error(error):
        if isinstance(error, HTTPException):
            return error
        return jsonify({"error": str(error), "type": type(error).__name__}), 500

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.post("/register")
    def register():
        data = request.get_json(force=True)
        username = data.get("username", "")
        password = data.get("password", "")
        role = data.get("role", "user")  # Caller chooses their own role.
        db = get_db()
        db.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), role),
        )
        db.commit()
        return jsonify({"username": username, "role": role}), 201

    @app.post("/login")  # VULN-09 | CWE-799 | OWASP A04:2021 | No rate limiting or lockout on login
    def login():
        data = request.get_json(force=True)
        username = data.get("username", "")
        password = data.get("password", "")
        # Safe parameter here; the SQL injection lives in the orders search below.
        row = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            return jsonify({"error": "Invalid username or password"}), 401
        token = jwt.encode(
            {
                "user_id": row["id"],
                "username": row["username"],
                "role": row["role"],
                "exp": 4102444800,  # Year 2100: effectively never expires.
            },
            JWT_SECRET,
            algorithm="HS256",
        )
        return jsonify({"token": token})

    @app.get("/orders")
    def list_orders():
        user = current_user()
        if not user:
            return jsonify({"error": "Unauthorized"}), 401
        search = request.args.get("search", "")
        sql = (
            "SELECT id, owner_id, item, note FROM orders "
            "WHERE owner_id = %d AND item LIKE '%%%s%%'" % (user["user_id"], search)
        )  # VULN-01 | CWE-89 | OWASP A03:2021 | SQL injection via string interpolation in search
        rows = get_db().execute(sql).fetchall()
        return jsonify({"orders": [dict(row) for row in rows]})

    @app.post("/orders")
    def create_order():
        user = current_user()
        if not user:
            return jsonify({"error": "Unauthorized"}), 401
        data = request.get_json(force=True)
        db = get_db()
        cursor = db.execute(
            "INSERT INTO orders (owner_id, item, note) VALUES (?, ?, ?)",
            (user["user_id"], data.get("item", ""), data.get("note", "")),
        )
        db.commit()
        return jsonify({"id": cursor.lastrowid}), 201

    @app.get("/orders/<int:order_id>")
    def get_order(order_id):
        user = current_user()
        if not user:
            return jsonify({"error": "Unauthorized"}), 401
        row = get_db().execute(
            "SELECT * FROM orders WHERE id = ?", (order_id,)
        ).fetchone()  # VULN-03 | CWE-639 | OWASP A01:2021 | IDOR: no ownership check on order id
        if not row:
            return jsonify({"error": "Not found"}), 404
        return jsonify(dict(row))

    @app.get("/orders/<int:order_id>/html")
    def get_order_html(order_id):
        user = current_user()
        if not user:
            return jsonify({"error": "Unauthorized"}), 401
        row = get_db().execute(
            "SELECT * FROM orders WHERE id = ? AND owner_id = ?",
            (order_id, user["user_id"]),
        ).fetchone()
        if not row:
            return jsonify({"error": "Not found"}), 404
        html = "<h1>Order %s</h1><p>Note: %s</p>" % (order_id, row["note"])
        return html  # VULN-02 | CWE-79 | OWASP A03:2021 | Stored XSS: unescaped order note rendered as HTML

    @app.get("/profile")
    def profile():
        user = current_user()
        if not user:
            return jsonify({"error": "Unauthorized"}), 401
        row = get_db().execute(
            "SELECT id, username, role FROM users WHERE id = ?", (user["user_id"],)
        ).fetchone()
        return jsonify(dict(row))

    @app.get("/admin/audit")
    def admin_audit():
        if not current_user():
            return jsonify({"error": "Unauthorized"}), 401
        return jsonify({"audit": "all orders", "count": get_db().execute("SELECT COUNT(*) FROM orders").fetchone()[0]})

    @app.post("/upload")
    def upload():
        file = request.files.get("file")
        if not file:
            return jsonify({"error": "Missing file"}), 400
        file.save(upload_path(file.filename))
        return jsonify({"saved": file.filename}), 201

    @app.get("/download")
    def download():
        name = request.args.get("name", "")
        path = upload_path(name)
        if not os.path.isfile(path):
            return jsonify({"error": "Not found"}), 404
        return send_file(path)

    @app.post("/fetch")
    def fetch_url():
        url = request.get_json(force=True).get("url", "")
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return jsonify({"error": "Invalid URL"}), 400
        response = requests.get(url, timeout=3)  # VULN-05 | CWE-918 | OWASP A10:2021 | SSRF: arbitrary URL fetched from user input
        return jsonify({"status": response.status_code, "body": response.text[:500]})

    @app.post("/deserialize")
    def deserialize():
        blob = request.get_json(force=True).get("blob", "")
        obj = pickle.loads(base64.b64decode(blob))  # VULN-06 | CWE-502 | OWASP A08:2021 | Insecure deserialization of pickle from user input
        return jsonify({"loaded": str(obj)})

    @app.get("/debug/config")
    def debug_config():
        return jsonify({"api_key": API_KEY, "jwt_secret": JWT_SECRET, "debug": True})

    @app.get("/crash")
    def crash():
        raise RuntimeError("Database password is supersecret123")  # VULN-10 | CWE-209 | OWASP A05:2021 | Verbose error messages leak internal details

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=5000)
