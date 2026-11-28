import os
import secrets

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

from . import auth, lab, vault
from .db import close_db, init_db

ROOT = os.path.join(os.path.dirname(__file__), "..")
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


def _secret():
    env = os.environ.get("SERVER_SECRET")
    if env:
        return env.encode()
    path = os.path.join(ROOT, "data", "server.secret")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(secrets.token_bytes(32))
    return open(path, "rb").read()


def create_app():
    app = Flask(__name__, static_folder=os.path.join(ROOT, "static"), static_url_path="/static")
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    app.config.update(SERVER_SECRET=_secret(), DEFAULT_ITERS=600_000, MAX_CONTENT_LENGTH=2 * 1024 * 1024)
    init_db()
    app.teardown_appcontext(close_db)
    for m in (auth, vault, lab):
        app.register_blueprint(m.bp)

    @app.before_request
    def csrf_guard():
        # SameSite=Strict cookie plus a mandatory custom header on every state-changing call.
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("X-Requested-With") != "sse-journal":
            return jsonify({"error": "missing CSRF header"}), 403

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok"})

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    return app
