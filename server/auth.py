"""Accounts and session management.

Zero-knowledge-style login: the browser stretches the passphrase with PBKDF2 and
sends only a derived `authKey`. The server stores scrypt(authKey). The key that
protects the journal (the KEK) is derived from the same stretch with a different
HKDF label, so the server can never compute it.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from collections import defaultdict, deque
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request

from .db import get_db

bp = Blueprint("auth", __name__, url_prefix="/api/auth")

IDLE_TTL, ABS_TTL = 2 * 3600, 12 * 3600
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")
_attempts = defaultdict(deque)


def b64d(s, n=None):
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        raise ValueError("bad base64")
    if n is not None and len(raw) != n:
        raise ValueError("bad length")
    return raw


def err(msg, code=400):
    return jsonify({"error": msg}), code


def rate_limited(key, limit, window=60):
    now, q = time.time(), _attempts[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


def scrypt(auth_key: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(auth_key, salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


def fake_salt(username: str) -> str:
    """Deterministic decoy salt so /salt does not reveal which usernames exist."""
    mac = hmac.new(current_app.config["SERVER_SECRET"], b"salt|" + username.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac[:16]).decode().rstrip("=")


def start_session(user_id):
    sid = secrets.token_urlsafe(32)
    now = int(time.time())
    db = get_db()
    db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (hashlib.sha256(sid.encode()).hexdigest(), user_id, now, now))
    db.commit()
    resp = jsonify({"ok": True})
    resp.set_cookie("sid", sid, httponly=True, samesite="Strict", secure=request.is_secure, max_age=ABS_TTL, path="/")
    return resp


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        sid = request.cookies.get("sid", "")
        h = hashlib.sha256(sid.encode()).hexdigest()
        db, now = get_db(), int(time.time())
        row = db.execute("SELECT * FROM sessions WHERE sid_hash=?", (h,)).fetchone()
        if not row or now - row["last_seen"] > IDLE_TTL or now - row["created"] > ABS_TTL:
            if row:
                db.execute("DELETE FROM sessions WHERE sid_hash=?", (h,))
                db.commit()
            return err("not authenticated", 401)
        db.execute("UPDATE sessions SET last_seen=? WHERE sid_hash=?", (now, h))
        db.commit()
        g.user_id, g.sid_hash = row["user_id"], h
        return fn(*a, **kw)
    return wrapper


@bp.get("/salt")
def salt():
    u = (request.args.get("username") or "").lower()
    row = get_db().execute("SELECT kdf_salt, kdf_iters FROM users WHERE username=?", (u,)).fetchone()
    if row:
        return jsonify({"kdfSalt": row["kdf_salt"], "kdfIters": row["kdf_iters"]})
    return jsonify({"kdfSalt": fake_salt(u), "kdfIters": current_app.config["DEFAULT_ITERS"]})


@bp.post("/register")
def register():
    if rate_limited(("reg", request.remote_addr), 10):
        return err("too many requests", 429)
    d = request.get_json(silent=True) or {}
    u = str(d.get("username", "")).lower()
    try:
        if not USERNAME_RE.match(u):
            return err("username must be 3-32 chars: a-z, 0-9, _")
        auth_key = b64d(d["authKey"], 32)
        b64d(d["kdfSalt"], 16)
        iters = int(d["kdfIters"])
        if not 100_000 <= iters <= 5_000_000:
            return err("kdfIters out of range")
        wrapped, wiv = str(d["wrappedKey"]), str(d["wrapIv"])
        if len(wrapped) > 200 or len(wiv) > 32:
            return err("bad key blob")
    except (KeyError, ValueError, TypeError):
        return err("malformed request")
    salt_ = os.urandom(16)
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO users(username,kdf_salt,kdf_iters,auth_salt,auth_hash,wrapped_key,wrap_iv,created_at) VALUES(?,?,?,?,?,?,?,?)",
            (u, d["kdfSalt"], iters, salt_, scrypt(auth_key, salt_), wrapped, wiv, int(time.time())))
        db.commit()
    except Exception:
        return err("username unavailable", 409)
    return start_session(cur.lastrowid)


@bp.post("/login")
def login():
    d = request.get_json(silent=True) or {}
    u = str(d.get("username", "")).lower()
    if rate_limited(("login", request.remote_addr, u), 8):
        return err("too many attempts, wait a minute", 429)
    try:
        auth_key = b64d(d["authKey"], 32)
    except (KeyError, ValueError):
        return err("malformed request")
    row = get_db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
    # Always run scrypt and a constant-time compare so unknown users cost the same.
    salt_ = row["auth_salt"] if row else b"\0" * 16
    ok = hmac.compare_digest(scrypt(auth_key, salt_), row["auth_hash"] if row else b"\0" * 32)
    if not (row and ok):
        return err("invalid username or passphrase", 401)
    resp = start_session(row["id"])
    return resp


@bp.post("/logout")
@login_required
def logout():
    db = get_db()
    db.execute("DELETE FROM sessions WHERE sid_hash=?", (g.sid_hash,))
    db.commit()
    resp = jsonify({"ok": True})
    resp.delete_cookie("sid", path="/")
    return resp


@bp.get("/me")
@login_required
def me():
    r = get_db().execute("SELECT * FROM users WHERE id=?", (g.user_id,)).fetchone()
    return jsonify({
        "username": r["username"], "kdfSalt": r["kdf_salt"], "kdfIters": r["kdf_iters"],
        "wrappedKey": r["wrapped_key"], "wrapIv": r["wrap_iv"], "mode": r["mode"],
        "state": {"blob": r["state_blob"], "iv": r["state_iv"]} if r["state_blob"] else None,
    })


@bp.post("/change-passphrase")
@login_required
def change_passphrase():
    """Re-wrap the master key under a new passphrase. Data is not re-encrypted."""
    d = request.get_json(silent=True) or {}
    db = get_db()
    r = db.execute("SELECT * FROM users WHERE id=?", (g.user_id,)).fetchone()
    try:
        old, new = b64d(d["oldAuthKey"], 32), b64d(d["newAuthKey"], 32)
        b64d(d["newKdfSalt"], 16)
        iters = int(d["kdfIters"])
        if not 100_000 <= iters <= 5_000_000 or len(str(d["wrappedKey"])) > 200:
            return err("bad parameters")
    except (KeyError, ValueError, TypeError):
        return err("malformed request")
    if not hmac.compare_digest(scrypt(old, r["auth_salt"]), r["auth_hash"]):
        return err("current passphrase is wrong", 403)
    ns = os.urandom(16)
    db.execute("UPDATE users SET kdf_salt=?,kdf_iters=?,auth_salt=?,auth_hash=?,wrapped_key=?,wrap_iv=? WHERE id=?",
               (d["newKdfSalt"], iters, ns, scrypt(new, ns), d["wrappedKey"], d["wrapIv"], g.user_id))
    # Revoke every other session after a credential change.
    db.execute("DELETE FROM sessions WHERE user_id=? AND sid_hash!=?", (g.user_id, g.sid_hash))
    db.commit()
    return jsonify({"ok": True})
