"""The mock public cloud: stores ciphertext + an encrypted searchable index.

Threat model: honest-but-curious. This code follows the protocol, but everything
it can observe (rows, labels, query log) is what the Adversary Lab inspects.
It never receives the passphrase, master key, plaintext, or search keywords.
"""
import base64
import hashlib
import hmac
import re
import struct
import time

from flask import Blueprint, g, jsonify, request

from .auth import b64d, err, login_required
from .db import get_db

bp = Blueprint("vault", __name__, url_prefix="/api")
ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MAX_CT, MAX_LABELS, MAX_COUNT = 512_000, 600, 5000


def _entry(r):
    return {"id": r["id"], "ciphertext": r["ciphertext"], "iv": r["iv"], "createdAt": r["created_at"]}


def _valid_labels(labels):
    if not isinstance(labels, list) or len(labels) > MAX_LABELS:
        raise ValueError("labels")
    for l in labels:
        b64d(l, 32)
    return list(dict.fromkeys(labels))


def _valid_entry(e):
    if not ID_RE.match(str(e.get("id", ""))) or len(str(e["ciphertext"])) > MAX_CT:
        raise ValueError("entry")
    b64d(e["iv"], 12)
    return e


def _save_state(db, uid, st):
    if st:
        if len(str(st["blob"])) > MAX_CT:
            raise ValueError("state")
        b64d(st["iv"], 12)
        db.execute("UPDATE users SET state_blob=?,state_iv=? WHERE id=?", (st["blob"], st["iv"], uid))


def _put(db, uid, e, labels, now):
    old = db.execute("SELECT created_at FROM entries WHERE id=? AND user_id=?", (e["id"], uid)).fetchone()
    if db.execute("SELECT 1 FROM entries WHERE id=? AND user_id!=?", (e["id"], uid)).fetchone():
        raise ValueError("id taken")
    db.execute("INSERT OR REPLACE INTO entries VALUES(?,?,?,?,?,?)",
               (e["id"], uid, e["ciphertext"], e["iv"], old["created_at"] if old else now, now))
    db.execute("DELETE FROM idx WHERE user_id=? AND entry_id=?", (uid, e["id"]))
    db.executemany("INSERT OR IGNORE INTO idx VALUES(?,?,?)", [(uid, l, e["id"]) for l in labels])


@bp.get("/vault")
@login_required
def list_entries():
    rows = get_db().execute("SELECT * FROM entries WHERE user_id=? ORDER BY created_at DESC", (g.user_id,)).fetchall()
    return jsonify({"entries": [_entry(r) for r in rows]})


@bp.put("/entries/<eid>")
@login_required
def put_entry(eid):
    d = request.get_json(silent=True) or {}
    db = get_db()
    try:
        e = _valid_entry({"id": eid, "ciphertext": d["ciphertext"], "iv": d["iv"]})
        labels = _valid_labels(d["labels"])
        _put(db, g.user_id, e, labels, int(time.time()))
        _save_state(db, g.user_id, d.get("state"))
        db.commit()
    except (KeyError, ValueError, TypeError) as ex:
        db.rollback()
        return err(f"rejected: {ex}")
    return jsonify({"ok": True})


@bp.delete("/entries/<eid>")
@login_required
def del_entry(eid):
    d = request.get_json(silent=True) or {}
    db = get_db()
    db.execute("DELETE FROM idx WHERE user_id=? AND entry_id=?", (g.user_id, eid))
    db.execute("DELETE FROM entries WHERE user_id=? AND id=?", (g.user_id, eid))
    try:
        _save_state(db, g.user_id, d.get("state"))
    except (KeyError, ValueError, TypeError):
        pass
    db.commit()
    return jsonify({"ok": True})


@bp.post("/search")
@login_required
def search():
    """Basic mode: client sends deterministic tokens T = HMAC(k, w).
    Hardened mode: client sends (K_w, count); the server derives labels HMAC(K_w, i)."""
    d, db, uid = request.get_json(silent=True) or {}, get_db(), g.user_id
    mode, sets, logged = d.get("mode"), [], []
    try:
        if mode == "basic":
            terms = d["tokens"][:5]
            for t in terms:
                b64d(t, 32)
                rows = db.execute("SELECT entry_id FROM idx WHERE user_id=? AND label=?", (uid, t)).fetchall()
                sets.append({r[0] for r in rows}); logged.append(t)
        elif mode == "hardened":
            for t in d["terms"][:5]:
                key, n = b64d(t["key"], 32), int(t["count"])
                if not 0 <= n <= MAX_COUNT:
                    raise ValueError("count")
                labels = [base64.urlsafe_b64encode(hmac.new(key, struct.pack(">I", i), hashlib.sha256).digest()).decode().rstrip("=")
                          for i in range(n)]
                found = set()
                for i in range(0, len(labels), 500):
                    chunk = labels[i:i + 500]
                    q = "SELECT entry_id FROM idx WHERE user_id=? AND label IN (%s)" % ",".join("?" * len(chunk))
                    found |= {r[0] for r in db.execute(q, (uid, *chunk))}
                sets.append(found); logged.append(t["key"])
        else:
            return err("unknown mode")
    except (KeyError, ValueError, TypeError):
        return err("malformed search request")
    ids = set.intersection(*sets) if sets else set()
    now = int(time.time())
    for lab, s in zip(logged, sets):  # what a curious server can record: repeated labels = repeated queries
        db.execute("INSERT INTO qlog(user_id,ts,mode,label,hits) VALUES(?,?,?,?,?)", (uid, now, mode, lab, len(s)))
    db.commit()
    rows = [r for r in db.execute("SELECT * FROM entries WHERE user_id=? ORDER BY created_at DESC", (uid,)) if r["id"] in ids]
    return jsonify({"entries": [_entry(r) for r in rows]})


@bp.post("/vault/replace")
@login_required
def replace_vault():
    """Atomic re-encryption: key rotation, switching index mode, or re-padding."""
    d, db, uid = request.get_json(silent=True) or {}, get_db(), g.user_id
    try:
        if d["mode"] not in ("basic", "hardened") or len(d["entries"]) > 2000 or len(str(d["wrappedKey"])) > 200:
            raise ValueError("params")
        b64d(d["wrapIv"], 12)
        items = [(_valid_entry(e), _valid_labels(e["labels"])) for e in d["entries"]]
        now = int(time.time())
        db.execute("DELETE FROM idx WHERE user_id=?", (uid,))
        db.execute("DELETE FROM entries WHERE user_id=?", (uid,))
        db.execute("DELETE FROM qlog WHERE user_id=?", (uid,))
        for e, labels in items:
            _put(db, uid, e, labels, int(e.get("createdAt") or now))
        db.execute("UPDATE users SET wrapped_key=?,wrap_iv=?,mode=?,state_blob=NULL,state_iv=NULL WHERE id=?",
                   (d["wrappedKey"], d["wrapIv"], d["mode"], uid))
        _save_state(db, uid, d.get("state"))
        db.commit()
    except (KeyError, ValueError, TypeError) as ex:
        db.rollback()
        return err(f"rejected: {ex}")
    return jsonify({"ok": True})


@bp.get("/cloud/view")
@login_required
def cloud_view():
    """Everything the storage provider can see about this user. No plaintext exists here."""
    db, uid = get_db(), g.user_id
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    ents = db.execute("SELECT * FROM entries WHERE user_id=? ORDER BY created_at DESC", (uid,)).fetchall()
    idx = db.execute("SELECT label, entry_id FROM idx WHERE user_id=?", (uid,)).fetchall()
    q = db.execute("SELECT ts, mode, label, hits FROM qlog WHERE user_id=? ORDER BY id DESC LIMIT 40", (uid,)).fetchall()
    return jsonify({
        "user": {"username": u["username"], "mode": u["mode"], "kdfIters": u["kdf_iters"],
                 "wrappedKey": u["wrapped_key"], "authHashPrefix": u["auth_hash"].hex()[:16] + "…"},
        "entries": [_entry(r) for r in ents],
        "index": [{"label": r["label"], "entryId": r["entry_id"]} for r in idx],
        "queryLog": [dict(r) for r in q],
    })
