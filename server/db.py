"""SQLite persistence for the mock public cloud.

Everything the "cloud" stores about journal content is opaque: AES-GCM
ciphertext blobs and index labels (HMAC outputs). There is no plaintext column.
"""
import os
import sqlite3
from flask import g

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "..", "data", "journal.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  kdf_salt TEXT NOT NULL,          -- public PBKDF2 salt (client-side stretching)
  kdf_iters INTEGER NOT NULL,
  auth_salt BLOB NOT NULL,         -- server-side scrypt salt
  auth_hash BLOB NOT NULL,         -- scrypt(authKey); authKey is derived client-side, never the passphrase
  wrapped_key TEXT NOT NULL,       -- master key wrapped (AES-GCM) under a passphrase-derived KEK
  wrap_iv TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'basic',
  state_blob TEXT, state_iv TEXT,  -- encrypted per-keyword counters (hardened mode)
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  sid_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS entries(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
  ciphertext TEXT NOT NULL, iv TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_entries_user ON entries(user_id);
CREATE TABLE IF NOT EXISTS idx(
  user_id INTEGER NOT NULL, label TEXT NOT NULL, entry_id TEXT NOT NULL,
  PRIMARY KEY(user_id, label, entry_id)
);
CREATE INDEX IF NOT EXISTS ix_idx_entry ON idx(entry_id);
CREATE TABLE IF NOT EXISTS qlog(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, ts INTEGER NOT NULL,
  mode TEXT NOT NULL, label TEXT NOT NULL, hits INTEGER NOT NULL
);
"""


def get_db():
    if "db" not in g:
        os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    con.commit()
    con.close()
