# Cipherleaf: a searchable encrypted journal

CS-3002 Information Security semester project. **Topic:** Searchable Encryption, symmetric SSE with deterministic keyword token hashing.

Diary entries are encrypted in the browser and stored on a mock public cloud. The user searches for words such as "project" by sending the cloud a keyed token. The cloud matches tokens against an encrypted index and never learns the word, the entry text, or any key.

## Run locally

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 wsgi.py            # http://localhost:5000  (Web Crypto needs localhost or HTTPS)
PORT=5055 python3 wsgi.py & node tests/e2e.mjs   # protocol test (BASE=http://127.0.0.1:5055)
```

Environment variables: `PORT`, `DB_PATH` (SQLite file, default `data/journal.db`), `SERVER_SECRET` (set in production, used for decoy salts).

## Deploy (Render / Railway)

Build: `pip install -r requirements.txt`. Start: `gunicorn wsgi:app --workers 1 --threads 4 --bind 0.0.0.0:$PORT` (the `Procfile` has this). Keep **one worker**: login rate limits and the timing-lab secret are held in process memory. Persist `DB_PATH` on a disk volume, otherwise accounts reset on redeploy. HTTPS is provided by the platform; session cookies become `Secure` automatically via `ProxyFix`.

## Architecture

| Component | File | Trust |
|---|---|---|
| Crypto core (PBKDF2, HKDF, AES-GCM, HMAC via Web Crypto) | `static/js/crypto.js` | Trusted, browser |
| UI, guided tour, views | `static/js/app.js`, `tour.js`, `ui.js` | Trusted, browser |
| Adversary Lab (attacks + countermeasures) | `static/js/lab.js`, `server/lab.py` | Simulation |
| Accounts and sessions | `server/auth.py` | Untrusted for content |
| Encrypted vault and index (the mock cloud) | `server/vault.py`, `server/db.py` | Honest-but-curious |

### Key lifecycle
1. **Generate:** 256-bit master key from `crypto.getRandomValues`.
2. **Derive:** HKDF-SHA256 with separate labels gives `k_enc` (entries), `k_tok` (keyword tokens), `k_state` (counter state).
3. **Wrap:** passphrase goes through PBKDF2-HMAC-SHA256 (100k to 1.2M rounds, user selectable), then HKDF yields a login value (`authKey`) and a key-encryption key. The master key is wrapped with AES-GCM.
4. **Store:** only the wrapped blob, salt and iteration count reach the server. Server stores `scrypt(authKey)` as login verifier.
5. **Rotate / revoke:** "Rotate master key" re-encrypts everything and rebuilds the index in one transaction, so old keys and tokens stop matching. Changing the passphrase re-wraps the key and signs out other sessions. Locking the vault drops keys from memory.

### Search schemes
- **Deterministic (assigned algorithm):** `T(w) = HMAC-SHA256(k_tok, "tok|" + w)`. Index rows are `(T(w), entry_id)`. Optional padding adds random labels up to a multiple of 8.
- **Per-posting (hardened):** `K_w = HMAC(k_tok, "kw|" + w)`, the i-th posting is stored under `HMAC(K_w, i)`. Stored labels are all distinct, so there is no frequency to analyze. The client keeps encrypted per-word counters.

### Threat model
Adversary: honest-but-curious cloud, passive network observer, database thief. Guarantees: entry confidentiality and integrity (AES-256-GCM, entry id as AAD), keyword and query confidentiality, no passphrase or key at the server. Known leakage: search pattern, access pattern, entry sizes, and word frequency in deterministic mode. Out of scope: compromised browser, malicious client code, a server that silently drops results.

## REST API (all under `/api`, JSON, state changing calls need header `X-Requested-With: sse-journal`)

| Method | Path | Purpose |
|---|---|---|
| GET | `/auth/salt?username=` | KDF salt (decoy for unknown users) |
| POST | `/auth/register`, `/auth/login`, `/auth/logout` | Account and session |
| GET | `/auth/me` | Wrapped key, KDF params, mode, encrypted counter state |
| POST | `/auth/change-passphrase` | Re-wrap master key, revoke other sessions |
| GET | `/vault` | All ciphertexts |
| PUT / DELETE | `/entries/<id>` | Store entry + index labels / delete |
| POST | `/search` | Basic: tokens. Hardened: `{key, count}` terms. AND across terms |
| POST | `/vault/replace` | Atomic re-encryption (rotation, mode switch, padding) |
| GET | `/cloud/view` | Everything the cloud stores for the user (X-ray) |
| POST | `/lab/timing` | Deliberately vulnerable timing target |

## Security controls implemented
Zero-knowledge style login, scrypt verifier, constant-time comparison, rate limiting on login and register, decoy salts against user enumeration, hashed session ids, idle and absolute session expiry, `HttpOnly` + `SameSite=Strict` cookies, CSRF header, strict CSP (no inline script or style), `no-store` on API responses, input validation on every endpoint, parameterized SQL.

## Tests
- `tests/e2e.mjs`: register, encrypted CRUD, basic and hardened search, AND queries, plaintext absence in cloud view, tamper and swap rejection, rotation, CSRF and auth checks.
- Adversary Lab in the UI runs the five attack demonstrations.

## Design
Built with the tastemaker skill. Style lock and decisions: `.tastemaker/`. Fonts (EB Garamond, Inter, DM Mono) and GSAP are vendored under `static/vendor`, so the app works offline.
