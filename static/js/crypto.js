// Client-side cryptography for the SSE journal. Only Web Crypto (peer-reviewed, native) is used:
//   PBKDF2-HMAC-SHA256 (passphrase stretching), HKDF-SHA256 (key separation),
//   AES-256-GCM (entries, key wrap, counter state), HMAC-SHA256 (keyword tokens, labels).
const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = crypto.subtle;

export const b64 = {
  to(buf) {
    const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = '';
    for (const x of u) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  },
  from(str) {
    const p = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
    return Uint8Array.from(atob(p), (c) => c.charCodeAt(0));
  },
};
export const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
export const newId = () => crypto.randomUUID();

export const DEFAULT_ITERS = 600_000;
const ZERO = new Uint8Array(32);

// ---------- passphrase -> (authKey, KEK) ----------
export async function stretch(passphrase, salt, iters) {
  const base = await subtle.importKey('raw', enc.encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iters }, base, 256);
  const hk = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const authKey = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: ZERO, info: enc.encode('sse-journal/auth') }, hk, 256));
  const kek = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: ZERO, info: enc.encode('sse-journal/kek') }, hk,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { authKey: b64.to(authKey), kek };
}

// ---------- master key lifecycle ----------
export const generateMaster = () => rand(32);

export async function wrapMaster(kek, master) {
  const iv = rand(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('master-key') }, kek, master);
  return { wrappedKey: b64.to(ct), wrapIv: b64.to(iv) };
}

export async function unwrapMaster(kek, wrappedKey, wrapIv) {
  const raw = await subtle.decrypt({ name: 'AES-GCM', iv: b64.from(wrapIv), additionalData: enc.encode('master-key') }, kek, b64.from(wrappedKey));
  return new Uint8Array(raw);
}

// Domain-separated subkeys: compromise of one label never exposes another.
export async function deriveSubkeys(master) {
  const hk = await subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  const d = (info, algo, usages) => subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: ZERO, info: enc.encode(info) }, hk, algo, false, usages);
  return {
    kEnc: await d('sse-journal/entry-enc', { name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt']),
    kState: await d('sse-journal/state-enc', { name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt']),
    kTok: await d('sse-journal/keyword-token', { name: 'HMAC', hash: 'SHA-256', length: 256 }, ['sign']),
  };
}

// ---------- entries (AES-256-GCM, AAD binds ciphertext to its id) ----------
export async function encryptJSON(key, obj, aad) {
  const iv = rand(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(JSON.stringify(obj)));
  return { ciphertext: b64.to(ct), iv: b64.to(iv) };
}
export async function decryptJSON(key, { ciphertext, iv }, aad) {
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: b64.from(iv), additionalData: enc.encode(aad) }, key, b64.from(ciphertext));
  return JSON.parse(dec.decode(pt));
}
export const encryptEntry = (v, id, data) => encryptJSON(v.kEnc, data, 'entry|' + id);
export const decryptEntry = (v, id, e) => decryptJSON(v.kEnc, e, 'entry|' + id);
export const encryptState = (v) => encryptJSON(v.kState, Object.fromEntries(v.counters), 'state').then((r) => ({ blob: r.ciphertext, iv: r.iv }));
export async function decryptState(v, st) {
  return new Map(Object.entries(await decryptJSON(v.kState, { ciphertext: st.blob, iv: st.iv }, 'state')));
}

// ---------- keyword extraction ----------
const STOP = new Set(('the and for are but not you all any can had her was one our out has have his how its may new now old see two who '
  + 'did get him let say she too use with that this from they will would there their what about which when your were been into than then them '
  + 'some just like over also more very much only even most such here after again while where because could should these those being does done').split(' '));
export const normalize = (w) => w.normalize('NFKC').toLowerCase();
export function keywords(text) {
  const out = new Set();
  for (const m of normalize(text).matchAll(/[\p{L}\p{N}]+/gu)) {
    if (m[0].length >= 3 && !STOP.has(m[0])) out.add(m[0]);
    if (out.size >= 300) break;
  }
  return [...out];
}

// ---------- searchable encryption ----------
const hmac = async (key, bytes) => new Uint8Array(await subtle.sign('HMAC', key, bytes));
const u32 = (i) => new Uint8Array([(i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]);

// Basic SSE: deterministic token T_w = HMAC(k_tok, "tok|" + w). Same word -> same token, so the
// server can run an equality lookup without learning w.
export const basicToken = async (v, w) => b64.to(await hmac(v.kTok, enc.encode('tok|' + w)));
// Hardened SSE: K_w = HMAC(k_tok, "kw|" + w); the i-th posting is stored under HMAC(K_w, i), so stored
// labels are all distinct and reveal no frequencies. The server only gets K_w at search time.
export const keywordKey = async (v, w) => hmac(v.kTok, enc.encode('kw|' + w));
export const postingLabel = async (kw, i) => b64.to(await hmac(await subtle.importKey('raw', kw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), u32(i)));

export const PAD_BUCKET = 8;
export async function buildLabels(v, words) {
  if (v.mode === 'basic') {
    const labels = await Promise.all(words.map((w) => basicToken(v, w)));
    if (v.padding) while (labels.length % PAD_BUCKET) labels.push(b64.to(rand(32))); // hide true keyword count
    return labels;
  }
  const labels = [];
  for (const w of words) {
    const i = v.counters.get(w) || 0;
    labels.push(await postingLabel(await keywordKey(v, w), i));
    v.counters.set(w, i + 1);
  }
  if (v.padding) while (labels.length % PAD_BUCKET) labels.push(b64.to(rand(32)));
  return labels;
}

// Returns the request body for /api/search, or null when a term is known to have no postings.
export async function buildQuery(v, words) {
  if (v.mode === 'basic') return { mode: 'basic', tokens: await Promise.all(words.map((w) => basicToken(v, w))) };
  const terms = [];
  for (const w of words) {
    const count = v.counters.get(w) || 0;
    if (!count) return null;
    terms.push({ key: b64.to(await keywordKey(v, w)), count });
  }
  return { mode: 'hardened', terms };
}

export async function timeStretch(iters) {
  const t = performance.now();
  await stretch('benchmark passphrase', rand(16), iters);
  return performance.now() - t;
}
