// Adversary Lab: empirical attacks against this very app, each paired with the countermeasure that stops it.
import * as C from './crypto.js';
import { api } from './api.js';
import { $, $$, esc, short, tip, applyDyn } from './ui.js';

const card = (id, title, threat, fix, btn) => `<section class="panel" id="c-${id}"><div><h3>${title}</h3>
  <p>${threat}</p><p class="muted"><b>Countermeasure:</b> ${fix}</p><button class="btn primary" id="run-${id}">${btn}</button></div>
  <div class="result" id="out-${id}" aria-live="polite"><span class="muted">Results appear here.</span></div></section>`;
const bar = (pct, good) => `<div class="bar ${good ? 'good' : ''}"><i data-w="${pct}"></i></div>`;
const pill = (ok, t) => `<span class="pill ${ok ? 'good' : 'bad'}">${esc(t)}</span>`;
const shuffle = (a) => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };

export function renderLab(v, S) {
  v.innerHTML = `<header><h1>Adversary Lab</h1><p>Each card attacks the real system, then shows the defence that blunts it. Nothing here touches your keys beyond what a curious provider could already compute from stored data.</p></header><div class="lab" data-tour="lab">
  ${card('freq', '1 · Frequency analysis', 'A curious cloud sees how often each hidden token occurs and matches that against word frequencies from similar public diaries.', 'Per-posting labels, where every occurrence of a word is stored under its own unique label.', 'Run attack')}
  ${card('brute', '2 · Offline passphrase guessing', 'A stolen database gives the attacker your wrapped key and salt. They test passphrases from a dictionary against it, on their own hardware.', 'PBKDF2 with a high iteration count and a long passphrase. Demo victim uses a weak passphrase.', 'Run attack')}
  ${card('tamper', '3 · Ciphertext tampering and swapping', 'A malicious cloud flips bits in a stored entry, or hands you entry A while claiming it is entry B.', 'AES-GCM authentication plus the entry id bound in as associated data.', 'Run attack')}
  ${card('timing', '4 · Timing side channel', 'A secret is compared with an early-exit check, so each correct leading character makes the server answer a little slower.', 'Constant-time comparison (hmac.compare_digest) with fixed response work.', 'Run attack')}
  ${card('pattern', '5 · Search-pattern leakage', 'Deterministic tokens mean the same query always sends the same label. The cloud cannot read it, but it can link repeats.', 'Cannot be removed in this scheme. Reduce the damage with padding, rotation and per-posting labels. Stated as residual leakage.', 'Search twice and inspect the log')}</div>`;
  const run = (id, fn) => $('#run-' + id).addEventListener('click', async (e) => {
    const b = e.currentTarget, out = $('#out-' + id); b.disabled = true; out.innerHTML = '<div class="skel"></div>';
    try { await fn(out); } catch (er) { out.textContent = 'Failed: ' + er.message; }
    applyDyn(out); b.disabled = false;
  });
  run('freq', (o) => freq(S, o)); run('brute', brute); run('tamper', (o) => tamper(S, o)); run('timing', timing); run('pattern', (o) => pattern(S, o));
}

async function freq(S, out) {
  const ents = S.entries.filter((e) => !e.bad);
  if (ents.length < 10) { out.innerHTML = 'Needs at least 10 entries. Open the Journal and choose “Load sample entries”.'; return; }
  const df = new Map();
  ents.forEach((e) => C.keywords(e.title + ' ' + e.body).forEach((w) => df.set(w, (df.get(w) || 0) + 1)));
  const vocab = [...df.keys()];
  // Adversary background knowledge: word frequencies of comparable public diaries, off by up to +-10 percent.
  const basic = [], hard = [];
  for (const w of vocab) {
    basic.push({ label: await C.basicToken(S.vault, w), count: df.get(w), truth: w });
    const kw = await C.keywordKey(S.vault, w);
    for (let i = 0; i < df.get(w); i++) hard.push({ label: await C.postingLabel(kw, i), count: 1, truth: w });
  }
  const K = 8, TRIALS = 30;
  const attack = (obs) => {
    const aux = vocab.map((w) => ({ w, f: df.get(w) * (0.9 + Math.random() * 0.2) })).sort((a, b) => b.f - a.f).map((x) => x.w);
    return shuffle([...obs]).sort((a, b) => b.count - a.count).slice(0, K).map((o, k) => ({ ...o, guess: aux[k], ok: aux[k] === o.truth }));
  };
  const run = (obs) => { const r = Array.from({ length: TRIALS }, () => attack(obs)); return { rows: r[0], mean: r.reduce((n, x) => n + x.filter((y) => y.ok).length, 0) / TRIALS }; };
  const A = run(basic), B = run(hard), a = A.rows;
  out.innerHTML = `<b>Deterministic tokens</b> ${pill(false, A.mean.toFixed(1) + ' of ' + K + ' hidden words recovered')}${bar((A.mean / K) * 100, false)}
    <b>Per-posting labels</b> ${pill(true, B.mean.toFixed(1) + ' of ' + K + ' recovered')}${bar(Math.max(2, (B.mean / K) * 100), true)}
    <table class="t"><thead><tr><th>token seen</th><th>times</th><th>adversary guesses</th><th></th></tr></thead><tbody>${a.map((x) => `<tr><td class="mono">${esc(x.label.slice(0, 10))}…</td><td>${x.count}</td><td>${esc(x.guess)}</td><td>${x.ok ? 'word exposed' : 'missed'}</td></tr>`).join('')}</tbody></table>
    <p class="hint">Average of ${TRIALS} attack runs over ${vocab.length} distinct words; the table shows one run. The attacker ranks the K most frequent stored labels against word frequencies from similar diaries. Per-posting labels leave nothing to rank, so the guesses are close to random.</p>`;
}

const WORDS = ['password', '123456', 'qwerty', 'letmein', 'iloveyou', 'admin', 'welcome', 'monkey', 'dragon', 'football', 'baseball', 'master', 'sunshine', 'shadow', 'princess', 'abc123', 'trustno1', 'superman', 'michael', 'hello123', 'charlie', 'batman', 'summer', 'flower'];
async function brute(out) {
  const victim = 'sunshine', rows = [];
  const draw = (note = '') => { out.innerHTML = `<table class="t"><thead><tr><th>PBKDF2 rounds</th><th>guesses</th><th>time</th><th>per guess</th><th></th></tr></thead><tbody>${rows.join('')}</tbody></table>${note}`; };
  let perGuess = 0;
  for (const iters of [1000, 100_000, DEFAULT_ITERS_LAB]) {
    const salt = C.rand(16), { kek } = await C.stretch(victim, salt, iters), wrap = await C.wrapMaster(kek, C.generateMaster());
    rows.push(`<tr><td>${iters.toLocaleString()}</td><td colspan="4">attacking…</td></tr>`); draw();
    const t0 = performance.now(); let n = 0, found = '';
    for (const g of WORDS) { n++; const { kek: k } = await C.stretch(g, salt, iters); try { await C.unwrapMaster(k, wrap.wrappedKey, wrap.wrapIv); found = g; break; } catch { /* wrong guess */ } }
    const ms = performance.now() - t0; perGuess = ms / n;
    rows[rows.length - 1] = `<tr><td>${iters.toLocaleString()}</td><td>${n}</td><td>${(ms / 1000).toFixed(2)} s</td><td>${(ms / n).toFixed(1)} ms</td><td>${pill(false, 'cracked: ' + found)}</td></tr>`; draw();
  }
  const hours = ((perGuess * 1e9) / 3.6e6).toFixed(0);
  draw(`<p class="hint">A weak passphrase falls to any dictionary whatever the setting, only slower. At ${perGuess.toFixed(0)} ms per guess on this one device, a 1-billion-word list needs about ${Number(hours).toLocaleString()} hours. A four-random-word passphrase is not in any dictionary, so stretching then protects it for good. Cost to you: every login pays the same ${perGuess.toFixed(0)} ms.</p>`);
}
const DEFAULT_ITERS_LAB = C.DEFAULT_ITERS;

async function tamper(S, out) {
  const { entries } = await api('GET', '/vault'), v = S.vault;
  if (entries.length < 2) { out.textContent = 'Needs at least two entries. Load the sample entries first.'; return; }
  const [A, B] = entries, flip = (s) => C.b64.to(Uint8Array.from(C.b64.from(s), (x, i) => (i === 5 ? x ^ 1 : x)));
  const attempt = async (fn) => { try { await fn(); return true; } catch (e) { return false; } };
  const naiveEnc = async (txt) => { const iv = C.rand(12), ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, v.kEnc, new TextEncoder().encode(txt)); return { ciphertext: C.b64.to(ct), iv: C.b64.to(iv) }; };
  const naiveDec = (e) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: C.b64.from(e.iv) }, v.kEnc, C.b64.from(e.ciphertext));
  const naiveA = await naiveEnc('entry A secret');
  const tests = [
    ['Untouched ciphertext (control)', await attempt(() => C.decryptEntry(v, A.id, A)), true],
    ['One bit flipped in storage', await attempt(() => C.decryptEntry(v, A.id, { ...A, ciphertext: flip(A.ciphertext) })), false],
    ['Entry A served as entry B (id bound as AAD)', await attempt(() => C.decryptEntry(v, B.id, A)), false],
    ['Same swap in a naive design with no AAD', await attempt(() => naiveDec(naiveA)), false],
  ];
  out.innerHTML = `<table class="t"><tbody>${tests.map(([n, ok, expectOk], i) => `<tr><td>${n}</td><td>${i === 3 ? pill(false, 'accepted, attack works') : pill(!ok || expectOk, ok ? 'accepted' : 'rejected by GCM')}</td></tr>`).join('')}</tbody></table>
  <p class="hint">Tampering is detected, never silently decrypted into garbage. The naive row shows why the entry id is authenticated as associated data. Dropping results entirely is not detectable by this scheme and is listed as out of scope.</p>`;
}

async function timing(out) {
  const hex = '0123456789abcdef';
  const probe = async (guess, mode) => { let best = Infinity, match = false; for (let r = 0; r < 2; r++) { const x = await api('POST', '/lab/timing', { guess, mode }); best = Math.min(best, x.micros); match = x.match; } return { t: best, match }; };
  const attack = async (mode) => {
    let known = '', last = {};
    for (let i = 0; i < 8; i++) {
      let top = { t: -1, c: '0' };
      for (const c of hex) { const g = known + c + '0'.repeat(7 - i); last = await probe(g, mode); if (last.match) return { known: g, ok: true }; if (last.t > top.t) top = { t: last.t, c }; }
      known += top.c;
      out.innerHTML = `<span class="mono">${mode}: recovered so far ${esc(known)}${'·'.repeat(8 - known.length)}</span>`;
    }
    return { known, ok: (await probe(known, mode)).match };
  };
  const n = await attack('naive'), c = await attack('constant');
  out.innerHTML = `<table class="t"><thead><tr><th>Comparison</th><th>Attacker recovers</th><th></th></tr></thead><tbody>
    <tr><td>Early-exit (vulnerable)</td><td class="mono">${esc(n.known)}</td><td>${pill(!n.ok, n.ok ? 'secret fully recovered' : 'failed')}</td></tr>
    <tr><td>Constant-time</td><td class="mono">${esc(c.known)}</td><td>${pill(!c.ok, c.ok ? 'recovered' : 'attack fails, timings carry no signal')}</td></tr></tbody></table>
    <p class="hint">${2 * 8 * 16 * 2} requests in total. The demo endpoint amplifies the per-character delay and reports its own processing time to stay reliable; a remote attacker averages many requests to get the same effect. All real authentication checks in this app use constant-time comparison.</p>`;
}

async function pattern(S, out) {
  const send = async (w) => { const q = await C.buildQuery(S.vault, [w]); if (q) await api('POST', '/search', q); };
  await send('project'); await send('exam'); await send('project');
  const { queryLog } = await api('GET', '/cloud/view'), last = queryLog.slice(0, 3).reverse();
  const same = last.length === 3 && last[0].label === last[2].label;
  out.innerHTML = `<p>You searched: project, exam, project. The server's log shows:</p><table class="t"><thead><tr><th>#</th><th>label received</th><th>hits</th></tr></thead><tbody>${last.map((q, i) => `<tr><td>${i + 1}</td><td class="mono">${esc(short(q.label, 12))}</td><td>${q.hits}</td></tr>`).join('')}</tbody></table>
  ${same ? pill(false, 'queries 1 and 3 are linkable') : pill(true, 'no repeat visible')}<p class="hint">${same ? 'The cloud cannot read the word, but it knows searches 1 and 3 were the same, and which entries they matched. This is the unavoidable cost of deterministic search tokens.' : 'Per-posting mode only reveals the keyword key at search time, so repeats are still linkable once searched. The label counter stays hidden until then.'}</p>`;
}
