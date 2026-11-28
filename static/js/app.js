import * as C from './crypto.js';
import { api, setUnauthHandler } from './api.js';
import { $, $$, esc, short, icon, tip, toast, applyDyn, enter, fmtDate, fmtBytes, reduced } from './ui.js';
import { SAMPLES } from './samples.js';
import { renderLab } from './lab.js';
import { startTour } from './tour.js';

export const S = { me: null, vault: null, entries: [], sel: null, composing: false, editing: null, results: null, trace: null, perf: { basic: [], hardened: [] }, view: 'journal', tick: null };
const app = $('#app');
const LOGO = '<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 3c8 2 12 9 9 17-2 5-6 8-11 9 1-5 0-9-4-13 3 0 5 1 6 3 0-6-3-10-8-12 2-3 5-4 8-4z" fill="#856f34"/><path d="M14 29c0-9 3-15 9-19" stroke="#faf7ee" stroke-width="1.6" fill="none" stroke-linecap="round"/><circle cx="23" cy="10" r="2.2" fill="#237c88"/></svg>';
const VIEWS = { journal: ['Journal', 'book'], cloud: ['Cloud X-ray', 'cloud'], lab: ['Adversary Lab', 'bug'], keys: ['Keys & Modes', 'key'], how: ['How it works', 'info'] };

// ---------------------------------------------------------------- session / vault
async function openVault(kek, me) {
  const master = await C.unwrapMaster(kek, me.wrappedKey, me.wrapIv); // throws on a wrong passphrase
  const v = { ...(await C.deriveSubkeys(master)), kek, master, mode: me.mode, padding: localStorage.getItem('sse.padding') !== '0', counters: new Map(), username: me.username, iters: me.kdfIters };
  if (me.state) v.counters = await C.decryptState(v, me.state);
  S.vault = v; S.me = me;
}
async function decryptRow(e) {
  try { const d = await C.decryptEntry(S.vault, e.id, e); return { id: e.id, createdAt: e.createdAt, title: d.title, body: d.body, ct: e.ciphertext, iv: e.iv }; }
  catch { return { id: e.id, createdAt: e.createdAt, bad: true, title: 'Unreadable entry', body: 'Authentication failed. This ciphertext was modified or belongs to another key.', ct: e.ciphertext, iv: e.iv }; }
}
const sortEntries = () => S.entries.sort((a, b) => b.createdAt - a.createdAt || a.title.localeCompare(b.title));
async function loadEntries() {
  const { entries } = await api('GET', '/vault');
  S.entries = await Promise.all(entries.map(decryptRow));
  sortEntries();
}
function resetState() { Object.assign(S, { me: null, vault: null, entries: [], sel: null, composing: false, editing: null, results: null, trace: null }); }
setUnauthHandler(() => { resetState(); showAuth('login', 'Your session expired. Sign in again.'); });

export async function lockVault() { S.vault = null; S.entries = []; S.results = null; S.trace = null; showAuth('unlock'); }
async function logout() { try { await api('POST', '/auth/logout'); } catch {} resetState(); showAuth('login'); }
const strength = (p) => { const pools = [/[a-z]/, /[A-Z]/, /\d/, /[^\w\s]/].reduce((n, r, i) => n + (r.test(p) ? [26, 26, 10, 32][i] : 0), 0); return Math.min(100, ((p.length * Math.log2(pools || 1)) / 80) * 100); };

// ---------------------------------------------------------------- auth screens
function showAuth(mode = 'login', notice = '') {
  clearInterval(S.tick);
  const unlock = mode === 'unlock', reg = mode === 'register';
  app.innerHTML = `
  <div class="auth">
    <aside class="auth-art" aria-hidden="false">
      <div class="brand">${LOGO}<span>Cipherleaf</span></div>
      <div><h1>Write freely. Search privately.</h1>
        <p class="muted">Your diary is encrypted in this browser before it leaves. The cloud can find your entries by keyword, and still never sees the words.</p></div>
      <div class="ticker" id="ticker" aria-hidden="true"></div>
    </aside>
    <main class="auth-form"><div class="auth-card">
      ${unlock ? '' : `<div class="tabs" role="tablist"><button role="tab" aria-selected="${!reg}" data-mode="login">Sign in</button><button role="tab" aria-selected="${reg}" data-mode="register">Create vault</button></div>`}
      <h2>${unlock ? 'Unlock your vault' : reg ? 'Create your vault' : 'Welcome back'}</h2>
      <p class="muted">${unlock ? 'You are signed in, but the keys live only in memory. Enter your passphrase to derive them again.' : reg ? 'Pick a passphrase you can remember. There is no reset, because we never hold your key.' : 'Your passphrase unlocks the keys that protect your entries.'}</p>
      <form id="af" novalidate>
        ${unlock ? '' : '<div class="field"><label for="u">Username</label><input id="u" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" required></div>'}
        <div class="field"><label for="p">Passphrase ${tip('Stretched with PBKDF2 in your browser. The server only receives a derived login value, never the passphrase or the encryption key.')}</label>
          <input id="p" type="password" autocomplete="${reg ? 'new-password' : 'current-password'}" required>
          ${reg ? '<div class="meter" aria-hidden="true"><i id="meter"></i></div><div class="hint">Aim for a long phrase. Four random words beat a short complex password.</div>' : ''}</div>
        ${reg ? `<div class="field"><label for="p2">Confirm passphrase</label><input id="p2" type="password" autocomplete="new-password" required></div>
        <div class="field"><label for="it">Key stretching ${tip('More PBKDF2 iterations slow down anyone guessing your passphrase offline, and also slow your login. Try the Adversary Lab to see the trade-off.')}</label>
          <select id="it"><option value="100000">100,000 iterations (fast)</option><option value="600000" selected>600,000 iterations (recommended)</option><option value="1200000">1,200,000 iterations (strong)</option></select></div>` : ''}
        <button class="btn primary" id="go">${icon(unlock ? 'unlock' : 'lock')}<span>${unlock ? 'Unlock' : reg ? 'Create encrypted vault' : 'Sign in'}</span></button>
        ${unlock ? '<button type="button" class="btn ghost" id="out">Sign out instead</button>' : ''}
        <div class="err" id="err" role="alert">${esc(notice)}</div>
      </form></div></main></div>`;
  const tk = $('#ticker'), line = () => C.b64.to(C.rand(40));
  tk.innerHTML = Array.from({ length: 9 }, () => `<div>${line()}</div>`).join('');
  if (!reduced) S.tick = setInterval(() => { const d = tk.children[Math.floor(Math.random() * 9)]; d.textContent = line(); gsap.fromTo(d, { opacity: 0.2 }, { opacity: 0.9, duration: 0.5 }); }, 700);
  $$('.tabs button', app).forEach((b) => b.addEventListener('click', () => showAuth(b.dataset.mode)));
  if (unlock) $('#out').addEventListener('click', logout);
  if (reg) $('#p').addEventListener('input', (e) => { const m = $('#meter'), s = strength(e.target.value); m.style.width = s + '%'; m.style.background = s < 40 ? 'var(--danger)' : s < 75 ? 'var(--primary)' : 'var(--ok)'; });
  $('#af').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = $('#go'), label = $('span', btn), err = $('#err'), p = $('#p').value;
    err.textContent = ''; btn.disabled = true; label.textContent = 'Deriving keys…';
    try {
      if (unlock) {
        const { kek } = await C.stretch(p, C.b64.from(S.me.kdfSalt), S.me.kdfIters);
        try { await openVault(kek, S.me); } catch { throw new Error('Wrong passphrase.'); }
        await enterApp();
      } else {
        const username = $('#u').value.trim().toLowerCase();
        if (!/^[a-z0-9_]{3,32}$/.test(username)) throw new Error('Username: 3 to 32 characters, a-z, 0-9 or underscore.');
        if (reg) {
          if (p.length < 8) throw new Error('Passphrase must be at least 8 characters.');
          if (p !== $('#p2').value) throw new Error('Passphrases do not match.');
          const iters = +$('#it').value, salt = C.rand(16), { authKey, kek } = await C.stretch(p, salt, iters);
          const wrap = await C.wrapMaster(kek, C.generateMaster());
          await api('POST', '/auth/register', { username, authKey, kdfSalt: C.b64.to(salt), kdfIters: iters, ...wrap });
        } else {
          const { kdfSalt, kdfIters } = await api('GET', '/auth/salt?username=' + encodeURIComponent(username));
          const { authKey } = await C.stretch(p, C.b64.from(kdfSalt), kdfIters);
          await api('POST', '/auth/login', { username, authKey });
        }
        const me = await api('GET', '/auth/me');
        const { kek } = await C.stretch(p, C.b64.from(me.kdfSalt), me.kdfIters);
        await openVault(kek, me);
        await enterApp(reg);
      }
    } catch (e) { err.textContent = e.message; btn.disabled = false; label.textContent = unlock ? 'Unlock' : reg ? 'Create encrypted vault' : 'Sign in'; }
  });
  if (window.gsap && !reduced) gsap.from('.auth-card > *', { opacity: 0, y: 10, duration: 0.3, stagger: 0.04, ease: 'power2.out' });
  (unlock ? $('#p') : $('#u')).focus();
}

// ---------------------------------------------------------------- shell + router
async function enterApp(first = false) {
  clearInterval(S.tick);
  await loadEntries();
  app.innerHTML = `
  <div class="shell">
    <aside class="side"><div class="brand">${LOGO}<span>Cipherleaf</span></div>
      <nav class="nav" aria-label="Main">${Object.entries(VIEWS).map(([k, [n, i]]) => `<a href="#${k}" id="nav-${k}" data-tour="nav-${k}">${icon(i)}${n}</a>`).join('')}</nav>
      <div class="foot"><button class="btn small" id="tourbtn">${icon('help')}Take the tour</button><button class="btn small" id="lockbtn">${icon('lock')}Lock vault</button><button class="btn small ghost" id="outbtn">${icon('out')}Sign out</button></div>
    </aside>
    <div class="main"><div class="topbar">
      <span class="chip ok" data-tour="vault" id="chip-vault" tabindex="0" data-tip="Keys are in memory only. Closing the tab or locking the vault erases them.">${icon('unlock')}Vault unlocked</span>
      <span class="chip key" id="chip-mode"></span><span class="spacer"></span><span class="muted mono">${esc(S.vault.username)}</span></div>
      <div id="content"></div></div></div>`;
  $('#lockbtn').addEventListener('click', lockVault); $('#outbtn').addEventListener('click', logout);
  $('#tourbtn').addEventListener('click', () => startTour(go));
  window.onhashchange = () => go(location.hash.slice(1), true);
  go(VIEWS[location.hash.slice(1)] ? location.hash.slice(1) : 'journal', true);
  if (first) setTimeout(() => startTour(go), 500);
}
const modeLabel = () => (S.vault.mode === 'basic' ? 'Index: deterministic tokens' : 'Index: per-posting labels');

export function go(view, fromHash = false) {
  if (!S.vault || !VIEWS[view]) return;
  S.view = view;
  if (!fromHash && location.hash.slice(1) !== view) { location.hash = view; return; }
  $$('.nav a').forEach((a) => (a.id === 'nav-' + view ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')));
  $('#chip-mode').textContent = modeLabel();
  const c = $('#content');
  c.innerHTML = '<div class="view" id="view"></div>';
  const v = $('#view');
  ({ journal: renderJournal, cloud: renderCloud, lab: (r) => renderLab(r, S), keys: renderKeys, how: renderHow })[view](v);
  enter(v);
  window.scrollTo(0, 0);
}
export const refreshChips = () => { const m = $('#chip-mode'); if (m) m.textContent = modeLabel(); };

// ---------------------------------------------------------------- journal
const hl = (text, words) => {
  if (!words || !words.length) return esc(text);
  const re = new RegExp('(' + words.join('|') + ')', 'giu'); // words are letters/digits only, nothing to escape
  let out = '', last = 0;
  for (const m of text.matchAll(re)) { out += esc(text.slice(last, m.index)) + '<mark>' + esc(m[0]) + '</mark>'; last = m.index + m[0].length; }
  return out + esc(text.slice(last));
};

function renderJournal(v) {
  S.listAnimated = false;
  v.innerHTML = `
    <header><h1>Journal</h1><p>Entries are sealed with AES-256-GCM before upload. Search sends the cloud an opaque token instead of your word.</p></header>
    <form class="searchbox" id="sform" role="search" data-tour="search"><label class="sr" for="q">Search your encrypted journal</label>
      <input id="q" type="search" placeholder="Search by keyword, for example: project" autocomplete="off"><button class="btn primary">${icon('search')}Search</button></form>
    <div id="trace" data-tour="trace"></div>
    <div class="journal"><section aria-label="Entries"><div class="row" id="listhead"></div><div class="list" id="list"></div></section><section id="pane" aria-live="polite" data-tour="pane"></section></div>`;
  $('#sform').addEventListener('submit', (e) => { e.preventDefault(); const q = $('#q').value.trim(); if (!q) { S.results = null; S.trace = null; drawAll(); } else runSearch(q); });
  drawAll();
}
function drawAll() { if (S.view !== 'journal') return; drawTrace(); drawList(); drawPane(); }

async function runSearch(q) {
  const words = C.keywords(q);
  if (!words.length) return toast('Use words of three or more letters that are not very common, like "the".', { bad: true });
  const btn = $('#sform button'); btn.disabled = true;
  try {
    const t0 = performance.now(), body = await C.buildQuery(S.vault, words), t1 = performance.now();
    const ents = body ? (await api('POST', '/search', body)).entries : [], t2 = performance.now();
    const rows = await Promise.all(ents.map(decryptRow)), t3 = performance.now();
    const sent = !body ? [] : body.mode === 'basic' ? body.tokens : body.terms.map((t) => t.key);
    S.results = { words, rows: rows.sort((a, b) => b.createdAt - a.createdAt) };
    S.trace = { words, sent, n: ents.length, mode: S.vault.mode, skipped: !body, ms: [t1 - t0, t2 - t1, t3 - t2] };
    if (body) S.perf[S.vault.mode].push(t2 - t1);
    S.sel = rows[0] ? rows[0].id : null; S.composing = false;
  } catch (e) { toast(e.message, { bad: true }); }
  btn.disabled = false; drawAll();
  if (window.gsap && !reduced) gsap.from('#trace .step', { opacity: 0, y: 8, duration: 0.25, stagger: 0.08, ease: 'power2.out' });
}

function drawTrace() {
  const t = S.trace, el = $('#trace');
  if (!t) { el.innerHTML = ''; return; }
  const f = (n) => n.toFixed(1) + ' ms', basic = t.mode === 'basic';
  el.innerHTML = `<div class="trace" aria-label="How this search travelled">
    <div class="step"><b>1 · In your browser</b>Normalized: <span class="mono">${esc(t.words.join(', '))}</span><span class="muted">${f(t.ms[0])}</span></div>
    <div class="step cloud"><b>2 · Sent to the cloud</b>${t.skipped ? 'Nothing. The encrypted counter state says this word was never indexed.' : basic ? 'Token HMAC(k, word):' : 'Keyword key K_w:'}${t.sent.map((s) => `<span class="mono">${esc(short(s, 18))}</span>`).join('')}</div>
    <div class="step cloud"><b>3 · Cloud returns</b>${t.n} ciphertext${t.n === 1 ? '' : 's'}<span class="mono">in ${f(t.ms[1])}</span><span class="mono">word never seen</span></div>
    <div class="step"><b>4 · Decrypted here</b>${t.n} match${t.n === 1 ? '' : 'es'} opened with your key<span class="muted">${f(t.ms[2])}</span></div></div>`;
}

function drawList() {
  const list = $('#list'), head = $('#listhead'), res = S.results, rows = res ? res.rows : S.entries;
  head.innerHTML = `<strong>${res ? `${rows.length} result${rows.length === 1 ? '' : 's'} for “${esc(res.words.join(' '))}”` : `${S.entries.length} entr${S.entries.length === 1 ? 'y' : 'ies'}`}</strong><span class="spacer"></span>
    ${res ? '<button class="btn small" id="clr">Clear search</button>' : ''}<button class="btn small primary" id="newb" data-tour="new">${icon('plus')}New entry</button>`;
  $('#newb').addEventListener('click', () => { S.composing = true; S.editing = null; drawPane(); $('#t')?.focus(); });
  $('#clr')?.addEventListener('click', () => { S.results = null; S.trace = null; $('#q').value = ''; drawAll(); });
  if (!rows.length) { list.innerHTML = res ? '<div class="empty"><h3>No matches</h3>The cloud found no index entries for that token.</div>' : ''; return; }
  let last = '', html = '';
  for (const e of rows) {
    const d = fmtDate(e.createdAt);
    if (d !== last) { html += `<div class="daylabel">${esc(d)}</div>`; last = d; }
    html += `<button class="card entry" data-id="${e.id}" aria-pressed="${S.sel === e.id && !S.composing}"><h3>${hl(e.title, res?.words)}</h3><p>${hl(e.body.slice(0, 140), res?.words)}</p></button>`;
  }
  list.innerHTML = html;
  $$('.entry', list).forEach((b) => b.addEventListener('click', () => { S.sel = b.dataset.id; S.composing = false; drawList(); drawPane(); }));
  if (window.gsap && !reduced && !S.listAnimated) { S.listAnimated = true; gsap.from('#list .entry', { opacity: 0, y: 8, duration: 0.25, stagger: 0.025, clearProps: 'all' }); }
}

function drawPane() {
  const pane = $('#pane');
  if (S.composing) return drawComposer(pane);
  const e = S.entries.find((x) => x.id === S.sel);
  if (!S.entries.length) {
    pane.innerHTML = `<div class="empty"><h3>Your vault is empty</h3><p>Write a first entry, or load ${SAMPLES.length} sample entries so searches and the Adversary Lab have real data to work on.</p>
      <div class="row center"><button class="btn primary" id="e-new">${icon('plus')}Write an entry</button><button class="btn" id="e-sample" data-tour="sample">Load sample entries</button></div></div>`;
      $('#e-new').addEventListener('click', () => { S.composing = true; drawPane(); });
    $('#e-sample').addEventListener('click', addSamples);
    return;
  }
  if (!e) { pane.innerHTML = '<div class="empty"><h3>Pick an entry</h3>Select one on the left to read it, and see what the cloud stores for it.</div>'; return; }
  const words = S.results ? S.results.words : [], nLab = Math.ceil(C.keywords(e.title + ' ' + e.body).length / C.PAD_BUCKET) * C.PAD_BUCKET;
  pane.innerHTML = `<article class="paper"><div class="row"><span class="muted">${esc(fmtDate(e.createdAt))}</span><span class="spacer"></span>
      <button class="btn small" id="ed" ${e.bad ? 'disabled' : ''}>Edit</button><button class="btn small danger" id="del">${icon('trash')}Delete</button></div>
    <h2>${hl(e.title, words)}</h2><div class="body">${hl(e.body, words)}</div>
    <div class="xray" data-tour="xray"><div class="plain"><h4>On your screen</h4><p>${esc(e.title)}</p><p>${esc(e.body.slice(0, 90))}…</p></div>
      <div class="cloud"><h4>In the cloud</h4>${esc(e.ct.slice(0, 150))}…<br>iv ${esc(e.iv)}<br>${C.keywords(e.title + ' ' + e.body).length ? `${S.vault.mode === 'basic' ? nLab : C.keywords(e.title + ' ' + e.body).length} opaque index labels` : 'no index labels'}</div></div></article>`;
  $('#ed').addEventListener('click', () => { S.composing = true; S.editing = e.id; drawPane(); });
  $('#del').addEventListener('click', async () => {
    if (!confirm('Delete this entry from the cloud? This cannot be undone.')) return;
    try { await api('DELETE', '/entries/' + e.id, {}); S.entries = S.entries.filter((x) => x.id !== e.id); if (S.results) S.results.rows = S.results.rows.filter((x) => x.id !== e.id); S.sel = null; drawAll(); toast('Entry and its index labels deleted.'); } catch (er) { toast(er.message, { bad: true }); }
  });
}

function drawComposer(pane) {
  const e = S.editing ? S.entries.find((x) => x.id === S.editing) : null;
  pane.innerHTML = `<form class="paper" id="cf"><h2>${e ? 'Edit entry' : 'New entry'}</h2>
    <div class="field"><label for="t">Title</label><input id="t" type="text" maxlength="120" required></div>
    <div class="field"><label for="b">What is on your mind? ${tip('Every word of 3+ letters becomes a searchable keyword. Only keyed tokens of those words are uploaded.')}</label><textarea id="b" maxlength="20000" required></textarea></div>
    <div class="row"><button class="btn primary" id="sv" data-tour="save">${icon('lock')}<span>Encrypt and save</span></button><button type="button" class="btn" id="cn">Cancel</button></div></form>`;
  if (e) { $('#t').value = e.title; $('#b').value = e.body; }
  $('#cn').addEventListener('click', () => { S.composing = false; S.editing = null; drawAll(); });
  $('#cf').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = $('#sv'); btn.disabled = true;
    try { const row = await saveEntry(S.editing, $('#t').value.trim(), $('#b').value.trim()); S.sel = row.id; S.composing = false; S.editing = null; S.results = null; S.trace = null; drawAll(); }
    catch (er) { toast(er.message, { bad: true }); btn.disabled = false; }
  });
}

async function putEntry(id, data, createdAt) {
  const v = S.vault, enc = await C.encryptEntry(v, id, data), labels = await C.buildLabels(v, C.keywords(data.title + ' ' + data.body));
  const body = { ...enc, labels };
  if (v.mode === 'hardened') body.state = await C.encryptState(v);
  await api('PUT', '/entries/' + id, body);
  return { enc, nLabels: labels.length, row: { id, createdAt: createdAt || Math.floor(Date.now() / 1000), title: data.title, body: data.body, ct: enc.ciphertext, iv: enc.iv } };
}
async function saveEntry(editId, title, body) {
  const old = editId && S.entries.find((x) => x.id === editId);
  const { row, nLabels, enc } = await putEntry(editId || C.newId(), { title, body }, old?.createdAt);
  S.entries = S.entries.filter((x) => x.id !== row.id).concat(row); sortEntries();
  toast(`Sealed and uploaded with ${nLabels} index labels.`, { mono: C.b64.to(C.b64.from(enc.ciphertext).slice(0, 24)) + '…' });
  return row;
}
async function addSamples() {
  const b = $('#e-sample'); b.disabled = true;
  for (let i = 0; i < SAMPLES.length; i++) {
    b.textContent = `Encrypting ${i + 1} of ${SAMPLES.length}…`;
    const { row } = await putEntry(C.newId(), { title: SAMPLES[i][0], body: SAMPLES[i][1] }, Math.floor(Date.now() / 1000) - (SAMPLES.length - i));
    S.entries.push(row);
  }
  sortEntries(); S.sel = S.entries[0].id; drawAll(); toast(`${SAMPLES.length} sample entries encrypted and indexed. Try searching “project”.`);
}

// ---------------------------------------------------------------- cloud x-ray
async function renderCloud(v) {
  v.innerHTML = '<header><h1>Cloud X-ray</h1><p>This is the complete content of the mock public cloud for your account, exactly as an honest-but-curious provider could read it. Look for a word. You will not find one.</p></header><div class="lab"><div class="skel"></div><div class="skel"></div></div>';
  let d; try { d = await api('GET', '/cloud/view'); } catch (e) { return toast(e.message, { bad: true }); }
  if (S.view !== 'cloud') return;
  const counts = {}; d.index.forEach((r) => { counts[r.label] = (counts[r.label] || 0) + 1; });
  const top = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 12), max = top.length ? top[0][1] : 1;
  const qcount = {}; d.queryLog.forEach((q) => { qcount[q.label] = (qcount[q.label] || 0) + 1; });
  const repeats = Object.values(qcount).filter((n) => n > 1).length;
  v.innerHTML = `
    <header><h1>Cloud X-ray</h1><p>This is the complete content of the mock public cloud for your account, exactly as an honest-but-curious provider could read it. Look for a word. You will not find one.</p></header>
    <div class="grid2">
      <div class="panel dark"><h3>The cloud knows</h3><ul class="knows">
        <li>${icon('check')}<span class="yes">How many entries you have (${d.entries.length}) and how large each ciphertext is.</span></li>
        <li>${icon('check')}<span class="yes">Which opaque labels point at which entries${d.user.mode === 'basic' ? ', and how often each label repeats' : ''}.</span></li>
        <li>${icon('check')}<span class="yes">When you search, and whether a search repeats an earlier one.</span></li></ul></div>
      <div class="panel"><h3>The cloud never sees</h3><ul class="knows">
        <li>${icon('x')}<span class="no">Your passphrase, master key, or any plaintext.</span></li>
        <li>${icon('x')}<span class="no">The words you search for, or the words inside entries.</span></li>
        <li>${icon('x')}<span class="no">Which real keyword a label stands for.</span></li></ul></div></div>
    <div class="grid2">
      <div class="panel dark"><h3>Stored entries</h3><div class="scroll"><table class="t"><thead><tr><th>id</th><th>size</th><th>ciphertext</th></tr></thead><tbody>
        ${d.entries.map((e) => `<tr><td class="mono">${esc(e.id.slice(0, 8))}</td><td class="mono">${fmtBytes(Math.ceil(e.ciphertext.length * 0.75))}</td><td class="mono">${esc(e.ciphertext.slice(0, 40))}…</td></tr>`).join('') || '<tr><td colspan="3">No entries yet.</td></tr>'}</tbody></table></div></div>
      <div class="panel dark" data-tour="index"><h3>Encrypted index ${tip('Each row links an unreadable label to an entry id. In deterministic mode the same word always yields the same label, which is what makes search fast and also what leaks frequency.')}</h3>
        <p class="muted">${d.index.length} rows, ${Object.keys(counts).length} distinct labels. Most repeated labels:</p>
        <div class="hist">${top.map(([l, n]) => `<div><span class="mono">${esc(l.slice(0, 9))}</span><i data-w="${(n / max) * 100}"></i><span class="mono">${n}</span></div>`).join('') || '<span class="muted">Empty.</span>'}</div>
        ${d.user.mode === 'hardened' ? '<p class="muted">Hardened mode: every label is unique, so there is no histogram to analyze.</p>' : ''}</div></div>
    <div class="grid2">
      <div class="panel dark"><h3>Server query log</h3>${repeats ? `<p class="muted">The server can tell that ${repeats} search${repeats > 1 ? 'es were' : ' was'} repeated, without knowing the word.</p>` : '<p class="muted">Search for the same word twice and come back: the repeat is visible here.</p>'}
        <div class="scroll"><table class="t"><thead><tr><th>time</th><th>mode</th><th>label sent</th><th>hits</th></tr></thead><tbody>
        ${d.queryLog.map((q) => `<tr><td class="mono">${new Date(q.ts * 1000).toLocaleTimeString()}</td><td class="mono">${esc(q.mode)}</td><td class="mono">${esc(q.label.slice(0, 14))}…</td><td class="mono">${q.hits}</td></tr>`).join('') || '<tr><td colspan="4">No searches yet.</td></tr>'}</tbody></table></div></div>
      <div class="panel dark"><h3>Account record</h3><table class="t"><tbody>
        <tr><th>username</th><td class="mono">${esc(d.user.username)}</td></tr><tr><th>login verifier</th><td class="mono">scrypt ${esc(d.user.authHashPrefix)}</td></tr>
        <tr><th>PBKDF2 iterations</th><td class="mono">${d.user.kdfIters.toLocaleString()}</td></tr><tr><th>wrapped master key</th><td class="mono">${esc(d.user.wrappedKey.slice(0, 44))}…</td></tr><tr><th>index mode</th><td class="mono">${esc(d.user.mode)}</td></tr></tbody></table></div></div>`;
  applyDyn(v); enter(v, '.panel');
}

// ---------------------------------------------------------------- keys & modes
async function reindex({ rotate = false, mode = S.vault.mode, padding = S.vault.padding }) {
  const old = S.vault, master = rotate ? C.generateMaster() : old.master;
  const keys = rotate ? await C.deriveSubkeys(master) : { kEnc: old.kEnc, kState: old.kState, kTok: old.kTok };
  const nv = { ...old, ...keys, master, mode, padding, counters: new Map() };
  const rows = [], plain = S.entries.filter((e) => !e.bad);
  for (const e of plain) {
    const enc = await C.encryptEntry(nv, e.id, { title: e.title, body: e.body });
    rows.push({ id: e.id, ...enc, createdAt: e.createdAt, labels: await C.buildLabels(nv, C.keywords(e.title + ' ' + e.body)) });
  }
  const wrap = await C.wrapMaster(old.kek, master);
  await api('POST', '/vault/replace', { mode, ...wrap, entries: rows, state: mode === 'hardened' ? await C.encryptState(nv) : undefined });
  S.vault = nv; S.me.mode = mode; S.perf = { basic: [], hardened: [] };
  plain.forEach((e) => { const r = rows.find((x) => x.id === e.id); e.ct = r.ciphertext; e.iv = r.iv; });
  localStorage.setItem('sse.padding', padding ? '1' : '0'); refreshChips();
}

async function renderKeys(v) {
  const d = await api('GET', '/cloud/view').catch(() => null); if (S.view !== 'keys' || !d) return;
  const avg = (a) => (a.length ? (a.reduce((x, y) => x + y, 0) / a.length).toFixed(1) + ' ms' : 'not measured yet');
  const mode = S.vault.mode, pad = S.vault.padding;
  v.innerHTML = `<header><h1>Keys & Modes</h1><p>Every key here is born in your browser. The cloud holds only a wrapped copy of the master key it cannot open.</p></header>
    <div class="life" aria-label="Key lifecycle"><div><b>Generate</b>256-bit random master key from the browser CSPRNG</div><div><b>Derive</b>HKDF splits it into entry, token and state keys</div><div><b>Wrap</b>AES-GCM under a key from your passphrase</div><div><b>Store</b>Only the wrapped blob goes to the cloud</div><div><b>Rotate</b>New master key, everything re-encrypted</div><div><b>Revoke</b>Old key and old tokens stop working</div></div>
    <div class="grid2">
      <div class="panel"><h3>Index mode ${tip('Deterministic: same word, same token, fastest, leaks word frequency at rest. Per-posting: each occurrence gets a unique label, nothing to count at rest, but the client must keep counters.')}</h3>
        <div class="seg" role="group" aria-label="Index mode" data-tour="mode"><button data-m="basic" aria-pressed="${mode === 'basic'}">Deterministic tokens</button><button data-m="hardened" aria-pressed="${mode === 'hardened'}">Per-posting labels</button></div>
        <p class="hint">Switching re-indexes every entry in your browser and replaces the cloud copy in one transaction.</p>
        <div class="field"><label><input type="checkbox" id="pad" ${pad ? 'checked' : ''}> Pad each entry to a multiple of ${C.PAD_BUCKET} labels ${tip('Adds random dummy labels so the cloud cannot learn exactly how many distinct words an entry has.')}</label></div></div>
      <div class="panel"><h3>Key operations</h3><div class="row"><button class="btn" id="rot">${icon('key')}Rotate master key</button><button class="btn" id="cpw">Change passphrase</button></div>
        <p class="hint">Rotation re-encrypts all ${S.entries.length} entries and rebuilds the index. Changing the passphrase only re-wraps the master key and signs out your other sessions.</p></div></div>
    <div class="panel"><h3>Security versus usability, measured on your data</h3><table class="t"><thead><tr><th>Setting</th><th>Value</th><th>Cost or effect</th></tr></thead><tbody>
      <tr><td>Current mode</td><td>${mode === 'basic' ? 'Deterministic' : 'Per-posting'}</td><td>${d.index.length} index rows stored, about ${fmtBytes(d.index.length * 76)} of labels</td></tr>
      <tr><td>Search latency (server round trip)</td><td>${avg(S.perf[mode])}</td><td>${mode === 'hardened' ? 'Server derives one HMAC per past posting of the word' : 'Single indexed lookup'}</td></tr>
      <tr><td>Login stretching</td><td>${S.vault.iters.toLocaleString()} PBKDF2 rounds</td><td id="kdfms">measuring…</td></tr>
      <tr><td>Padding</td><td>${pad ? 'on' : 'off'}</td><td>${pad ? 'Up to 7 dummy labels per entry, hides keyword counts' : 'Smallest index, keyword count per entry visible'}</td></tr></tbody></table></div>
    <div class="panel hidden" id="busy"><div class="skel"></div></div>
    <dialog id="dlg"><form method="dialog" id="pf"><h3>Change passphrase</h3><div class="field"><label for="op">Current passphrase</label><input id="op" type="password" autocomplete="current-password" required></div>
      <div class="field"><label for="np">New passphrase</label><input id="np" type="password" autocomplete="new-password" minlength="8" required></div><div class="err" id="perr" role="alert"></div>
      <div class="row"><button class="btn primary" id="psave" value="ok">Re-wrap key</button><button type="button" class="btn" id="pcancel">Cancel</button></div></form></dialog>`;
  C.timeStretch(S.vault.iters).then((ms) => { const k = $('#kdfms'); if (k) k.textContent = `${Math.round(ms)} ms per login or unlock on this device`; });
  enter(v);
  const busy = async (label, fn) => { toast(label); try { await fn(); toast('Done. Cloud copy replaced.'); } catch (e) { toast(e.message, { bad: true }); } go('keys', true); };
  $$('.seg button', v).forEach((b) => b.addEventListener('click', () => b.dataset.m !== mode && busy('Re-indexing in your browser…', () => reindex({ mode: b.dataset.m }))));
  $('#pad').addEventListener('change', (e) => busy('Re-padding the index…', () => reindex({ padding: e.target.checked })));
  $('#rot').addEventListener('click', () => busy('Rotating the master key and re-encrypting…', () => reindex({ rotate: true })));
  const dlg = $('#dlg');
  $('#cpw').addEventListener('click', () => dlg.showModal()); $('#pcancel').addEventListener('click', () => dlg.close());
  $('#pf').addEventListener('submit', async (ev) => {
    ev.preventDefault(); const err = $('#perr'); err.textContent = ''; $('#psave').disabled = true;
    try {
      const me = S.me, { authKey: oldAuthKey } = await C.stretch($('#op').value, C.b64.from(me.kdfSalt), me.kdfIters);
      const salt = C.rand(16), { authKey: newAuthKey, kek } = await C.stretch($('#np').value, salt, me.kdfIters), wrap = await C.wrapMaster(kek, S.vault.master);
      await api('POST', '/auth/change-passphrase', { oldAuthKey, newAuthKey, newKdfSalt: C.b64.to(salt), kdfIters: me.kdfIters, ...wrap });
      Object.assign(me, { kdfSalt: C.b64.to(salt), wrappedKey: wrap.wrappedKey, wrapIv: wrap.wrapIv }); S.vault.kek = kek;
      dlg.close(); toast('Passphrase changed. Other sessions were signed out.');
    } catch (e) { err.textContent = e.message; }
    $('#psave').disabled = false;
  });
}

// ---------------------------------------------------------------- how it works
function renderHow(v) {
  const arrow = (x1, x2, y, label, cls = '') => `<line x1="${x1}" y1="${y}" x2="${x2}" y2="${y}" stroke="${cls ? '#237c88' : '#856f34'}" stroke-width="1.8" marker-end="url(#ah)"/><text x="${(x1 + x2) / 2}" y="${y - 7}" text-anchor="middle" class="${cls}">${label}</text>`;
  v.innerHTML = `<header><h1>How it works</h1><p>Two trust zones, one rule: anything that could reveal a word stays on the left.</p></header>
  <svg class="diagram" viewBox="0 0 900 470" role="img" aria-label="Sequence diagram of adding and searching an encrypted entry"><defs><marker id="ah" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0L8 4L0 8z" fill="#856f34"/></marker></defs>
    <rect x="20" y="16" width="320" height="438" rx="6" fill="#faf7ee" stroke="#e0dcd4"/><rect x="560" y="16" width="320" height="438" rx="6" fill="#1e1a11"/>
    <text x="40" y="44" class="lane-title">Your browser (trusted)</text><text x="580" y="44" class="lane-title g">Mock public cloud (honest but curious)</text>
    <text x="40" y="84">Add an entry</text><text x="40" y="106" class="m">words = {project, deadline, ...}</text><text x="40" y="126" class="m">ct = AES-GCM(k_enc, entry, aad = id)</text><text x="40" y="146" class="m">T(w) = HMAC(k_tok, w)  for each word</text>
    ${arrow(345, 555, 190, 'PUT ct, iv, [T(w1), T(w2), ...]')}
    <text x="580" y="214" class="m c">stores blobs and labels only</text><text x="580" y="234" class="m c">learns sizes, never words</text>
    <text x="40" y="290">Search “project”</text><text x="40" y="312" class="m">T = HMAC(k_tok, "project")</text>
    ${arrow(345, 555, 340, 'POST T', 'm')}
    <text x="580" y="364" class="m c">index lookup: T → entry ids</text><text x="580" y="384" class="m c">no key, no plaintext, no word</text>
    <line x1="555" y1="410" x2="345" y2="410" stroke="#237c88" stroke-width="1.8" marker-end="url(#ah)"/><text x="450" y="403" text-anchor="middle" class="m">matching ciphertexts</text>
    <text x="40" y="432" class="m">AES-GCM decrypt, verify tag, highlight</text></svg>
  <div class="grid2 mt"><div class="panel"><h3>Threat model</h3><ul class="knows"><li><b>Adversary:</b> honest-but-curious cloud, passive network observer, and anyone who steals the database.</li><li><b>Trust boundary:</b> the browser tab. Keys never cross it unwrapped.</li><li><b>Guarantees:</b> entry confidentiality and integrity (AES-256-GCM with id-bound AAD), keyword and query confidentiality, no key or passphrase at the server.</li><li><b>Out of scope:</b> a compromised browser, a malicious client, a server that silently drops results.</li></ul></div>
  <div class="panel"><h3>Known leakage, stated honestly</h3><ul class="knows"><li><b>Search pattern:</b> equal queries produce equal tokens, so repeats are visible.</li><li><b>Access pattern:</b> the server sees which entries a token matched.</li><li><b>Frequency at rest:</b> deterministic mode exposes how often each hidden word occurs. Per-posting mode removes it at the cost of client counters.</li><li><b>Mitigations here:</b> label padding, per-posting labels, key rotation, constant-time comparisons, scrypt login verifier.</li></ul></div></div>
  <div class="panel mt"><h3>Libraries</h3><p>All primitives come from the browser Web Crypto API: PBKDF2-HMAC-SHA256, HKDF-SHA256, AES-256-GCM and HMAC-SHA256. The server uses Python <span class="mono">hashlib.scrypt</span>, <span class="mono">hmac</span> and <span class="mono">secrets</span>. No cryptography was written from scratch.</p></div>`;
}

// ---------------------------------------------------------------- boot
(async function boot() {
  try { S.me = await api('GET', '/auth/me'); showAuth('unlock'); } catch { showAuth('login'); }
})();
