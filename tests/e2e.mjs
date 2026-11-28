// End-to-end protocol test: node tests/e2e.mjs  (server must be running on BASE)
import * as C from '../static/js/crypto.js';
const BASE = process.env.BASE || 'http://127.0.0.1:5055';
let cookie = '';
const call = async (method, path, body) => {
  const r = await fetch(BASE + path, { method, headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'sse-journal', cookie }, body: body && JSON.stringify(body) });
  const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
  return { status: r.status, json: await r.json().catch(() => ({})) };
};
const ok = (c, m) => { if (!c) { console.error('FAIL', m); process.exit(1); } console.log('PASS', m); };

const user = 'tester_' + Date.now(), pass = 'correct horse battery staple', iters = 100_000;
const salt = C.rand(16);
const { authKey, kek } = await C.stretch(pass, salt, iters);
const master = C.generateMaster();
const wrap = await C.wrapMaster(kek, master);
let r = await call('POST', '/api/auth/register', { username: user, authKey, kdfSalt: C.b64.to(salt), kdfIters: iters, ...wrap });
ok(r.status === 200, 'register');
r = await call('POST', '/api/vault/replace', { mode: 'basic', ...wrap, entries: [] }); ok(r.status === 200, 'empty vault replace');

const v = { ...(await C.deriveSubkeys(master)), mode: 'basic', padding: true, counters: new Map() };
const docs = { a: 'Project deadline moved, project meeting tomorrow', b: 'Lunch with friends, nothing about work', c: 'Finished the project report' };
const ids = {};
for (const [k, text] of Object.entries(docs)) {
  const id = C.newId(); ids[k] = id;
  const e = await C.encryptEntry(v, id, { title: k, body: text });
  const labels = await C.buildLabels(v, C.keywords(text));
  ok((await call('PUT', '/api/entries/' + id, { ...e, labels })).status === 200, 'put ' + k);
}
r = await call('POST', '/api/search', await C.buildQuery(v, ['project']));
ok(r.json.entries.length === 2, 'basic search finds 2 entries for "project"');
const pt = await C.decryptEntry(v, r.json.entries[0].id, r.json.entries[0]);
ok(/project/i.test(pt.body), 'client decrypts result');
r = await call('POST', '/api/search', await C.buildQuery(v, ['project', 'meeting']));
ok(r.json.entries.length === 1, 'AND query intersects');
const view = (await call('GET', '/api/cloud/view')).json;
ok(!JSON.stringify(view).includes('project'), 'cloud view contains no plaintext keyword');
ok(view.index.every((x) => x.label.length === 43), 'all index labels are 32-byte tokens');

// tamper + swap
const [e0, e1] = view.entries;
const flipped = { ...e0, ciphertext: C.b64.to(Uint8Array.from(C.b64.from(e0.ciphertext), (x, i) => (i === 3 ? x ^ 1 : x))) };
let bad = false; try { await C.decryptEntry(v, e0.id, flipped); } catch { bad = true; }
ok(bad, 'bit-flipped ciphertext is rejected by GCM');
bad = false; try { await C.decryptEntry(v, e1.id, e0); } catch { bad = true; }
ok(bad, 'ciphertext swapped between ids is rejected (AAD binding)');

// rotate + switch to hardened
const m2 = C.generateMaster(); const v2 = { ...(await C.deriveSubkeys(m2)), mode: 'hardened', padding: true, counters: new Map() };
const all = (await call('GET', '/api/vault')).json.entries; const rebuilt = [];
for (const e of all) { const d = await C.decryptEntry(v, e.id, e); const ne = await C.encryptEntry(v2, e.id, d); rebuilt.push({ id: e.id, ...ne, labels: await C.buildLabels(v2, C.keywords(d.body)), createdAt: e.createdAt }); }
r = await call('POST', '/api/vault/replace', { mode: 'hardened', ...(await C.wrapMaster(kek, m2)), entries: rebuilt, state: await C.encryptState(v2) });
ok(r.status === 200, 'rotate keys + switch to hardened mode');
const q = await C.buildQuery(v2, ['project']);
r = await call('POST', '/api/search', q); ok(r.json.entries.length === 2, 'hardened search finds 2 entries');
r = await call('POST', '/api/search', await C.buildQuery(v, ['project'])); ok(r.json.entries.length === 0, 'old key finds nothing after rotation');
const v3 = (await call('GET', '/api/cloud/view')).json;
ok(new Set(v3.index.map((x) => x.label)).size === v3.index.length, 'hardened labels are all distinct (no frequency leak)');

// session + csrf
const noCsrf = await fetch(BASE + '/api/auth/logout', { method: 'POST', headers: { cookie } });
ok(noCsrf.status === 403, 'state-changing request without CSRF header is rejected');
r = await call('POST', '/api/auth/login', { username: user, authKey: C.b64.to(C.rand(32)) }); ok(r.status === 401, 'wrong credentials rejected');
r = await call('POST', '/api/lab/timing', { guess: 'zzzzzzzz', mode: 'naive' }); ok(r.status === 200, 'timing lab reachable');
console.log('ALL PASSED');
