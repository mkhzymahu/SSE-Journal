export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];
export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const short = (s, n = 14) => (s.length > n * 2 + 1 ? s.slice(0, n) + '…' + s.slice(-4) : s);
export const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

const P = {
  book: '<path d="M4 4h12a3 3 0 0 1 3 3v13H7a3 3 0 0 1-3-3z"/><path d="M8 8h7M8 12h5"/>',
  cloud: '<path d="M7 18a4 4 0 0 1-.5-8A5.5 5.5 0 0 1 17 9a4.5 4.5 0 0 1 0 9z"/>',
  bug: '<path d="M12 8a4 4 0 0 1 4 4v3a4 4 0 0 1-8 0v-3a4 4 0 0 1 4-4zM9 5l1.5 2M15 5l-1.5 2M4 12h4M16 12h4M5 18l3-2M19 18l-3-2"/>',
  key: '<circle cx="8" cy="14" r="4"/><path d="M11 11l8-8M15 7l3 3"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  unlock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 7-2.6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',
  trash: '<path d="M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17v.5"/>',
  out: '<path d="M9 4H5v16h4M16 8l4 4-4 4M20 12H9"/>',
};
export const icon = (n) => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${P[n]}</svg>`;
export const tip = (t) => `<span class="tipmark" tabindex="0" role="img" aria-label="${esc(t)}" data-tip="${esc(t)}">?</span>`;

export function toast(msg, { bad = false, mono = '' } = {}) {
  const t = document.createElement('div');
  t.className = 'toast' + (bad ? ' bad' : '');
  t.textContent = msg;
  if (mono) { const m = document.createElement('span'); m.className = 'mono'; m.textContent = mono; t.append(m); }
  $('#toasts').append(t);
  if (window.gsap && !reduced) gsap.from(t, { y: 14, opacity: 0, duration: 0.25, ease: 'power2.out' });
  setTimeout(() => t.remove(), bad ? 6000 : 4500);
}

// CSP forbids inline style attributes, so dynamic widths are applied through CSSOM.
export function applyDyn(root = document) {
  $$('[data-w]', root).forEach((el) => { el.style.width = el.dataset.w + '%'; });
}

export function enter(root, sel = ':scope > *') {
  if (!window.gsap || reduced) return;
  const kids = $$(sel, root);
  if (!kids.length) return;
  gsap.fromTo(kids, { opacity: 0, y: 10 }, { opacity: 1, y: 0, duration: 0.28, ease: 'power2.out', stagger: Math.min(0.04, 0.5 / (kids.length || 1)), clearProps: 'all' });
}

export const fmtDate = (ts) => new Intl.DateTimeFormat(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' }).format(new Date(ts * 1000));
export const fmtBytes = (n) => (n < 1024 ? n + ' B' : (n / 1024).toFixed(1) + ' KB');
