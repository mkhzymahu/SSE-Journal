// Guided walkthrough: a spotlight plus explanatory card per step. Keyboard accessible.
import { $, esc, reduced } from './ui.js';

const STEPS = [
  { view: 'journal', sel: '[data-tour=vault]', title: 'Your keys live here', text: 'Your passphrase never leaves this tab. The master key is generated in your browser and exists in memory only. Lock the vault and it is gone.' },
  { view: 'journal', sel: '[data-tour=pane]', title: 'Add some data', text: 'Write an entry, or load sample entries. Each one is sealed with AES-256-GCM in your browser, and its keywords become keyed tokens, before anything is uploaded.' },
  { view: 'journal', sel: '[data-tour=search]', title: 'Search without revealing', text: 'Type a word such as “project”. Your browser turns it into a token with a secret key and sends only that token. The cloud matches it against the index blind.' },
  { view: 'journal', sel: '[data-tour=nav-cloud]', title: 'See what the cloud sees', text: 'Cloud X-ray shows the full server-side database: ciphertext, opaque labels and the query log. Search for a plaintext word there. It is not present.' },
  { view: 'lab', sel: '[data-tour=lab]', title: 'Try to break it', text: 'The Adversary Lab runs real attacks: frequency analysis, passphrase guessing, tampering, timing, and search-pattern linking, each next to the defence that stops it.' },
  { view: 'keys', sel: '[data-tour=mode]', title: 'Trade security for speed', text: 'Switch between deterministic tokens (fast, leaks word frequency) and per-posting labels (no frequency leak, more client state). Rotate keys any time to revoke the old ones.' },
  { view: 'how', sel: '.diagram', title: 'The full picture', text: 'The sequence diagram and threat model summarise what is protected, what leaks, and what is out of scope. You are ready to explore.' },
];

export function startTour(go) {
  const root = $('#tour-root'); let i = 0;
  const end = () => { root.innerHTML = ''; document.removeEventListener('keydown', key); localStorage.setItem('sse.toured', '1'); go('journal'); };
  const key = (e) => { if (e.key === 'Escape') end(); if (e.key === 'ArrowRight') step(1); if (e.key === 'ArrowLeft') step(-1); };
  document.addEventListener('keydown', key);
  function step(d) {
    i = Math.max(0, Math.min(STEPS.length, i + d)); if (i >= STEPS.length) return end();
    const s = STEPS[i]; go(s.view);
    setTimeout(() => {
      const t = $(s.sel); if (!t) return;
      t.scrollIntoView({ block: 'center', behavior: reduced ? 'auto' : 'smooth' });
      setTimeout(() => {
        const r = t.getBoundingClientRect(), pad = 8;
        root.innerHTML = `<div class="tour-dim"></div><div class="tour-hole" id="th"></div><div class="tour-card" role="dialog" aria-modal="true" aria-labelledby="tt"><p class="muted mono">Step ${i + 1} of ${STEPS.length}</p><h3 id="tt">${esc(s.title)}</h3><p>${esc(s.text)}</p>
          <div class="row"><button class="btn small ghost" id="tskip">Skip tour</button><span class="row"><button class="btn small" id="tback" ${i ? '' : 'disabled'}>Back</button><button class="btn small primary" id="tnext">${i === STEPS.length - 1 ? 'Finish' : 'Next'}</button></span></div></div>`;
        const h = $('#th'), c = $('.tour-card');
        Object.assign(h.style, { left: r.left - pad + 'px', top: r.top - pad + 'px', width: r.width + pad * 2 + 'px', height: r.height + pad * 2 + 'px' });
        const below = r.bottom + 16 + 240 < innerHeight;
        c.style.top = Math.max(12, below ? r.bottom + 16 : r.top - 16 - c.offsetHeight) + 'px';
        c.style.left = Math.max(12, Math.min(innerWidth - c.offsetWidth - 12, r.left)) + 'px';
        $('#tnext').focus(); $('#tnext').onclick = () => step(1); $('#tback').onclick = () => step(-1); $('#tskip').onclick = end;
      }, reduced ? 0 : 250);
    }, 120);
  }
  step(0);
}
