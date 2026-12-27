// Pieces both pages use. Each page only ever asks the server for its own side.

export const $ = (s, el = document) => el.querySelector(s);
const main = $('#main');
const nav = $('#nav');
export const dialog = $('#dialog');
const api = document.querySelector('meta[name="hallmark-api"]').content;

export const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const money = (p) => new Intl.NumberFormat('en-GB', { style: 'currency', currency: 'GBP' }).format(p / 100);
export const time = (s) => new Date(s * 1000).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
export const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export async function call(path, body) {
  let res;
  try {
    res = await fetch(api + path, body === undefined ? {} : {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    });
  } catch { throw new Error('Hallmark is not responding. Check that the server is running.'); }
  let out;
  try { out = await res.json(); } catch { throw new Error('Hallmark is not responding. Check that the server is running.'); }
  if (!res.ok) throw new Error(out.error || 'Something went wrong. Try again.');
  return out;
}

let toastTimer;
export function toast(message) {
  const t = $('#toast');
  t.textContent = message;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 4500);
}


const OUTCOME = {
  observed: ['roam', 'Roamed'], admitted: ['good', 'Admitted'], refused: ['bad', 'Refused'], declined: ['', 'Declined'],
  waiting: ['wait', 'Waiting'], sending: ['', 'Sending'],
};
export const tag = (o) => `<span class="tag ${OUTCOME[o][0]}">${OUTCOME[o][1]}</span>`;
export const chain = (person, r) => {
  const names = [person, ...r.chain.map((a) => a.name)].filter(Boolean);
  if (!names.length) return `<p class="muted small">${r.label ? `${esc(r.label)}. ` : ''}${r.identified ? 'Its provider signed the visit, but no person answers for it' : 'Nobody answers for it'}</p>`;
  return `<ol class="chain ${r.outcome === 'refused' ? 'broken' : ''}">${names.map((n) => `<li>${esc(n)}</li>`).join('')}</ol>`;
};
export const asked = (r) => `${esc(r.actionLabel)}${r.amount ? `, ${money(r.amount)}` : ''}`;
export const head = (title, text, action = '') => `<div class="head"><div><h1>${title}</h1><p>${text}</p></div>${action}</div>`;
export const empty = (text) => `<p class="empty">${text}</p>`;
export const button = (text, act, attrs = '', kind = '') => `<button type="button" class="btn ${kind}" data-do="${act}" ${attrs}>${text}</button>`;

export function openDialog(title, intro, body) {
  dialog.innerHTML = `<button type="button" class="x" data-do="close" aria-label="Close">×</button><h2 id="dialog-title">${title}</h2>${intro ? `<p class="muted">${intro}</p>` : ''}${body}`;
  if (!dialog.open) dialog.showModal();
}
export function formDialog(title, intro, fields, submit, onSubmit, danger) {
  openDialog(title, intro, `<form novalidate>${fields}<p class="error" role="alert"></p><div class="foot"><button type="button" class="btn" data-do="close">Cancel</button><button class="btn ${danger ? 'stop' : 'main'}">${submit}</button></div></form>`);
  $('form', dialog).onsubmit = async (e) => {
    e.preventDefault();
    const button = $('.foot button:last-child', dialog);
    button.disabled = true;
    try { await onSubmit(new FormData(e.target)); } catch (err) { $('.error', dialog).textContent = err.message; button.disabled = false; }
  };
}
export const pence = (v) => {
  if (!/^\d+(\.\d{1,2})?$/.test(String(v).trim())) throw new Error('Enter an amount such as 25 or 25.50.');
  return Math.round(Number(v) * 100);
};

export function showRequest(r, person) {
  const steps = [
    ...(person ? [[person, 'Responsible person']] : []),
    ...r.chain.map((a, i) => [a.name, i ? 'Agent' : 'Root agent']),
    [`${r.actionLabel}${r.amount ? `, ${money(r.amount)}` : ''}`, 'Request'],
  ];
  openDialog(r.label ? esc(r.label) : OUTCOME[r.outcome][1], '', `
    <p class="note ${r.outcome === 'admitted' ? 'good' : r.outcome === 'refused' ? 'bad' : ''}" style="margin-top:16px">${r.outcome === 'waiting' ? `${r.waitsOn === 'root' ? 'The root agent' : 'The responsible person'} has not decided yet, so nothing has been sent.` : esc(r.reason ?? 'On its way to the vendor.')}</p>
    <ol class="path ${r.outcome === 'refused' ? 'broken' : ''}">${steps.map(([a, b]) => `<li>${esc(a)}<span>${b}</span></li>`).join('')}</ol>
    <dl class="facts"><dt>Time</dt><dd>${time(r.decidedAt ?? r.at)}</dd>
      <dt>Place</dt><dd>${esc(r.place)} <span class="mono muted">${esc(r.path)}</span></dd>
      <dt>Kept by</dt><dd>${r.mode === 'freeroam' ? 'Freeroam' : 'Barricade'}</dd>
      ${r.flags?.length ? `<dt>Worth a look</dt><dd>${r.flags.map(esc).join(', ')}</dd>` : ''}
      ${r.approvals?.length ? `<dt>Approved by</dt><dd>${r.approvals.map((x) => (x === 'root' ? 'Root agent' : 'Responsible person')).join(', then ')}</dd>` : ''}
      ${r.code ? `<dt>Code</dt><dd class="mono">${esc(r.code)}</dd>` : ''}
      ${r.receipt ? `<dt>Log entry</dt><dd class="mono">${r.receipt.seq} · ${esc(r.receipt.hash)}</dd>` : ''}</dl>
    <div class="foot">${r.evidence ? `<button type="button" class="btn" data-do="evidence" data-id="${r.id}">Download evidence</button>` : ''}
      ${r.outcome === 'waiting' ? '<a class="btn main" href="#leash" data-do="close">Go to approvals</a>' : '<button type="button" class="btn main" data-do="close">Done</button>'}</div>`);
}

export function save(name, data, type = 'application/octet-stream') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([data], { type }));
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
async function download(id) {
  save(`hallmark-evidence-${id}.json`, JSON.stringify(await call(`/api/evidence/${id}`), null, 2), 'application/json');
  toast('Evidence contains the responsible person’s ID, so share it with care.');
}

// ---- files and seals: both pages can check one ----

export const address = (path) => new URL(api + path, location.href).href;
export const toBase64 = (file) => new Promise((resolve, reject) => {
  const f = new FileReader();
  f.onload = () => resolve(f.result.slice(f.result.indexOf(',') + 1));
  f.onerror = () => reject(new Error('That file could not be read.'));
  f.readAsDataURL(file);
});
export const fromBase64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const filePicker = (id, text, attrs = '') => `<label class="btn file">${text}<input type="file" id="${id}" ${attrs}></label>`;

let checked;
const VERDICT = {
  genuine: ['good', 'Genuine', (v) => `Made by ${v.agents.at(-1)}, for ${v.owner}. The contents have not changed since ${time(v.sealedAt)}.`],
  changed: ['bad', 'Changed', (v) => `The seal is real and names ${v.agents.at(-1)}, but the file was changed after it was sealed.`],
  forged: ['bad', 'Not a real seal', () => 'It was not signed by an agent this service trusts, or it was altered.'],
  none: ['', 'No seal found', (v) => (v.known ? `But a file with the same contents was sealed by ${v.known.agents.at(-1)} at ${time(v.known.at)}, so the seal was probably removed.` : 'That does not mean a person made it. Seals can be removed.')],
};
export function sealCheck() {
  const v = checked && VERDICT[checked.status];
  return `<section><h2>Check a seal</h2><p class="muted">Choose any file. If its seal came as a separate .seal file, choose both together.</p>
    ${v ? `<div class="note ${v[0]}" style="margin-bottom:14px"><strong>${esc(checked.file)}: ${v[1]}.</strong> ${esc(v[2](checked))}${checked.agents ? chain(checked.owner, { chain: checked.agents.map((name) => ({ name })) }) : ''}${checked.withdrawn ? '<p class="small">The agent has since been stopped or removed, or its Imprint replaced.</p>' : ''}</div>` : ''}
    ${filePicker('check-seal', 'Choose a file', 'multiple')}</section>`;
}
export async function onSealCheck(e, draw) {
  if (e.target.id !== 'check-seal' || !e.target.files.length) return;
  const files = [...e.target.files];
  const loose = files.find((f) => f.name.endsWith('.seal'));
  const file = files.find((f) => f !== loose);
  if (!file) throw new Error('Choose the file as well as its seal.');
  checked = { file: file.name, ...await call('/api/seals/check', { name: file.name, file: await toBase64(file), ...(loose ? { seal: await loose.text() } : {}) }) };
  draw();
}

/**
 * Run a page: sections live in the address (#freeroam), so back and links work.
 * `badge` may return a count to show beside a section.
 */
export async function run({ source, sections, views, actions, badge = () => 0, onChange }) {
  let data;
  let drawn = '';
  const section = () => { const id = location.hash.slice(1); return Object.hasOwn(sections, id) ? id : Object.keys(sections)[0]; };

  function draw() {
    if (!data) return;
    const now = section();
    const navHtml = Object.entries(sections).map(([id, text]) => {
      const n = badge(id, data);
      return `<a href="#${id}" ${now === id ? 'aria-current="page"' : ''}>${text}${n ? `<b aria-label="${n} waiting">${n}</b>` : ''}</a>`;
    }).join('');
    const html = views[now](data);
    if (drawn === navHtml + html) return;
    drawn = navHtml + html;
    // Redrawing must not steal focus from someone using a keyboard, or lose their place in a list.
    const el = document.activeElement;
    const inside = el && (main.contains(el) || nav.contains(el));
    const key = inside && (el.getAttribute('href') ? `[href="${CSS.escape(el.getAttribute('href'))}"]`
      : ['do', 'id'].filter((k) => el.dataset[k]).map((k) => `[data-${k}="${CSS.escape(el.dataset[k])}"]`).join(''));
    const scrolled = main.dataset.section === now ? [...main.querySelectorAll('[data-scroll]')].map((x) => x.scrollLeft) : [];
    main.dataset.section = now;
    nav.innerHTML = navHtml;
    main.innerHTML = html;
    main.querySelectorAll('[data-scroll]').forEach((x, i) => { x.scrollLeft = scrolled[i] ?? (x.dataset.scroll === 'start' ? 0 : x.scrollWidth); });
    const here = nav.querySelector('[aria-current]');
    if (here) nav.scrollLeft = here.offsetLeft - nav.offsetLeft - (nav.clientWidth - here.offsetWidth) / 2;
    if (key) document.querySelector(key)?.focus({ preventScroll: true });
  }
  async function refresh() {
    try {
      data = await call(source);
      draw();
    } catch (e) {
      if (!data) main.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; else toast(e.message);
    }
  }

  const all = { close: () => dialog.close(), evidence: ({ id }) => download(id), ...actions({ data: () => data, draw, refresh }) };
  document.addEventListener('click', async (e) => {
    if (e.target === dialog) return dialog.close();
    const b = e.target.closest('[data-do]');
    const act = b && all[b.dataset.do];
    if (!act) return;
    b.disabled = true;
    try { await act(b.dataset); } catch (err) { toast(err.message); await refresh(); } finally { b.disabled = false; }
  });
  if (onChange) document.addEventListener('change', (e) => Promise.resolve(onChange(e, draw)).catch((err) => toast(err.message)));
  addEventListener('hashchange', () => { draw(); scrollTo(0, 0); });

  main.innerHTML = '<p class="muted">Loading…</p>';
  await refresh();
  setInterval(() => { if (!document.hidden && !dialog.open) refresh(); }, 5000);
}
