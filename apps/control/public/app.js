const $ = (s, el = document) => el.querySelector(s);
const main = $('#main');
const nav = $('#nav');
const dialog = $('#dialog');
const api = document.querySelector('meta[name="hallmark-api"]').content;

const SECTIONS = {
  vendor: [['visitors', 'Visitors'], ['known', 'Known agents'], ['actions', 'Allowed actions'], ['proof', 'Proof']],
  operator: [['agents', 'My agents'], ['approvals', 'Approvals'], ['activity', 'Activity']],
};
const view = { side: 'vendor', section: 'visitors', filter: 'all' };
const data = {};
let proof = {}; // last answers on the Proof page

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const money = (p) => new Intl.NumberFormat('en-GB', { style: 'currency', currency: 'GBP' }).format(p / 100);
const time = (s) => new Date(s * 1000).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

async function call(path, body) {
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
function toast(message) {
  const t = $('#toast');
  t.textContent = message;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 4500);
}

// ---- shared pieces ----

const OUTCOME = {
  admitted: ['good', 'Admitted'], refused: ['bad', 'Refused'], declined: ['', 'Declined by root'],
  waiting: ['wait', 'Needs root approval'], sending: ['', 'Sending'],
};
const tag = (o) => `<span class="tag ${OUTCOME[o][0]}">${OUTCOME[o][1]}</span>`;
const who = (r) => (view.side === 'operator' ? data.operator.person.name : r.person);
const chain = (r) => {
  const names = [who(r), ...r.chain.map((a) => a.name)].filter(Boolean);
  return names.length ? `<ol class="chain ${r.outcome === 'refused' ? 'broken' : ''}">${names.map((n) => `<li>${esc(n)}</li>`).join('')}</ol>`
    : '<p class="muted small">Nobody answers for this visitor</p>';
};
const asked = (r) => `${esc(r.actionLabel)}${r.amount ? `, ${money(r.amount)}` : ''}`;
const requestRow = (r) => `<li><button type="button" class="item" data-do="open" data-id="${r.id}">
  <span><span class="what">${asked(r)}</span>${chain(r)}${r.outcome === 'refused' ? `<span class="small muted">${esc(r.reason)}</span>` : ''}</span>
  <span class="side"><span class="muted small">${r.test ? 'Test, ' : ''}${time(r.at)}</span>${tag(r.outcome)}</span></button></li>`;
const head = (title, text, action = '') => `<div class="head"><div><h1>${title}</h1><p>${text}</p></div>${action}</div>`;
const empty = (text) => `<p class="empty">${text}</p>`;

// ---- vendor ----

const VENDOR = {
  visitors(d) {
    const real = d.requests.filter((r) => view.filter === 'all' || r.outcome === view.filter);
    const n = (o) => d.requests.filter((r) => r.outcome === o).length;
    const option = (id, label) => `<button type="button" class="btn ${view.filter === id ? 'main' : ''}" aria-pressed="${view.filter === id}" data-do="filter" data-id="${id}">${label}</button>`;
    return `${head('Agents at your door', 'Every request an agent makes to your shop, who is responsible for it, and what Hallmark decided.')}
      <div class="row" style="margin-bottom:20px">${option('all', `All ${d.requests.length}`)}${option('admitted', `Admitted ${n('admitted')}`)}${option('refused', `Refused ${n('refused')}`)}</div>
      ${real.length ? `<ul class="list">${real.map(requestRow).join('')}</ul>` : empty('No requests here yet. They appear as soon as an agent visits.')}`;
  },
  known(d) {
    return `${head('Known agents', 'Agents that have visited you. Blocking one also blocks every agent below it.')}
      ${d.agents.length ? `<ul class="list">${d.agents.map((a) => `<li class="item"><div><p class="what">${esc(a.chain.at(-1).name)}</p>${chain(a)}
        <p class="small muted">${a.admitted} admitted, ${a.refused} refused, last seen ${time(a.lastSeen)}</p></div>
        <div class="side">${a.stopped ? '<span class="tag bad">Stopped by its owner</span>' : a.blocked ? '<span class="tag bad">Blocked</span>' : a.blockedAbove ? '<span class="tag bad">Parent blocked</span>' : '<span class="tag good">Welcome</span>'}
        <button type="button" class="btn ${a.blocked ? '' : 'stop'}" data-do="block" data-id="${a.id}" data-to="${!a.blocked}" aria-label="${a.blocked ? 'Unblock' : 'Block'} ${esc(a.chain.at(-1).name)}">${a.blocked ? 'Unblock' : 'Block'}</button></div></li>`).join('')}</ul>`
        : empty('No agent has visited yet.')}`;
  },
  actions(d) {
    return `${head('Allowed actions', 'What agents may do in your shop. A closed action is refused even when the agent’s owner allows it.')}
      <ul class="list">${d.actions.map((a) => `<li class="item"><div><p class="what">${esc(a.label)}</p><p class="small muted">${a.spends ? 'Limited by what the responsible person approved' : 'No spending involved'}</p></div>
        <button type="button" class="switch" role="switch" aria-checked="${a.open}" data-do="action" data-id="${a.id}" data-to="${!a.open}" aria-label="${esc(a.label)}">${a.open ? 'Open' : 'Closed'}</button></li>`).join('')}</ul>`;
  },
  proof(d) {
    const log = proof.log;
    const ev = proof.evidence;
    return `${head('Proof', 'Check that your records are intact, and that evidence given to you is real.')}
      <section><h2>Your log</h2><p class="muted">${count(d.log.entries, 'entry', 'entries')}, each locked to the one before it.</p>
        ${log ? `<p class="note ${log.ok ? 'good' : 'bad'}" style="margin-bottom:14px">${log.ok ? `All ${count(log.entries, 'entry', 'entries')} intact at ${time(log.checkedAt)}.` : 'The log could not be verified. Something was changed or removed.'}</p>` : ''}
        <button type="button" class="btn main" data-do="log">Check the log</button></section>
      <section><h2>An evidence file</h2><p class="muted">Open the file you were sent. It is checked against the identity provider and log keys this gate trusts.</p>
        ${ev ? `<div class="note ${ev.ok ? 'good' : 'bad'}" style="margin-bottom:14px">${ev.ok
    ? `<strong>Genuine.</strong> ${esc(ev.person)} is responsible for ${ev.agents.map(esc).join(', then ')}. ${count(ev.receipts.length, 'log entry', 'log entries')} matched${ev.receipts.some((r) => r.rootApproved) ? ', with root agent approval' : ''}.`
    : '<strong>Not genuine.</strong> The file was changed, or it was not signed by anyone this gate trusts.'}</div>` : ''}
        <label class="btn" style="display:inline-block">Choose a file<input type="file" id="evidence" accept=".json,application/json" style="position:absolute;opacity:0;width:1px;height:1px"></label></section>
      <section><h2>Test your gate</h2><p class="muted">Send a dishonest visitor through the real gate. Each one should be refused.</p>
        <div class="row">${d.tests.map((t) => `<button type="button" class="btn" data-do="test" data-id="${t.id}">${esc(t.label)}</button>`).join('')}</div>
        ${proof.test ? `<p class="note ${proof.test.outcome === 'refused' ? 'good' : 'bad'}" style="margin-top:14px"><strong>${esc(proof.test.label)}: ${proof.test.outcome}.</strong> ${esc(proof.test.reason)}</p>` : ''}</section>`;
  },
};

// ---- operator ----

const STATUS = { stopped: 'Stopped', blocked: 'Blocked by vendor', parent: 'Parent stopped or blocked' };
const label = (id) => data.operator.actions.find((a) => a.id === id).label;
const OPERATOR = {
  agents(d) {
    const under = (id) => d.agents.filter((a) => a.parent === id);
    const node = (a) => `<div class="node ${a.status === 'active' ? '' : 'off'}" style="--in:${a.depth - 1}"><div>
        <p class="what"><span>${esc(a.name)}</span>${a.parent ? '' : '<span class="tag">Root agent</span>'}${a.status === 'active' ? '' : `<span class="tag bad">${STATUS[a.status]}</span>`}</p>
        <p class="small muted">${a.caps.map((c) => esc(label(c))).join(', ')}</p></div>
        ${a.status === 'active' ? `<div class="row"><button type="button" class="btn" data-do="send" data-id="${a.id}" aria-label="Send ${esc(a.name)}">Send</button>
        ${a.depth < d.maxDepth ? `<button type="button" class="btn" data-do="add" data-id="${a.id}" aria-label="Add agent below ${esc(a.name)}">Add below</button>` : ''}
        <button type="button" class="btn stop" data-do="stop" data-id="${a.id}" aria-label="Stop ${esc(a.name)}">Stop</button></div>` : ''}</div>${under(a.id).map(node).join('')}`;
    const roots = d.agents.filter((a) => !a.parent);
    return `${head('My agents', 'Each root agent acts for a person. Agents below it can only do less, and need its approval for every request.', '<button type="button" class="btn main" data-do="add">Approve a root agent</button>')}
      ${roots.map((r) => `<section class="tree" style="margin-top:0"><header><span><strong>${esc(d.person.name)}</strong> is responsible, until ${time(r.expiresAt)}</span><span>${money(r.left)} left of ${money(r.limit)}</span></header>${node(r)}</section>`).join('') || empty('No agents yet. Approve a root agent to begin.')}
      <p class="small muted">A refused order holds its amount for up to a minute, then returns it.</p>`;
  },
  approvals(d) {
    const w = d.requests.filter((r) => r.outcome === 'waiting');
    return `${head('Approvals', 'Requests from agents below a root agent. Nothing reaches the vendor until the root agent signs it.')}
      ${w.length ? `<ul class="list">${w.map((r) => `<li class="item"><div><p class="what">${asked(r)}</p>${chain(r)}<p class="small muted">${esc(r.chain[0].name)} must approve, asked at ${time(r.at)}</p></div>
        <div class="side"><button type="button" class="btn" data-do="decide" data-id="${r.id}" data-to="false">Decline</button><button type="button" class="btn main" data-do="decide" data-id="${r.id}" data-to="true">Approve and send</button></div></li>`).join('')}</ul>`
        : empty('Nothing is waiting for a root agent.')}`;
  },
  activity(d) {
    return `${head('Activity', 'What your agents asked for and how each vendor answered.')}
      ${d.requests.length ? `<ul class="list">${d.requests.map(requestRow).join('')}</ul>` : empty('Your agents have not asked for anything yet.')}`;
  },
};

// ---- drawing ----

let drawn = '';
function draw() {
  const d = data[view.side];
  document.querySelectorAll('[data-side]').forEach((b) => b.setAttribute('aria-pressed', b.dataset.side === view.side));
  const waiting = data.operator?.requests.filter((r) => r.outcome === 'waiting').length;
  const navHtml = SECTIONS[view.side].map(([id, text]) => `<button type="button" data-section="${id}" ${view.section === id ? 'aria-current="page"' : ''}>${text}${id === 'approvals' && waiting ? `<b aria-label="${waiting} waiting">${waiting}</b>` : ''}</button>`).join('');
  const html = (view.side === 'vendor' ? VENDOR : OPERATOR)[view.section](d);
  if (drawn === navHtml + html) return;
  drawn = navHtml + html;
  // Redrawing must not steal focus from someone using a keyboard.
  const el = document.activeElement;
  const inside = el && (main.contains(el) || nav.contains(el));
  const key = inside && ['do', 'id', 'section'].filter((k) => el.dataset[k]).map((k) => `[data-${k}="${CSS.escape(el.dataset[k])}"]`).join('');
  nav.innerHTML = navHtml;
  main.innerHTML = html;
  if (key) document.querySelector(key)?.focus({ preventScroll: true });
}

async function refresh() {
  try {
    const [vendor, operator] = await Promise.all([call('/api/vendor'), call('/api/operator')]);
    Object.assign(data, { vendor, operator });
    draw();
  } catch (e) {
    if (!data.vendor) main.innerHTML = `<p class="note bad">${esc(e.message)}</p>`;
    else toast(e.message);
  }
}

function go(side, section = SECTIONS[side][0][0]) {
  Object.assign(view, { side, section });
  if (data[side]) draw();
  scrollTo(0, 0);
}

// ---- dialogs ----

function openDialog(title, intro, body) {
  dialog.innerHTML = `<button type="button" class="x" data-do="close" aria-label="Close">×</button><h2 id="dialog-title">${title}</h2>${intro ? `<p class="muted">${intro}</p>` : ''}${body}`;
  if (!dialog.open) dialog.showModal();
}
function formDialog(title, intro, fields, submit, onSubmit, danger) {
  openDialog(title, intro, `<form novalidate>${fields}<p class="error" role="alert"></p><div class="foot"><button type="button" class="btn" data-do="close">Cancel</button><button class="btn ${danger ? 'stop' : 'main'}">${submit}</button></div></form>`);
  $('form', dialog).onsubmit = async (e) => {
    e.preventDefault();
    const button = $('.foot button:last-child', dialog);
    button.disabled = true;
    try { await onSubmit(new FormData(e.target)); } catch (err) { $('.error', dialog).textContent = err.message; button.disabled = false; }
  };
}
const pence = (v) => {
  if (!/^\d+(\.\d{1,2})?$/.test(String(v).trim())) throw new Error('Enter an amount such as 25 or 25.50.');
  return Math.round(Number(v) * 100);
};

function addDialog(parentId) {
  const d = data.operator;
  const parent = d.agents.find((a) => a.id === parentId);
  const caps = d.actions.filter((a) => !parent || parent.caps.includes(a.id));
  formDialog(
    parent ? `Add an agent below ${esc(parent.name)}` : 'Approve a root agent',
    parent ? 'It can only have permissions its parent holds.' : `${esc(d.person.name)} will be responsible for this agent and everything below it for 8 hours.`,
    `<label class="field"><span>Name</span><input name="name" maxlength="60" required autocomplete="off"></label>
     <fieldset class="field"><legend>Permissions</legend>${caps.map((a) => `<label class="check"><input type="checkbox" name="caps" value="${a.id}" ${a.id === 'browse' ? 'checked' : ''}>${esc(a.label)}</label>`).join('')}</fieldset>
     ${parent ? '' : '<label class="field"><span>Spending limit (£)</span><input name="limit" inputmode="decimal" value="100"></label>'}`,
    parent ? 'Add agent' : 'Approve agent',
    async (f) => {
      await call('/api/operator/agents', { name: f.get('name'), caps: f.getAll('caps'), ...(parent ? { parent: parent.id } : { limit: pence(f.get('limit')) }) });
      dialog.close(); toast('Agent added.'); await refresh();
    },
  );
}

function sendDialog(id) {
  const d = data.operator;
  const a = d.agents.find((x) => x.id === id);
  const options = d.actions.filter((x) => a.caps.includes(x.id));
  formDialog(`Send ${esc(a.name)}`, a.parent ? 'Its root agent has to approve this before the vendor sees it.' : 'This is a root agent, so the request goes straight to the vendor.',
    `<label class="field"><span>What should it do?</span><select name="action">${options.map((x) => `<option value="${x.id}">${esc(x.label)}</option>`).join('')}</select></label>
     <label class="field" data-amount hidden><span>Order amount (£)</span><input name="amount" inputmode="decimal"></label>`,
    a.parent ? 'Ask root agent' : 'Send request',
    async (f) => {
      const spends = d.actions.find((x) => x.id === f.get('action')).spends;
      const r = await call('/api/operator/requests', { agent: id, action: f.get('action'), amount: spends ? pence(f.get('amount')) : 0 });
      dialog.close();
      await refresh();
      if (r.outcome === 'waiting') { go('operator', 'approvals'); toast('Waiting for the root agent.'); } else showRequest(r);
    });
  const select = $('select', dialog);
  const sync = () => { $('[data-amount]', dialog).hidden = !d.actions.find((x) => x.id === select.value).spends; };
  select.onchange = sync;
  sync();
}

function showRequest(r) {
  const steps = [
    ...(r.person ? [[who(r), 'Responsible person']] : []),
    ...r.chain.map((a, i) => [a.name, i ? 'Agent' : 'Root agent']),
    [`${r.actionLabel}${r.amount ? `, ${money(r.amount)}` : ''}`, 'Request'],
  ];
  openDialog(r.label ? esc(r.label) : OUTCOME[r.outcome][1], '', `
    <p class="note ${r.outcome === 'admitted' ? 'good' : r.outcome === 'refused' ? 'bad' : ''}" style="margin-top:16px">${r.outcome === 'waiting' ? 'The root agent has not decided yet, so nothing has been sent.' : esc(r.reason ?? 'On its way to the vendor.')}</p>
    <ol class="path ${r.outcome === 'refused' ? 'broken' : ''}">${steps.map(([a, b]) => `<li>${esc(a)}<span>${b}</span></li>`).join('')}</ol>
    <dl class="facts"><dt>Time</dt><dd>${time(r.decidedAt ?? r.at)}</dd>
      ${r.approval ? `<dt>Root agent</dt><dd>${r.approval === 'approved' ? 'Signed this request' : 'Declined'}</dd>` : ''}
      ${r.code ? `<dt>Code</dt><dd class="mono">${esc(r.code)}</dd>` : ''}
      ${r.receipt ? `<dt>Log entry</dt><dd class="mono">${r.receipt.seq} · ${esc(r.receipt.hash)}</dd>` : ''}</dl>
    <div class="foot">${r.evidence ? `<button type="button" class="btn" data-do="evidence" data-id="${r.id}">Download evidence</button>` : ''}
      ${r.outcome === 'waiting' ? '<button type="button" class="btn main" data-do="to-approvals">Go to approvals</button>' : '<button type="button" class="btn main" data-do="close">Done</button>'}</div>`);
}

async function download(id) {
  const bundle = await call(`/api/evidence/${id}`);
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' }));
  a.download = `hallmark-evidence-${id}.json`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  toast('Evidence contains the responsible person’s ID, so share it with care.');
}

const DO = {
  close: () => dialog.close(),
  filter: ({ id }) => { view.filter = id; draw(); },
  open: ({ id }) => showRequest(data[view.side].requests.find((r) => r.id === id)),
  add: ({ id }) => addDialog(id),
  send: ({ id }) => sendDialog(id),
  'to-approvals': () => { dialog.close(); go('operator', 'approvals'); },
  evidence: ({ id }) => download(id),
  stop: ({ id }) => {
    const a = data.operator.agents.find((x) => x.id === id);
    formDialog(`Stop ${esc(a.name)}?`, 'It and every agent below it will be refused from now on. This cannot be undone.', '', 'Stop agent', async () => {
      await call(`/api/operator/agents/${id}/stop`, {});
      dialog.close(); toast(`${a.name} is stopped.`); await refresh();
    }, true);
  },
  decide: async ({ id, to }) => {
    const r = await call(`/api/operator/requests/${id}/decision`, { approve: to === 'true' });
    await refresh();
    if (to === 'true') showRequest(r); else toast('Declined. Nothing was sent.');
  },
  block: async ({ id, to }) => { await call(`/api/vendor/agents/${id}/block`, { blocked: to === 'true' }); await refresh(); toast(to === 'true' ? 'Blocked, with every agent below it.' : 'Unblocked.'); },
  action: async ({ id, to }) => { await call(`/api/vendor/actions/${id}`, { open: to === 'true' }); await refresh(); },
  log: async () => { try { proof.log = await call('/api/vendor/log/check', {}); } catch { proof.log = { ok: false }; } await refresh(); },
  test: async ({ id }) => { proof.test = await call(`/api/vendor/tests/${id}`, {}); await refresh(); },
};

document.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (e.target === dialog) return dialog.close();
  if (!b) return;
  if (b.dataset.side) return go(b.dataset.side);
  if (b.dataset.section) return go(view.side, b.dataset.section);
  const act = DO[b.dataset.do];
  if (!act) return;
  b.disabled = true;
  try { await act(b.dataset); } catch (err) { toast(err.message); await refresh(); } finally { b.disabled = false; }
});
document.addEventListener('change', async (e) => {
  if (e.target.id !== 'evidence' || !e.target.files[0]) return;
  try {
    let bundle;
    try { bundle = JSON.parse(await e.target.files[0].text()); } catch { bundle = {}; }
    proof.evidence = await call('/api/evidence/check', bundle && typeof bundle === 'object' && !Array.isArray(bundle) ? bundle : {});
    drawn = '';
    draw();
  } catch (err) { toast(err.message); }
});

main.innerHTML = '<p class="muted">Loading…</p>';
await refresh();
setInterval(() => { if (!document.hidden && !dialog.open) refresh(); }, 5000);
