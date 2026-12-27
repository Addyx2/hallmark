import { $, dialog, esc, money, time, count, call, toast, tag, chain, asked, head, empty, button, formDialog, pence, showRequest, run } from './shared.js';

let chosen = ''; // the agent whose Trackline is open, or all of them

// ---- Trackline: every place an agent reached, taken from the vendor's log entries ----

const stopsOf = (d, id) => d.requests.filter((r) => r.agent === id && r.receipt).reverse();
const tree = (d, parent) => d.agents.filter((a) => a.parent === parent).flatMap((a) => [a, ...tree(d, a.id)]);
const mark = (r) => (r.outcome === 'observed' ? 'roam' : r.outcome);
const LANE = 8;

function lanes(d) {
  return `<div class="lanes">${tree(d).map((a) => {
    const stops = stopsOf(d, a.id);
    const last = stops.slice(-LANE);
    return `<section class="lane"><header><h2>${esc(a.name)}</h2><span class="small muted">${count(stops.length, 'stop')}${stops.length > LANE ? `, latest ${LANE} shown` : ''}</span></header>
      ${stops.length ? `<ol class="line" data-scroll tabindex="0" aria-label="Where ${esc(a.name)} has been">${last.map((r) => `<li class="${mark(r)}"><button type="button" data-do="open" data-id="${r.id}"><i aria-hidden="true"></i><span>${esc(r.place)}</span><small>${time(r.decidedAt)}<span class="hide">, ${tagText(r)}</span></small></button></li>`).join('')}</ol>` : '<p class="muted small">It has not been anywhere yet.</p>'}</section>`;
  }).join('')}</div>`;
}
const tagText = (r) => ({ observed: 'roamed', admitted: 'admitted', refused: 'refused' }[r.outcome]);

function track(d, a) {
  const stops = stopsOf(d, a.id);
  const spent = stops.filter((r) => r.outcome === 'admitted').reduce((n, r) => n + r.amount, 0);
  const last = stops.at(-1);
  return `<section class="lane"><header><h2>${esc(a.name)}</h2><span class="small muted">${last ? `Last seen at ${esc(last.place)}, ${time(last.decidedAt)}` : ''}</span></header>
    <dl class="totals"><div><dt>Stops</dt><dd>${stops.length}</dd></div><div><dt>Places</dt><dd>${new Set(stops.map((r) => r.action)).size}</dd></div><div><dt>Refused</dt><dd>${stops.filter((r) => r.outcome === 'refused').length}</dd></div><div><dt>Spent</dt><dd>${money(spent)}</dd></div></dl>
    ${stops.length ? `<ol class="track">${stops.reverse().map((r) => `<li class="${mark(r)}"><i aria-hidden="true"></i><button type="button" class="item" data-do="open" data-id="${r.id}">
      <span><span class="what">${asked(r)}</span><span class="small muted block">${esc(d.vendor)}, ${r.mode === 'freeroam' ? 'Freeroam' : 'Barricade'}${r.outcome === 'refused' ? `. ${esc(r.reason)}` : ''}</span></span>
      <span class="side"><span class="muted small">${time(r.decidedAt)}</span>${tag(r.outcome)}</span></button></li>`).join('')}</ol>` : empty('It has not been anywhere yet. Send it from My agents.')}</section>`;
}

// ---- sections ----

const STATUS = { stopped: 'Stopped', blocked: 'Blocked by vendor', parent: 'Parent stopped or blocked' };
const label = (d, id) => d.places.find((p) => p.id === id).label;
const views = {
  trackline(d) {
    const a = d.agents.find((x) => x.id === chosen);
    const pick = (id, name, depth, n) => `<button type="button" data-do="pick" data-id="${id}" aria-pressed="${(a?.id ?? '') === id}" style="--in:${depth}"><span>${esc(name)}</span><span class="muted">${n}</span></button>`;
    const all = tree(d);
    return `${head('Trackline', 'Everywhere your agents have been. Each stop matches an entry in the vendor’s log.')}
      ${all.length ? `<div class="trackline"><div class="picker" role="group" aria-label="Choose an agent">${pick('all', 'All agents', 0, d.requests.filter((r) => r.receipt).length).replace('aria-pressed="false"', `aria-pressed="${!a}"`)}${all.map((x) => pick(x.id, x.name, x.depth - 1, stopsOf(d, x.id).length)).join('')}</div>
      <div><ul class="legend"><li class="roam"><i></i>Roamed</li><li class="admitted"><i></i>Passed a barricade</li><li class="refused"><i></i>Refused</li></ul>${a ? track(d, a) : lanes(d)}</div></div>` : empty('No agents yet. Approve one in My agents.')}`;
  },
  agents(d) {
    const under = (id) => d.agents.filter((a) => a.parent === id);
    const node = (a) => `<div class="node ${a.status === 'active' ? '' : 'off'}" style="--in:${a.depth - 1}"><div>
        <p class="what"><span>${esc(a.name)}</span>${a.parent ? '' : '<span class="tag">Root agent</span>'}${a.status === 'active' ? '' : `<span class="tag bad">${STATUS[a.status]}</span>`}</p>
        <p class="small muted">${a.caps.map((c) => esc(label(d, c))).join(', ')}</p></div>
        <div class="row">${button('Trackline', 'track', `data-id="${a.id}" aria-label="Trackline of ${esc(a.name)}"`)}${a.status === 'active' ? `<button type="button" class="btn" data-do="send" data-id="${a.id}" aria-label="Send ${esc(a.name)}">Send</button>
        ${a.depth < d.maxDepth ? `<button type="button" class="btn" data-do="add" data-id="${a.id}" aria-label="Add agent below ${esc(a.name)}">Add below</button>` : ''}
        <button type="button" class="btn stop" data-do="stop" data-id="${a.id}" aria-label="Stop ${esc(a.name)}">Stop</button>` : ''}</div></div>${under(a.id).map(node).join('')}`;
    const roots = d.agents.filter((a) => !a.parent);
    return `${head('My agents', 'Each root agent acts for a person. Agents below it can only do less, and need its approval for every request.', '<button type="button" class="btn main" data-do="add">Approve a root agent</button>')}
      ${roots.map((r) => `<section class="tree" style="margin-top:0"><header><span><strong>${esc(d.person.name)}</strong> is responsible, until ${time(r.expiresAt)}</span><span>${money(r.left)} left of ${money(r.limit)}</span></header>${node(r)}</section>`).join('') || empty('No agents yet. Approve a root agent to begin.')}
      <p class="small muted">A refused order holds its amount for up to a minute, then returns it.</p>`;
  },
  approvals(d) {
    const w = d.requests.filter((r) => r.outcome === 'waiting');
    return `${head('Approvals', 'Requests from agents below a root agent. Nothing reaches the vendor until the root agent signs it.')}
      ${w.length ? `<ul class="list">${w.map((r) => `<li class="item"><div><p class="what">${asked(r)}</p>${chain(d.person.name, r)}<p class="small muted">${esc(r.chain[0].name)} must approve, asked at ${time(r.at)}</p></div>
        <div class="side"><button type="button" class="btn" data-do="decide" data-id="${r.id}" data-to="false">Decline</button><button type="button" class="btn main" data-do="decide" data-id="${r.id}" data-to="true">Approve and send</button></div></li>`).join('')}</ul>`
        : empty('Nothing is waiting for a root agent.')}`;
  },
};

function addDialog(d, refresh, parentId) {
  const parent = d.agents.find((a) => a.id === parentId);
  const caps = d.places.filter((a) => !parent || parent.caps.includes(a.id));
  formDialog(
    parent ? `Add an agent below ${esc(parent.name)}` : 'Approve a root agent',
    parent ? 'It can only have permissions its parent holds.' : `${esc(d.person.name)} will be responsible for this agent and everything below it for 8 hours.`,
    `<label class="field"><span>Name</span><input name="name" maxlength="60" required autocomplete="off"></label>
     <fieldset class="field"><legend>Permissions</legend>${caps.map((a) => `<label class="check"><input type="checkbox" name="caps" value="${a.id}" ${a.mode === 'freeroam' ? 'checked' : ''}>${esc(a.label)}</label>`).join('')}</fieldset>
     ${parent ? '' : '<label class="field"><span>Spending limit (£)</span><input name="limit" inputmode="decimal" value="100"></label>'}`,
    parent ? 'Add agent' : 'Approve agent',
    async (f) => {
      await call('/api/operator/agents', { name: f.get('name'), caps: f.getAll('caps'), ...(parent ? { parent: parent.id } : { limit: pence(f.get('limit')) }) });
      dialog.close(); toast('Agent added.'); await refresh();
    },
  );
}

function sendDialog(d, refresh, id) {
  const a = d.agents.find((x) => x.id === id);
  const options = d.places.filter((x) => x.mode === 'freeroam' || a.caps.includes(x.id));
  formDialog(`Send ${esc(a.name)}`, a.parent ? 'Its root agent has to approve this before the vendor sees it.' : 'This is a root agent, so the request goes straight to the vendor.',
    `<label class="field"><span>Where should it go?</span><select name="action">${options.map((x) => `<option value="${x.id}">${esc(x.label)} (${x.mode === 'freeroam' ? 'Freeroam' : x.mode === 'closed' ? 'closed' : 'Barricade'})</option>`).join('')}</select></label>
     <label class="field" data-amount hidden><span>Order amount (£)</span><input name="amount" inputmode="decimal"></label>`,
    a.parent ? 'Ask root agent' : 'Send request',
    async (f) => {
      const spends = d.places.find((x) => x.id === f.get('action')).spends;
      const r = await call('/api/operator/requests', { agent: id, action: f.get('action'), amount: spends ? pence(f.get('amount')) : 0 });
      dialog.close();
      await refresh();
      if (r.outcome === 'waiting') { location.hash = 'approvals'; toast('Waiting for the root agent.'); } else showRequest(r, d.person.name);
    });
  const select = $('select', dialog);
  const sync = () => { $('[data-amount]', dialog).hidden = !d.places.find((x) => x.id === select.value).spends; };
  select.onchange = sync;
  sync();
}

const actions = ({ data, draw, refresh }) => ({
  pick: ({ id }) => { chosen = id; draw(); },
  track: ({ id }) => { chosen = id; location.hash = 'trackline'; },
  open: ({ id }) => showRequest(data().requests.find((r) => r.id === id), data().person.name),
  add: ({ id }) => addDialog(data(), refresh, id),
  send: ({ id }) => sendDialog(data(), refresh, id),
  stop: ({ id }) => {
    const a = data().agents.find((x) => x.id === id);
    formDialog(`Stop ${esc(a.name)}?`, 'It and every agent below it will be refused from now on. This cannot be undone.', '', 'Stop agent', async () => {
      await call(`/api/operator/agents/${id}/stop`, {});
      dialog.close(); toast(`${a.name} is stopped.`); await refresh();
    }, true);
  },
  decide: async ({ id, to }) => {
    const r = await call(`/api/operator/requests/${id}/decision`, { approve: to === 'true' });
    await refresh();
    if (to === 'true') showRequest(r, data().person.name); else toast('Declined. Nothing was sent.');
  },
});

run({
  source: '/api/operator', sections: { trackline: 'Trackline', agents: 'My agents', approvals: 'Approvals' }, views, actions,
  badge: (id, d) => (id === 'approvals' ? d.requests.filter((r) => r.outcome === 'waiting').length : 0),
});
