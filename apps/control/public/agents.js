import { icon } from './icons.js';
import {
  $, dialog, esc, money, time, day, count, call, toast, tag, chain, asked, head, empty, button, openDialog, formDialog, pence, showRequest,
  address, toBase64, fromBase64, filePicker, save, sealCheck, onSealCheck, chart, stats, recent,
} from './shared.js';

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
    return `<section class="lane"><header><h2>${esc(a.name)}${a.removed ? ' <span class="tag">Removed</span>' : ''}</h2><span class="small muted">${count(stops.length, 'stop')}${stops.length > LANE ? `, latest ${LANE} shown` : ''}</span></header>
      ${stops.length ? `<ol class="line" data-scroll tabindex="0" aria-label="Where ${esc(a.name)} has been">${last.map((r) => `<li class="${mark(r)}"><button type="button" data-do="open" data-id="${r.id}"><i aria-hidden="true"></i><span>${esc(r.place)}</span><small>${time(r.decidedAt)}<span class="hide">, ${tagText(r)}</span></small></button></li>`).join('')}</ol>` : '<p class="muted small">It has not been anywhere yet.</p>'}</section>`;
  }).join('')}</div>`;
}
const tagText = (r) => ({ observed: 'roamed', admitted: 'admitted', refused: 'refused' }[r.outcome]);

function track(d, a) {
  const stops = stopsOf(d, a.id);
  const spent = stops.filter((r) => r.outcome === 'admitted').reduce((n, r) => n + r.amount, 0);
  const last = stops.at(-1);
  return `<section class="lane"><header><h2>${esc(a.name)}${a.removed ? ' <span class="tag">Removed</span>' : ''}</h2><span class="small muted">${last ? `Last seen at ${esc(last.place)}, ${time(last.decidedAt)}` : ''}</span></header>
    <dl class="totals"><div><dt>Stops</dt><dd>${stops.length}</dd></div><div><dt>Places</dt><dd>${new Set(stops.map((r) => r.action)).size}</dd></div><div><dt>Refused</dt><dd>${stops.filter((r) => r.outcome === 'refused').length}</dd></div><div><dt>Spent</dt><dd>${money(spent)}</dd></div></dl>
    ${stops.length ? `<ol class="track">${stops.reverse().map((r) => `<li class="${mark(r)}"><i aria-hidden="true"></i><button type="button" class="item" data-do="open" data-id="${r.id}">
      <span><span class="what">${asked(r)}</span><span class="small muted block">${esc(d.vendor)}, ${r.mode === 'freeroam' ? 'Freeroam' : 'Barricade'}${r.outcome === 'refused' ? `. ${esc(r.reason)}` : ''}</span></span>
      <span class="side"><span class="muted small">${time(r.decidedAt)}</span>${tag(r.outcome)}</span></button></li>`).join('')}</ol>` : empty('It has not been anywhere yet. Send it from Agents.')}</section>`;
}

// ---- sections ----

const STATUS = { paused: 'Paused', blocked: 'Blocked by vendor', parent: 'Parent paused or blocked' };
const place = (d, id) => d.places.find((p) => p.id === id);
const live = (d) => d.agents.filter((a) => !a.removed);
const roots = (d) => live(d).filter((a) => !a.parent);
const childrenOf = (d, id) => live(d).filter((a) => a.parent === id);
const under = (d, id) => childrenOf(d, id).flatMap((a) => [a, ...under(d, a.id)]);
const rootOf = (d, a) => (a.parent ? rootOf(d, d.agents.find((x) => x.id === a.parent)) : a);
const waitingFor = (d) => d.requests.filter((r) => r.outcome === 'waiting');
const waitingRow = (d) => (r) => `<li class="item"><div><p class="what">${asked(r)}</p>${chain(d.person.name, r)}<p class="small muted">${r.waitsOn === 'root' ? `${esc(r.chain[0].name)} decides${r.then ? ', then you' : ''}` : 'You decide'}, asked at ${time(r.at)}</p></div>
  <div class="side">${button('Decline', 'decide', `data-id="${r.id}" data-to="false"`)}${button(r.waitsOn === 'root' ? 'Approve for root agent' : 'Approve and send', 'decide', `data-id="${r.id}" data-to="true"`, 'main')}</div></li>`;
const attrs = (a, verb) => `data-id="${a.id}" aria-label="${verb} ${esc(a.name)}"`;
const ago = (s) => { const m = Math.floor((Date.now() / 1000 - s) / 60); return m < 1 ? 'just now' : m < 60 ? `${count(m, 'minute')} ago` : `at ${time(s)}`; };
const seen = (c) => {
  const by = c.via === 'mcp' ? 'MCP' : 'API';
  if (!c.key) return `<span class="tag">Not connected</span><span>No key yet</span>`;
  if (!c.seenAt) return `<span class="tag wait">Waiting</span><span>Nothing has connected over ${by} yet</span>`;
  return `<span class="tag good">Connected</span><span>${c.client ? `${esc(c.client)}, ` : ''}last heard from ${ago(c.seenAt)}</span>`;
};

const keyState = (c) => (!c.key ? '<span class="tag">No key</span>' : c.expiresAt && c.expiresAt * 1000 <= Date.now() ? '<span class="tag bad">Expired</span>' : c.seenAt ? '<span class="tag good">In use</span>' : '<span class="tag wait">Not used yet</span>');

/** What to do first. It goes away once everything is done. */
function steps(d) {
  const first = roots(d)[0];
  const list = [
    ['Connect a root agent', 'Its Imprint names you as the person responsible, and covers every sub-agent below it.', !!first, `${button('Connect an agent', 'connect', '', 'main')} ${d.agents.length ? '' : button('Add sample agents', 'samples')}`],
    ['Set its Leash', 'Choose what has to wait for your approval.', roots(d).some((a) => a.leash.changed), first ? button('Set the Leash', 'leash', `data-id="${first.id}"`, 'main') : ''],
    ['Send it somewhere', 'Every stop shows on its Trackline.', d.requests.length > 0, first ? button('Send it', 'send', `data-id="${first.id}"`, 'main') : ''],
  ];
  if (list.every(([, , done]) => done)) return '';
  const next = list.findIndex(([, , done]) => !done);
  return `<section class="card"><header><h2>Get started</h2><span class="small muted">${list.filter((x) => x[2]).length} of ${list.length} done</span></header>
    <ol class="steps">${list.map(([t, text, done, act], i) => `<li class="${done ? 'done' : ''}"><span class="n" aria-hidden="true">${done ? icon('check') : i + 1}</span><div><p class="what">${t}${done ? '<span class="hide"> (done)</span>' : ''}</p><p class="small muted">${text}</p>${i === next ? `<div class="row">${act}</div>` : ''}</div></li>`).join('')}</ol></section>`;
}
const activity = (r) => `<li><button type="button" class="item" data-do="open" data-id="${r.id}"><span><span class="what">${asked(r)}</span><span class="small muted block">${r.chain.map((a) => esc(a.name)).join(', then ')}</span></span><span class="side"><span class="muted small">${time(r.at)}</span>${tag(r.outcome)}</span></button></li>`;

const views = {
  overview(d) {
    const w = waitingFor(d);
    const seenLately = recent(d.requests);
    const top = roots(d);
    const spent = seenLately.filter((r) => ['admitted', 'interrupted'].includes(r.outcome)).reduce((n, r) => n + r.amount, 0);
    return `${head('Overview', 'Your agents, what they are asking for, and what they did.')}
      ${steps(d)}
      ${d.agents.length ? `${stats([['Agents running', live(d).filter((a) => a.status === 'active').length, `${count(top.length, 'root agent')}`], ['Waiting for approval', w.length, w.length ? '<a href="#leash">Open the Leash</a>' : 'Nothing to decide'], ['Requests', seenLately.length, 'Last 14 days'], ['Spent', money(spent), 'Last 14 days']])}
      ${w.length ? `<section class="card"><header><h2>Waiting for approval</h2>${w.length > 3 ? `<a class="small" href="#leash">See all ${w.length}</a>` : ''}</header><ul class="list">${w.slice(0, 3).map(waitingRow(d)).join('')}</ul></section>` : ''}
      ${chart(d.requests)}
      <section class="card"><header><h2>Latest</h2><a class="small" href="#trackline">Open the Trackline</a></header>${d.requests.length ? `<ul class="list">${d.requests.slice(0, 6).map(activity).join('')}</ul>` : empty('Nothing yet.')}</section>` : ''}`;
  },
  keys(d) {
    const list = roots(d);
    return `${head('API keys', 'Each root agent connects with one key, over MCP or the API. Sub-agents work through their root agent, so they need none.', button('Create a key', 'newkey', '', 'main'))}
      ${list.length ? `<div class="scroll" tabindex="0" role="region" aria-label="API keys"><table><thead><tr><th scope="col">Agent</th><th scope="col">Key</th><th scope="col">Status</th><th scope="col">Created</th><th scope="col">Last used</th><th scope="col">Expires</th><td></td></tr></thead>
        <tbody>${list.map((a) => { const c = a.connection; return `<tr><th scope="row">${esc(a.name)}</th><td class="mono">${c.key ? `${esc(c.hint)}…` : ''}</td><td>${keyState(c)}</td><td>${c.key ? day(c.createdAt) : ''}</td><td>${c.seenAt ? ago(c.seenAt) : c.key ? 'Never' : ''}</td><td>${c.key ? (c.expiresAt ? day(c.expiresAt) : 'Never') : ''}</td>
          <td><div class="row tight">${button(c.key ? 'Replace' : 'Create', 'key', attrs(a, c.key ? 'Replace the key of' : 'Create a key for'))}${c.key ? button('Revoke', 'revoke', attrs(a, 'Revoke the key of'), 'stop') : ''}</div></td></tr>`; }).join('')}</tbody></table></div>` : empty('No keys yet. A key belongs to a root agent, so connect one first.')}
      <section class="card addresses"><header><h2>Where agents connect</h2></header><dl class="facts"><dt>MCP</dt><dd class="mono">${esc(address('/mcp'))}</dd><dt>API</dt><dd class="mono">${esc(address('/v1'))}</dd></dl>
      <p class="small muted">Send the key as <span class="mono">Authorization: Bearer hmk_…</span>. Hallmark keeps only a hash of each key, so a lost one has to be replaced.</p></section>`;
  },
  agents(d) {
    const node = (a) => `<div class="node ${a.status === 'active' ? '' : 'off'}" style="--in:${a.depth - 1}"><div>
        <p class="what"><span>${esc(a.name)}</span>${a.parent ? '' : '<span class="tag">Root agent</span>'}${a.status === 'active' ? '' : `<span class="tag bad">${STATUS[a.status]}</span>`}</p>
        <p class="small muted">${a.caps.length ? a.caps.map((c) => esc(place(d, c).name)).join(', ') : 'No permissions left'}</p></div>
        <div class="row">${a.status === 'active' ? button('Send', 'send', attrs(a, 'Send')) : ''}
        ${a.status === 'active' && a.depth < d.maxDepth && a.caps.length ? button('Add sub-agent', 'sub', attrs(a, 'Add a sub-agent below')) : ''}
        ${a.status === 'paused' ? button('Resume', 'pause', `${attrs(a, 'Resume')} data-to="false"`) : button('Pause', 'pause', `${attrs(a, 'Pause')} data-to="true"`)}
        ${button('Remove', 'remove', attrs(a, 'Remove'), 'stop')}</div></div>${childrenOf(d, a.id).map(node).join('')}`;
    return `${head('Agents', 'Connect a root agent over MCP or the API. The Imprint you give it covers every sub-agent below it.', button('Connect an agent', 'connect', '', 'main'))}
      ${roots(d).map((r) => `<section class="tree">
        <header><div class="conn">${seen(r.connection)}</div>${button(r.connection.key ? 'New key' : 'Get a key', 'key', attrs(r, r.connection.key ? 'New key for' : 'Get a key for'))}</header>
        <div class="imprint"><p><strong>Imprint</strong> <span class="mono muted">${esc(r.imprint.id)}</span></p>
          <p class="small">${esc(d.person.name)} is responsible for ${esc(r.name)}${under(d, r.id).length ? ` and ${count(under(d, r.id).length, 'sub-agent')}` : ''}. ${r.imprint.expired ? '<strong>It has expired, so nothing can pass a barricade.</strong>' : `Lasts until ${time(r.imprint.expiresAt)}. ${money(r.left)} left of ${money(r.limit)}.`} ${button('Renew', 'renew', attrs(r, 'Renew the Imprint of'), 'link')}</p></div>
        ${node(r)}</section>`).join('') || empty('No agents yet. Connect one to begin.')}
      ${roots(d).length ? '<p class="small muted">Hallmark only sees sub-agents that are added here or by their root agent. A refused payment holds its amount for up to a minute, then returns it.</p>' : ''}`;
  },
  leash(d) {
    const w = waitingFor(d);
    const rule = (r) => {
      const l = r.leash;
      const ask = [...l.askPlaces.map((c) => esc(place(d, c).name)), ...(l.askAbove === null ? [] : [`Payments above ${money(l.askAbove)}`])];
      return `<li class="item"><div><p class="what">${esc(r.name)}</p><dl class="facts rules"><dt>Ask me first</dt><dd>${ask.join(', ') || 'Never'}</dd><dt>Requests</dt><dd>Up to ${l.perHour} an hour</dd><dt>Sub-agents</dt><dd>Up to ${l.maxAgents}, using ${under(d, r.id).length}</dd></dl></div>
        <div class="side">${button('Change', 'leash', attrs(r, 'Change the Leash of'))}</div></li>`;
    };
    return `${head('Leash', 'What waits for approval, and the guardrails each root agent works inside. They hold however the agent connects, and it cannot change them.')}
      <section><h2>Waiting for approval</h2>
      ${w.length ? `<ul class="list">${w.map(waitingRow(d)).join('')}</ul>` : empty('Nothing is waiting.')}
      <p class="small muted" style="margin-top:12px">A sub-agent’s request goes to its root agent first. A connected root agent can answer those itself, but never the ones that wait for you.</p></section>
      <section><h2>Guardrails</h2>${roots(d).length ? `<ul class="list">${roots(d).map(rule).join('')}</ul>` : empty('No agents yet.')}</section>`;
  },
  grants(d) {
    const cell = (a, p) => {
      if (a.caps.includes(p.id)) return '<td class="yes">Allowed</td>';
      const parent = a.parent && d.agents.find((x) => x.id === a.parent);
      if (parent?.caps.includes(p.id)) return '<td class="held">Held back</td>';
      return p.mode === 'freeroam' ? '<td class="open">Open to all</td>' : '<td class="no">No</td>';
    };
    return `${head('Grants', 'What each agent may do. A limit set on one agent also limits everyone below it.')}
      ${roots(d).map((r) => `<section><h2>${esc(r.name)}</h2><div class="scroll" data-scroll="start" tabindex="0" role="region" aria-label="Grants for ${esc(r.name)}"><table><thead><tr><th scope="col">Agent</th>${d.places.map((p) => `<th scope="col">${esc(p.name)}</th>`).join('')}<th scope="col">Spending</th><td></td></tr></thead>
        <tbody>${[r, ...under(d, r.id)].map((a) => `<tr><th scope="row" style="--in:${a.depth - 1}">${esc(a.name)}</th>${d.places.map((p) => cell(a, p)).join('')}<td>${a.limit === undefined ? 'As parent' : `${money(a.spent)} of ${money(a.limit)}`}</td><td>${button('Change', 'grants', attrs(a, 'Change the Grants of'))}</td></tr>`).join('')}</tbody></table></div>
        <p class="small muted">${r.imprint.expired ? 'These Grants have expired with the Imprint.' : `Ends with the Imprint at ${time(r.imprint.expiresAt)}.`}</p></section>`).join('') || empty('No agents yet.')}
      ${roots(d).length ? '<p class="small muted">Held back means the parent has the permission and did not pass it down. Freeroam places are open to everyone unless the vendor puts up a barricade.</p>' : ''}`;
  },
  trackline(d) {
    const a = d.agents.find((x) => x.id === chosen);
    const pick = (id, name, depth, n, on) => `<button type="button" data-do="pick" data-id="${id}" aria-pressed="${on}" style="--in:${depth}"><span>${esc(name)}</span><span class="muted">${n}</span></button>`;
    const all = tree(d);
    return `${head('Trackline', 'Everywhere your agents have been. Each stop matches an entry in the vendor’s log.')}
      ${all.length ? `<div class="trackline"><div class="picker" role="group" aria-label="Choose an agent">${pick('all', 'All agents', 0, d.requests.filter((r) => r.receipt).length, !a)}${all.map((x) => pick(x.id, x.name, x.depth - 1, stopsOf(d, x.id).length, a === x)).join('')}</div>
      <div><ul class="legend"><li class="roam"><i></i>Roamed</li><li class="admitted"><i></i>Passed a barricade</li><li class="refused"><i></i>Refused</li></ul>${a ? track(d, a) : lanes(d)}</div></div>` : empty('No agents yet. Connect one in Agents.')}`;
  },
  seals(d) {
    return `${head('Seals', 'A seal is a signed mark left on a file an agent made. It names the agent and the responsible person, and shows if the file was changed.', live(d).some((a) => a.status === 'active') ? button('Seal a file', 'seal', '', 'main') : '')}
      <section><h2>Files sealed so far</h2>${d.seals.length ? `<ul class="list">${d.seals.map((s) => `<li class="item"><div><p class="what">${esc(s.name)}</p>${chain(d.person.name, s)}</div><div class="side"><span class="muted small">${time(s.at)}</span><span class="tag">${s.inside ? 'Inside the file' : 'Separate seal'}</span></div></li>`).join('')}</ul>` : empty('No files sealed yet.')}</section>
      ${sealCheck()}
      <p class="small muted" style="margin-top:24px">A seal cannot stop someone copying a file, and it can be removed. Hallmark keeps a record of each seal, not the file itself.</p>`;
  },
};

// ---- dialogs ----

const permissions = (list, on) => `<fieldset class="field"><legend>Permissions</legend>${list.map((p) => `<label class="check"><input type="checkbox" name="caps" value="${p.id}" ${on(p) ? 'checked' : ''}>${esc(p.label)}</label>`).join('')}</fieldset>`;
const amountField = (name, text, value, hint = '') => `<label class="field"><span>${text}</span><input name="${name}" inputmode="decimal" value="${value ?? ''}" ${hint ? `placeholder="${hint}"` : ''}></label>`;
const pounds = (p) => (typeof p === 'number' ? String(p / 100) : '');
const optional = (v) => (v.trim() ? pence(v) : null);
const whole = (v) => { if (!/^\d+$/.test(v.trim())) throw new Error('Enter a whole number.'); return Number(v); };

function showKey(name, via, key) {
  const url = address(via === 'mcp' ? '/mcp' : '/v1');
  const sample = via === 'mcp'
    ? JSON.stringify({ mcpServers: { hallmark: { type: 'http', url, headers: { Authorization: `Bearer ${key}` } } } }, null, 2)
    : `curl ${url}/me \\\n  -H "Authorization: Bearer ${key}"`;
  openDialog(`Connect ${esc(name)}`, 'This key is shown once. Anyone who has it can act as this agent, so keep it out of files you share.', `
    <dl class="facts stack"><dt>${via === 'mcp' ? 'MCP address' : 'API address'}</dt><dd class="mono">${esc(url)}</dd><dt>Key</dt><dd class="mono">${esc(key)}</dd></dl>
    <p class="field"><span>${via === 'mcp' ? 'Settings for your MCP client' : 'Try it'}</span></p><pre tabindex="0">${esc(sample)}</pre>
    <p class="small muted">Your agent has to be able to reach this address. Your agent’s Leash and Grants hold however it connects.</p>
    <div class="foot">${button('Copy', 'copy')}${button('Done', 'close', '', 'main')}</div>`, true);
  dialog.dataset.copy = sample;
}
const viaField = (via = 'mcp') => `<fieldset class="field"><legend>How will it connect?</legend><div class="row">${[['mcp', 'MCP'], ['api', 'API']].map(([v, t]) => `<label class="check"><input type="radio" name="via" value="${v}" ${v === via ? 'checked' : ''}>${t}</label>`).join('')}</div></fieldset>`;

const daysField = '<label class="field"><span>Key works for</span><select name="days"><option value="90">90 days</option><option value="30">30 days</option><option value="365">1 year</option><option value="">Until revoked</option></select></label>';
const daysOf = (f) => (f.get('days') ? Number(f.get('days')) : null);

const actions = ({ data, draw, refresh }) => {
  const find = (id) => data().agents.find((a) => a.id === id);
  const post = (id, what, body = {}) => call(`/api/operator/agents/${id}/${what}`, body);
  const saved = async (message) => { dialog.close(); await refresh(); toast(message); };
  const all = {
    pick: ({ id }) => { chosen = id; draw(); },
    open: ({ id }) => showRequest(data().requests.find((r) => r.id === id), data().person.name),
    copy: async () => {
      const b = $('[data-do=copy]', dialog);
      try { await navigator.clipboard.writeText(dialog.dataset.copy); b.textContent = 'Copied'; } catch { b.textContent = 'Select the text to copy it'; }
    },

    connect: () => {
      const d = data();
      formDialog('Connect an agent', `This makes an Imprint. ${esc(d.person.name)} will be responsible for this agent, and every sub-agent below it, for 8 hours.`,
        `<label class="field"><span>Name</span><input name="name" maxlength="60" autocomplete="off"></label>${viaField()}
         ${permissions(d.places, (p) => p.mode === 'freeroam')}${amountField('limit', 'Spending limit (£)', 100)}${daysField}`, 'Connect agent',
        async (f) => {
          const { key } = await call('/api/operator/agents', { name: f.get('name'), caps: f.getAll('caps'), via: f.get('via'), limit: pence(f.get('limit')), days: daysOf(f) });
          await refresh(); showKey(f.get('name').trim(), f.get('via'), key);
        }, { panel: true });
    },
    key: ({ id }) => {
      const a = find(id);
      formDialog(a.connection.key ? `New key for ${esc(a.name)}` : `Connect ${esc(a.name)}`, a.connection.key ? 'The old key stops working straight away.' : 'The agent uses this key to reach Hallmark.', `${viaField(a.connection.via)}${daysField}`, 'Create key',
        async (f) => { const { key } = await post(id, 'key', { via: f.get('via'), days: daysOf(f) }); await refresh(); showKey(a.name, f.get('via'), key); }, { panel: true });
    },
    newkey: () => {
      const list = roots(data());
      if (!list.length) return all.connect();
      formDialog('Create a key', 'If the agent already has a key, the old one stops working straight away.',
        `<label class="field"><span>For which root agent?</span><select name="agent">${list.map((a) => `<option value="${a.id}">${esc(a.name)}${a.connection.key ? ' (has a key)' : ''}</option>`).join('')}</select></label>${viaField()}${daysField}`, 'Create key',
        async (f) => { const a = find(f.get('agent')); const { key } = await post(a.id, 'key', { via: f.get('via'), days: daysOf(f) }); await refresh(); showKey(a.name, f.get('via'), key); }, { panel: true });
    },
    revoke: ({ id }) => {
      const a = find(id);
      formDialog(`Revoke the key of ${esc(a.name)}?`, 'It can no longer connect. The agent, its Imprint and its history stay.', '', 'Revoke key', async () => { await post(id, 'key/revoke'); await saved('Key revoked.'); }, { danger: true });
    },
    samples: async () => { await call('/api/operator/samples', {}); await refresh(); toast('Sample agents added. Remove them whenever you like.'); },
    renew: ({ id }) => {
      const a = find(id);
      formDialog(`Renew the Imprint of ${esc(a.name)}`, 'It starts a new 8 hours and a fresh spending limit, and replaces the old Imprint. Sub-agents lose anything you take away here.',
        `${permissions(data().places, (p) => a.imprint.caps.includes(p.id))}${amountField('limit', 'Spending limit (£)', pounds(a.limit))}`, 'Renew Imprint',
        async (f) => { await post(id, 'imprint', { caps: f.getAll('caps'), limit: pence(f.get('limit')) }); await saved('Imprint renewed.'); });
    },
    sub: ({ id }) => {
      const d = data();
      const a = find(id);
      formDialog(`Add a sub-agent below ${esc(a.name)}`, 'It inherits the Imprint, and can only have permissions its parent holds.',
        `<label class="field"><span>Name</span><input name="name" maxlength="60" autocomplete="off"></label>
         ${permissions(d.places.filter((p) => a.caps.includes(p.id)), (p) => p.mode === 'freeroam')}${amountField('limit', 'Spending limit (£)', '', 'Leave empty to share the parent’s')}`, 'Add sub-agent',
        async (f) => { await call('/api/operator/agents', { name: f.get('name'), caps: f.getAll('caps'), parent: id, limit: optional(f.get('limit')) }); await saved('Sub-agent added.'); });
    },
    pause: async ({ id, to }) => { const { name } = find(id); await post(id, 'pause', { paused: to === 'true' }); await refresh(); toast(to === 'true' ? `${name} is paused, with everything below it.` : `${name} is running again.`); },
    remove: ({ id }) => {
      const a = find(id);
      const n = under(data(), id).length;
      formDialog(`Remove ${esc(a.name)}?`, `${n ? `This also removes ${count(n, 'sub-agent')} below it. ` : ''}Its key stops working for good. Where it has been stays on the Trackline.`, '', 'Remove agent',
        async () => { await post(id, 'remove'); await saved(`${a.name} was removed.`); }, { danger: true });
    },
    send: ({ id }) => {
      const d = data();
      const a = find(id);
      const options = d.places.filter((x) => x.mode === 'freeroam' || a.caps.includes(x.id));
      formDialog(`Send ${esc(a.name)}`, a.parent ? 'Its root agent has to approve this before the vendor sees it.' : 'This is a root agent, so the request goes straight to the vendor unless its Leash says to ask you.',
        `<label class="field"><span>Where should it go?</span><select name="action">${options.map((x) => `<option value="${x.id}">${esc(x.label)} (${x.mode === 'freeroam' ? 'Freeroam' : x.mode === 'closed' ? 'closed' : 'Barricade'})</option>`).join('')}</select></label>
         <label class="field" data-amount hidden><span>Amount (£)</span><input name="amount" inputmode="decimal"></label>`, 'Send request',
        async (f) => {
          const r = await call('/api/operator/requests', { agent: id, action: f.get('action'), amount: place(d, f.get('action')).spends ? pence(f.get('amount')) : 0 });
          dialog.close();
          await refresh();
          if (r.outcome === 'waiting') { location.hash = 'leash'; toast('Waiting for approval.'); } else showRequest(r, d.person.name);
        });
      const select = $('select', dialog);
      const sync = () => { $('[data-amount]', dialog).hidden = !place(d, select.value)?.spends; };
      select.onchange = sync;
      sync();
    },
    decide: async ({ id, to }) => {
      const r = await call(`/api/operator/requests/${id}/decision`, { approve: to === 'true' });
      await refresh();
      if (to !== 'true') toast('Declined. Nothing was sent.'); else if (r.waitsOn) toast('The root agent approved it. Now it waits for you.'); else showRequest(r, data().person.name);
    },
    leash: ({ id }) => {
      const a = find(id);
      const l = a.leash;
      formDialog(`Leash for ${esc(a.name)}`, 'These hold for the root agent and every sub-agent below it.',
        `<fieldset class="field"><legend>Ask me before</legend>${data().places.map((p) => `<label class="check"><input type="checkbox" name="ask" value="${p.id}" ${l.askPlaces.includes(p.id) ? 'checked' : ''}>${esc(p.label)}</label>`).join('')}</fieldset>
         ${amountField('above', 'Ask me about payments above (£)', pounds(l.askAbove), 'Leave empty to never ask')}
         <label class="field"><span>Requests an hour</span><input name="hour" inputmode="numeric" value="${l.perHour}"></label>
         <label class="field"><span>Most sub-agents</span><input name="agents" inputmode="numeric" value="${l.maxAgents}"></label>`, 'Save Leash',
        async (f) => { await post(id, 'leash', { askPlaces: f.getAll('ask'), askAbove: optional(f.get('above')), perHour: whole(f.get('hour')), maxAgents: whole(f.get('agents')) }); await saved('Leash saved.'); });
    },
    grants: ({ id }) => {
      const d = data();
      const a = find(id);
      const most = a.parent ? find(a.parent).caps : a.imprint.caps;
      formDialog(`Grants for ${esc(a.name)}`, a.parent ? `You can pass down what ${esc(find(a.parent).name)} holds. Anything you take away is also taken from agents below.` : 'To add something outside the Imprint, renew the Imprint. Anything you take away is also taken from agents below.',
        `${permissions(d.places.filter((p) => most.includes(p.id)), (p) => a.caps.includes(p.id))}${a.parent ? amountField('limit', 'Spending limit (£)', pounds(a.limit), 'Leave empty to share the parent’s') : ''}`, 'Save Grants',
        async (f) => { await post(id, 'grants', { caps: f.getAll('caps'), ...(a.parent ? { limit: optional(f.get('limit')) } : {}) }); await saved('Grants saved.'); });
    },
    seal: () => {
      const d = data();
      formDialog('Seal a file', 'The seal holds the agents’ names and the responsible person’s ID. Anyone who gets the file can read them.',
        `<label class="field"><span>Which agent made it?</span><select name="agent">${live(d).filter((a) => a.status === 'active' && !rootOf(d, a).imprint.expired).map((a) => `<option value="${a.id}">${esc(a.name)}</option>`).join('')}</select></label>
         <div class="field"><span>File</span>${filePicker('to-seal', 'Choose a file')} <span class="small muted" data-chosen>Up to 4 MB</span></div>`, 'Seal and download',
        async () => {
          const file = $('#to-seal', dialog).files[0];
          if (!file) throw new Error('Choose a file first.');
          if (file.size > 4 * 1048576) throw new Error('Files can be up to 4 MB in this preview.');
          const s = await post($('select', dialog).value, 'seal', { name: file.name, file: await toBase64(file) });
          save(s.name, fromBase64(s.file));
          await saved(s.inside ? 'Sealed. The seal is inside your file.' : 'Sealed. Keep the .seal file next to the original.');
        });
      $('#to-seal', dialog).onchange = (e) => { $('[data-chosen]', dialog).textContent = e.target.files[0]?.name ?? 'Up to 4 MB'; };
    },
  };
  return all;
};

export default {
  name: 'I run agents', about: 'Connect them, limit them, follow them', source: '/api/operator',
  sections: { overview: 'Overview', agents: 'Agents', leash: 'Leash', grants: 'Grants', trackline: 'Trackline', seals: 'Seals', keys: 'API keys' },
  views, actions, onChange: onSealCheck, badge: (id, d) => (id === 'leash' ? waitingFor(d).length : 0),
};
