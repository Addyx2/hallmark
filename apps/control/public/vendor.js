import { $, dialog, esc, money, time, count, call, toast, tag, chain, asked, head, empty, button, formDialog, pence, showRequest, sealCheck, onSealCheck, chart } from './shared.js';

const proof = {}; // last answers on the Proof section
let filter = 'all';

const row = (r) => `<li><button type="button" class="item" data-do="open" data-id="${r.id}">
  <span><span class="what">${asked(r)}${r.outside ? ` <span class="muted">by ${esc(r.label)}</span>` : ''}</span>${chain(r.person, r)}${r.outcome === 'refused' ? `<span class="small muted">${esc(r.reason)}</span>` : ''}</span>
  <span class="side">${(r.flags ?? []).map((f) => `<span class="tag wait">${esc(f)}</span>`).join('')}<span class="muted small">${r.test ? 'Test, ' : ''}${time(r.at)}</span>${r.outcome === 'observed' ? `<span class="tag ${r.identified ? 'roam' : ''}">${r.identified ? 'Identified' : 'Unidentified'}</span>` : tag(r.outcome)}</span></button></li>`;
const where = (p) => `<span class="mono muted">${esc(p.path)}</span>`;

const views = {
  gate(d) {
    const front = (p) => `<li class="${p.mode}"><a href="#${p.mode === 'freeroam' ? 'freeroam' : 'barricades'}"><span class="name">${esc(p.name)}<small class="mono">${esc(p.path)}</small></span>
      <span class="way" aria-hidden="true"></span>
      <span class="state">${{ freeroam: 'Open to roam', barricade: 'Barricade up', closed: 'Closed' }[p.mode]}<small>${p.mode === 'freeroam' ? count(p.visits, 'visit') : `${p.admitted} admitted, ${p.refused} refused`}</small></span></a></li>`;
    return `${head('Your front', 'Every place an agent can reach, and what stands in front of it.', d.requests.length ? '' : button('Send sample agents', 'samples', '', 'main'))}
      <ul class="front">${d.places.map(front).join('')}</ul>
      <section><header class="line-head"><h2>Latest at the gate</h2>${d.requests.length ? '<a href="#known">Known agents</a>' : ''}</header>${d.requests.length ? `<ul class="list">${d.requests.slice(0, 6).map(row).join('')}</ul>` : empty('No agent has come by yet. The sample agents behave like real ones, and one of them pays £42.')}</section>
      ${d.requests.length ? chart(d.requests) : ''}`;
  },
  freeroam(d) {
    const open = d.places.filter((p) => p.mode === 'freeroam');
    const visits = d.requests.filter((r) => r.mode === 'freeroam');
    const known = visits.filter((r) => r.identified).length;
    return `${head('Freeroam', 'The open parts of your service. Agents can wander here, nobody is turned away, and you see who came.', button('Add a place', 'add', 'data-to="freeroam"', 'main'))}
      <dl class="totals"><div><dt>Visits</dt><dd>${visits.length}</dd></div><div><dt>Identified</dt><dd>${known}</dd></div><div><dt>Unidentified</dt><dd>${visits.length - known}</dd></div></dl>
      <section><h2>Open to roam</h2>
      ${open.length ? `<ul class="list">${open.map((p) => `<li class="item"><div><p class="what">${esc(p.name)} ${where(p)}</p><p class="small muted">${esc(p.kind)}. ${count(p.visits, 'visit')}, ${p.identified} identified</p></div>
        <div class="side">${button('Put up a barricade', 'mode', `data-id="${p.id}" data-to="barricade" aria-label="Put up a barricade at ${esc(p.name)}"`)}</div></li>`).join('')}</ul>` : empty('Every place has a barricade. Take one down to let agents roam there.')}</section>
      <section><h2>Who came by</h2><p class="muted">Freeroam checks an agent’s signature and flags anything unusual. Agents that show no pass stay unidentified.</p>
      ${visits.length ? `<ul class="list">${visits.map(row).join('')}</ul>` : empty('No agent has roamed here yet.')}
      ${open.length ? `<p style="margin-top:16px">${button('Send a visitor with no pass', 'stranger')} ${button('Send a signed outside agent', 'stranger', 'data-to="signed"')}</p>` : ''}</section>
      <section><h2>Outside agents you recognise</h2><p class="muted">Some providers sign what their agents send. If you recognise one, Freeroam can name it. A signature shows who sent the agent, not what it is allowed to do, so it still needs a pass at a barricade.</p>
      <ul class="list">${d.providers.map((p) => `<li class="item"><div><p class="what">${esc(p.name)}</p><p class="small muted mono">${esc(p.origin)}</p></div><div class="side">${p.on ? '<span class="tag roam">Recognised</span>' : ''}${button(p.on ? 'Stop recognising' : 'Recognise', 'provider', `data-id="${esc(p.origin)}" data-to="${!p.on}" aria-label="${p.on ? 'Stop recognising' : 'Recognise'} ${esc(p.name)}"`)}</div></li>`).join('')}</ul></section>`;
  },
  barricades(d) {
    const walled = d.places.filter((p) => p.mode !== 'freeroam');
    const seen = d.requests.filter((r) => r.mode !== 'freeroam');
    const n = (o) => seen.filter((r) => r.outcome === o).length;
    const shown = seen.filter((r) => filter === 'all' || r.outcome === filter);
    const option = (id, text) => button(text, 'filter', `data-id="${id}" aria-pressed="${filter === id}"`, filter === id ? 'on' : '');
    return `${head('Barricades', 'To pass one, an agent must show who is responsible for it, that it has permission, and that its root agent signed this request.', button('Put up a barricade', 'add', 'data-to="barricade"', 'main'))}
      <ul class="walls">${walled.map((p) => `<li class="wall ${p.mode}"><div class="bar" aria-hidden="true"></div><div class="body">
        <p class="what">${esc(p.name)} ${where(p)}</p>
        <p class="small muted">${p.mode === 'closed' ? 'Closed. No agent gets through.' : `${esc(p.kind)}. ${p.admitted} admitted, ${p.refused} refused`}</p>
        <p class="small">${p.signed ? 'Agent must sign each request' : 'Pass only'}</p>
        ${p.spends ? `<p class="small">${p.limit === undefined ? 'No limit per payment' : `Up to ${money(p.limit)} per payment`}</p>` : ''}
        <div class="row">${p.mode === 'closed' ? button('Reopen', 'mode', `data-id="${p.id}" data-to="barricade" aria-label="Reopen ${esc(p.name)}"`) : button('Close to agents', 'mode', `data-id="${p.id}" data-to="closed" aria-label="Close ${esc(p.name)} to agents"`, 'stop')}
        ${p.spends ? button('Change limit', 'limit', `data-id="${p.id}"`) : ''}
        ${p.responsible ? '' : button(p.signed ? 'Accept pass only' : 'Require signing', 'signed', `data-id="${p.id}" data-to="${!p.signed}" aria-label="${p.signed ? 'Accept pass only' : 'Require signing'} at ${esc(p.name)}"`)}
        ${p.responsible ? '' : button('Take down', 'mode', `data-id="${p.id}" data-to="freeroam" aria-label="Take down the barricade at ${esc(p.name)}"`)}</div></div></li>`).join('')}</ul>
      <p class="small muted">Payments and deletions always keep a barricade and always need a signed request. Signing means a stolen pass is useless on its own.</p>
      <section><h2>At the barricades</h2>
      <div class="row" style="margin:12px 0 16px">${option('all', `All ${seen.length}`)}${option('admitted', `Admitted ${n('admitted')}`)}${option('refused', `Refused ${n('refused')}`)}</div>
      ${shown.length ? `<ul class="list">${shown.map(row).join('')}</ul>` : empty('Nothing here yet.')}</section>`;
  },
  known(d) {
    return `${head('Known agents', 'Blocking an agent stops it, and every agent below it, at all your barricades. It can still roam, because Freeroam never refuses anyone.')}
      ${d.agents.length ? `<ul class="list">${d.agents.map((a) => { const name = esc(a.chain.at(-1).name); return `<li class="item"><div><p class="what">${name}</p>${chain(a.person, a)}
        <p class="small muted">Seen at ${a.places.map(esc).join(', ')}. ${a.observed} roamed, ${a.admitted} admitted, ${a.refused} refused. Last seen ${time(a.lastSeen)}.</p></div>
        <div class="side">${a.removed ? '<span class="tag">Removed by its owner</span>' : a.stopped ? '<span class="tag bad">Paused by its owner</span>' : a.blocked ? '<span class="tag bad">Blocked</span>' : a.blockedAbove ? '<span class="tag bad">Parent blocked</span>' : ''}
        ${button(a.blocked ? 'Unblock' : 'Block', 'block', `data-id="${a.id}" data-to="${!a.blocked}" aria-label="${a.blocked ? 'Unblock' : 'Block'} ${name}"`, a.blocked ? '' : 'stop')}</div></li>`; }).join('')}</ul>`
    : empty('No agent has visited yet.')}`;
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
        <label class="btn file">Choose a file<input type="file" id="evidence" accept=".json,application/json"></label></section>
      ${sealCheck()}
      <section><h2>Test your barricades</h2><p class="muted">Send a dishonest visitor at a real barricade. Each one should be refused.</p>
        <div class="row">${d.tests.map((t) => `<button type="button" class="btn" data-do="test" data-id="${t.id}">${esc(t.label)}</button>`).join('')}</div>
        ${proof.test ? `<p class="note ${proof.test.outcome === 'refused' ? 'good' : 'bad'}" style="margin-top:14px"><strong>${esc(proof.test.label)}: ${proof.test.outcome}.</strong> ${esc(proof.test.reason)}</p>` : ''}</section>`;
  },
};

const actions = ({ data, draw, refresh }) => ({
  samples: async () => { await call('/api/vendor/samples', {}); await refresh(); toast('Three sample agents came by.'); },
  open: ({ id }) => { const r = data().requests.find((x) => x.id === id); showRequest(r, r.person); },
  filter: ({ id }) => { filter = id; draw(); },
  mode: async ({ id, to }) => {
    const p = data().places.find((x) => x.id === id);
    await call(`/api/vendor/places/${id}`, { mode: to });
    await refresh();
    toast({ freeroam: `${p.name} is open to roam.`, barricade: `${p.name} now has a barricade.`, closed: `${p.name} is closed to agents.` }[to]);
  },
  add: ({ to }) => {
    const open = data().places.filter((p) => p.mode === 'freeroam');
    const wall = to === 'barricade';
    formDialog(wall ? 'Put up a barricade' : 'Add a place', wall ? 'Agents approved before now may lack permission for this place. Their owner would need to approve them again.' : 'Agents can roam here straight away.',
      `${wall ? `<label class="field"><span>Where?</span><select name="place">${open.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('')}<option value="">A new place</option></select></label>` : ''}
       <div data-new><label class="field"><span>Name</span><input name="name" maxlength="40" autocomplete="off"></label>
       <label class="field"><span>Address</span><span class="prefixed"><span class="mono">/service/</span><input name="address" maxlength="40" autocomplete="off" autocapitalize="off" spellcheck="false"></span></label>
       <label class="field"><span>What is it?</span><select name="kind"><option>Web page</option><option>API</option><option>MCP tool</option></select></label></div>`,
      wall ? 'Put it up' : 'Add place',
      async (f) => {
        if (f.get('place')) await call(`/api/vendor/places/${f.get('place')}`, { mode: 'barricade' });
        else await call('/api/vendor/places', { name: f.get('name'), address: f.get('address').trim(), kind: f.get('kind'), mode: to });
        dialog.close(); await refresh(); toast(wall ? 'The barricade is up.' : 'The place is open to roam.');
      });
    const select = $('[name=place]', dialog);
    if (!select) return;
    const sync = () => { $('[data-new]', dialog).hidden = !!select.value; };
    select.onchange = sync;
    sync();
  },
  limit: ({ id }) => {
    const p = data().places.find((x) => x.id === id);
    formDialog(`Limit at ${esc(p.name)}`, 'Larger requests are refused here, whatever the agent’s owner allows.',
      `<label class="field"><span>Most an agent may spend at once (£)</span><input name="limit" inputmode="decimal" value="${p.limit === undefined ? '' : p.limit / 100}" placeholder="Leave empty for no limit"></label>`, 'Save limit',
      async (f) => {
        const v = f.get('limit').trim();
        await call(`/api/vendor/places/${id}`, { limit: v ? pence(v) : null });
        dialog.close(); await refresh(); toast('Limit saved.');
      });
  },
  stranger: async ({ to }) => {
    const r = await call('/api/vendor/freeroam/visitor', { signed: to === 'signed' });
    await refresh();
    toast(`It got through, and Freeroam noted it as ${r.identified ? 'identified' : 'unidentified'}.`);
  },
  provider: async ({ id, to }) => { await call('/api/vendor/providers', { origin: id, on: to === 'true' }); await refresh(); toast(to === 'true' ? 'Freeroam will name its agents from now on.' : 'Its agents will show as unidentified.'); },
  signed: async ({ id, to }) => { await call(`/api/vendor/places/${id}`, { signed: to === 'true' }); await refresh(); toast(to === 'true' ? 'Agents must now sign each request here.' : 'A pass is enough here now.'); },
  block: async ({ id, to }) => { await call(`/api/vendor/agents/${id}/block`, { blocked: to === 'true' }); await refresh(); toast(to === 'true' ? 'Blocked at every barricade, with every agent below it.' : 'Unblocked.'); },
  log: async () => { try { proof.log = await call('/api/vendor/log/check', {}); } catch { proof.log = { ok: false }; } await refresh(); },
  test: async ({ id }) => { proof.test = await call(`/api/vendor/tests/${id}`, {}); await refresh(); },
});

async function onChange(e, draw) {
  if (e.target.id === 'check-seal') return onSealCheck(e, draw);
  if (e.target.id !== 'evidence' || !e.target.files[0]) return;
  try {
    let bundle;
    try { bundle = JSON.parse(await e.target.files[0].text()); } catch { bundle = {}; }
    proof.evidence = await call('/api/evidence/check', bundle && typeof bundle === 'object' && !Array.isArray(bundle) ? bundle : {});
    draw();
  } catch (err) { toast(err.message); }
}

export default {
  kind: 'vendor', source: '/api/vendor',
  sections: { gate: 'Your front', freeroam: 'Freeroam', barricades: 'Barricades', known: 'Known agents', proof: 'Proof' }, views, actions, onChange,
};
