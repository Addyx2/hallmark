import test from 'node:test';
import assert from 'node:assert/strict';
import { createControl } from '../server.mjs';

async function app(t) {
  const c = createControl({ port: 0 });
  const base = `http://127.0.0.1:${await c.start()}`;
  t.after(() => c.close());
  const get = async (p) => (await fetch(base + p)).json();
  const post = async (p, body = {}) => {
    const r = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status, ...(await r.json()) };
  };
  const named = async (n) => (await get('/api/operator')).agents.find((a) => a.name === n);
  return { base, get, post, named };
}

test('a sub-agent request waits for its root agent, then reaches the vendor', async (t) => {
  const { get, post, named } = await app(t);
  const waiting = (await get('/api/operator')).requests.find((r) => r.waitsOn === 'root');
  assert.ok(!(await get('/api/vendor')).requests.some((r) => r.id === waiting.id), 'vendor does not see unapproved requests');
  const r = await post(`/api/operator/requests/${waiting.id}/decision`, { approve: true });
  assert.equal(r.outcome, 'admitted', r.reason);
  assert.equal((await named('Operations lead')).left, 458_00);
  assert.equal((await post(`/api/operator/requests/${waiting.id}/decision`, { approve: true })).status, 409);
  const bundle = await get(`/api/evidence/${waiting.id}`);
  const checked = await post('/api/evidence/check', bundle);
  assert.deepEqual(checked.agents, ['Operations lead', 'Payments agent']);
  assert.ok(checked.receipts.some((r) => r.rootApproved));
  bundle.receipts[0].entry.ts += 1;
  assert.equal((await post('/api/evidence/check', bundle)).ok, false);
});

test('a declined request is never sent', async (t) => {
  const { get, post } = await app(t);
  const before = (await get('/api/vendor')).log.entries;
  const w = (await get('/api/operator')).requests.find((r) => r.waitsOn === 'root');
  assert.equal((await post(`/api/operator/requests/${w.id}/decision`, { approve: false })).outcome, 'declined');
  assert.equal((await get('/api/vendor')).log.entries, before);
});

test('the gate refuses every dishonest visitor for the right reason', async (t) => {
  const { post, get } = await app(t);
  for (const [name, code] of [['nopass', 'HLM_1005'], ['reused', 'HLM_2004'], ['copied', 'REQUEST_SIGNATURE'], ['unsigned', 'REQUEST_UNSIGNED'], ['unapproved', 'HLM_3003'], ['altered', 'HLM_4003']]) {
    const r = await post(`/api/vendor/tests/${name}`);
    assert.deepEqual([r.outcome, r.code], ['refused', code], name);
  }
  assert.equal((await post('/api/vendor/log/check')).ok, true);
  assert.ok(!(await get('/api/operator')).requests.some((r) => r.test));
});

test('stopping or blocking a parent stops the agents below it', async (t) => {
  const { post, named } = await app(t);
  const root = await named('Operations lead');
  const scout = await named('Research agent');
  const ask = async () => {
    const r = await post('/api/operator/requests', { agent: scout.id, action: 'records' });
    return post(`/api/operator/requests/${r.id}/decision`, { approve: true });
  };
  await post(`/api/vendor/agents/${root.id}/block`, { blocked: true });
  assert.equal((await ask()).code, 'HLM_6001');
  await post(`/api/vendor/agents/${root.id}/block`, { blocked: false });
  assert.equal((await ask()).outcome, 'admitted');
  await post(`/api/operator/agents/${root.id}/pause`, { paused: true });
  assert.equal((await ask()).code, 'HLM_6001');
  assert.equal((await named('Research agent')).status, 'parent');
});

test('closed actions, overspending and extra permissions are refused', async (t) => {
  const { get, post, named } = await app(t);
  const root = await named('Operations lead');
  const scout = await named('Research agent');
  const send = async (body) => {
    const r = await post('/api/operator/requests', { agent: root.id, ...body });
    return r.waitsOn ? post(`/api/operator/requests/${r.id}/decision`, { approve: true }) : r;
  };
  await post('/api/vendor/places/delete', { mode: 'closed' });
  const shut = await send({ action: 'delete' });
  assert.deepEqual([shut.outcome, shut.reason], ['refused', 'The vendor has closed this place to agents.']);
  await post('/api/vendor/places/delete', { mode: 'barricade' });
  assert.equal((await send({ action: 'delete' })).outcome, 'admitted');
  const over = await send({ action: 'payments', amount: 500_01 });
  assert.equal(over.outcome, 'refused');
  assert.ok(!(await get('/api/vendor')).requests.some((r) => r.id === over.id), 'it never reached the vendor');
  assert.equal((await post('/api/operator/agents', { name: 'x', caps: ['payments'], parent: scout.id })).status, 400);
  assert.equal((await post('/api/operator/agents', { name: 'x', caps: ['pages'], limit: -1 })).status, 400);
  const r = await post('/api/operator/requests', { agent: scout.id, action: 'payments', amount: 1 });
  assert.equal((await post(`/api/operator/requests/${r.id}/decision`, { approve: true })).outcome, 'refused');
});

test('agents nest to the allowed depth', async (t) => {
  const { post, named } = await app(t);
  let parent = (await named('Research agent')).id;
  for (const name of ['third', 'fourth']) parent = (await post('/api/operator/agents', { name, caps: ['records'], parent })).id;
  const r = await post('/api/operator/requests', { agent: parent, action: 'records' });
  const done = await post(`/api/operator/requests/${r.id}/decision`, { approve: true });
  assert.equal(done.outcome, 'admitted', done.reason);
  assert.equal((await post('/api/operator/agents', { name: 'fifth', caps: ['records'], parent })).status, 400);
});

test('private keys and names stay on the right side', async (t) => {
  const { get, base } = await app(t);
  const operator = JSON.stringify(await get('/api/operator'));
  const vendor = JSON.stringify(await get('/api/vendor'));
  for (const s of [operator, vendor]) assert.doesNotMatch(s, /"d":|priv|attestation"/);
  assert.doesNotMatch(vendor, /Sample operator/);
  assert.equal((await fetch(`${base}/service/payments`, { method: 'POST' })).status, 401);
  assert.equal((await fetch(`${base}/api/operator/agents`, { method: 'POST', body: '{}' })).status, 415);
  assert.equal((await fetch(`${base}/server.mjs`)).status, 404);
  for (const page of ['', 'vendor.html', 'agents.html']) assert.match(await (await fetch(`${base}/${page}`)).text(), /Hallmark/);
});

test('Freeroam watches and never refuses, even a blocked agent', async (t) => {
  const { get, post, named } = await app(t);
  const root = await named('Operations lead');
  const go = (action) => post('/api/operator/requests', { agent: root.id, action });
  const left = root.left;
  assert.deepEqual([(await go('pages')).outcome, (await named('Operations lead')).left], ['observed', left]);
  const stranger = await post('/api/vendor/freeroam/visitor');
  assert.deepEqual([stranger.outcome, stranger.identified], ['observed', false]);
  await post(`/api/vendor/agents/${root.id}/block`, { blocked: true });
  assert.equal((await go('pages')).outcome, 'observed');
  assert.equal((await go('records')).code, 'HLM_6001');
  await post(`/api/operator/agents/${root.id}/pause`, { paused: true });
  const stopped = await go('pages');
  assert.equal(stopped.outcome, 'refused');
  assert.ok(!(await get('/api/vendor')).requests.some((r) => r.id === stopped.id), 'a stopped agent is never sent');
});

test('a vendor can put up a barricade and take it down', async (t) => {
  const { base, get, post, named } = await app(t);
  const root = await named('Operations lead');
  const go = () => post('/api/operator/requests', { agent: root.id, action: 'pages' });
  assert.equal((await fetch(`${base}/service/pages`)).status, 200);
  await post('/api/vendor/places/pages', { mode: 'barricade' });
  for (const p of ['/service/pages', '/service/pages?x=1', '/service//Pages', '/service/%70ages']) {
    assert.notEqual((await fetch(base + p)).status, 200, p);
  }
  assert.equal((await go()).outcome, 'admitted');
  await post('/api/vendor/places/pages', { mode: 'freeroam' });
  assert.equal((await go()).outcome, 'observed');
  assert.equal((await post('/api/vendor/places/payments', { mode: 'freeroam' })).status, 400);

  const { id } = await post('/api/vendor/places', { name: 'Trade prices', address: 'trade', mode: 'barricade' });
  assert.equal((await fetch(`${base}/service/trade`)).status, 401);
  assert.equal((await post('/api/operator/requests', { agent: root.id, action: id })).outcome, 'refused', 'approved before the place existed');
  await post('/api/operator/agents', { name: 'Trade buyer', caps: [id], limit: 0 });
  const buyer = await named('Trade buyer');
  assert.equal((await post('/api/operator/requests', { agent: buyer.id, action: id })).outcome, 'admitted');
  for (const address of ['trade', 'trade-two', 'Trade', '../x', '']) {
    assert.ok((await post('/api/vendor/places', { name: 'x', address, mode: 'freeroam' })).status >= 400, address);
  }
  assert.equal((await get('/api/vendor')).places.length, 7);
});

test('a vendor limit holds at the barricade', async (t) => {
  const { post, named } = await app(t);
  const root = await named('Operations lead');
  const order = (amount) => post('/api/operator/requests', { agent: root.id, action: 'payments', amount });
  await post('/api/vendor/places/payments', { limit: 50_00 });
  const over = await order(50_01);
  assert.deepEqual([over.outcome, over.code], ['refused', 'HLM_5001']);
  assert.match(over.reason, /vendor set/);
  assert.equal((await order(50_00)).outcome, 'admitted');
  await post('/api/vendor/places/payments', { limit: null });
  assert.equal((await order(60_00)).outcome, 'admitted');
  assert.equal((await post('/api/vendor/places/delete', { limit: 5 })).status, 400);
  assert.equal((await post('/api/vendor/log/check')).ok, true);
});

test('every stop on a Trackline has a vendor log entry', async (t) => {
  const { get, named } = await app(t);
  const scout = await named('Research agent');
  const stops = (await get('/api/operator')).requests.filter((r) => r.agent === scout.id && r.receipt).reverse();
  assert.deepEqual(stops.map((r) => [r.place, r.mode, r.outcome]), [
    ['Public pages', 'freeroam', 'observed'], ['Documentation', 'freeroam', 'observed'],
    ['Customer records', 'barricade', 'admitted'], ['Delete data', 'barricade', 'refused'],
  ]);
  const vendor = (await get('/api/vendor')).requests;
  for (const s of stops) assert.deepEqual(vendor.find((r) => r.id === s.id).receipt, s.receipt);
});
