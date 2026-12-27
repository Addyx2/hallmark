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
  const waiting = (await get('/api/operator')).requests.find((r) => r.outcome === 'waiting');
  assert.ok(!(await get('/api/vendor')).requests.some((r) => r.id === waiting.id), 'vendor does not see unapproved requests');
  const r = await post(`/api/operator/requests/${waiting.id}/decision`, { approve: true });
  assert.equal(r.outcome, 'admitted', r.reason);
  assert.equal((await named('Purchasing lead')).left, 458_00);
  assert.equal((await post(`/api/operator/requests/${waiting.id}/decision`, { approve: true })).status, 409);
  const bundle = await get(`/api/evidence/${waiting.id}`);
  const checked = await post('/api/evidence/check', bundle);
  assert.deepEqual(checked.agents, ['Purchasing lead', 'Order placer']);
  assert.ok(checked.receipts.some((r) => r.rootApproved));
  bundle.receipts[0].entry.ts += 1;
  assert.equal((await post('/api/evidence/check', bundle)).ok, false);
});

test('a declined request is never sent', async (t) => {
  const { get, post } = await app(t);
  const before = (await get('/api/vendor')).log.entries;
  const w = (await get('/api/operator')).requests.find((r) => r.outcome === 'waiting');
  assert.equal((await post(`/api/operator/requests/${w.id}/decision`, { approve: false })).outcome, 'declined');
  assert.equal((await get('/api/vendor')).log.entries, before);
});

test('the gate refuses every dishonest visitor for the right reason', async (t) => {
  const { post, get } = await app(t);
  for (const [name, code] of [['nopass', 'HLM_1005'], ['reused', 'HLM_2004'], ['unapproved', 'HLM_3003'], ['altered', 'HLM_4003']]) {
    const r = await post(`/api/vendor/tests/${name}`);
    assert.deepEqual([r.outcome, r.code], ['refused', code], name);
  }
  assert.equal((await post('/api/vendor/log/check')).ok, true);
  assert.ok(!(await get('/api/operator')).requests.some((r) => r.test));
});

test('stopping or blocking a parent stops the agents below it', async (t) => {
  const { post, named } = await app(t);
  const root = await named('Purchasing lead');
  const scout = await named('Price scout');
  const ask = async () => {
    const r = await post('/api/operator/requests', { agent: scout.id, action: 'browse' });
    return post(`/api/operator/requests/${r.id}/decision`, { approve: true });
  };
  await post(`/api/vendor/agents/${root.id}/block`, { blocked: true });
  assert.equal((await ask()).code, 'HLM_6001');
  await post(`/api/vendor/agents/${root.id}/block`, { blocked: false });
  assert.equal((await ask()).outcome, 'admitted');
  await post(`/api/operator/agents/${root.id}/stop`);
  assert.equal((await ask()).code, 'HLM_6001');
  assert.equal((await named('Price scout')).status, 'parent');
});

test('closed actions, overspending and extra permissions are refused', async (t) => {
  const { get, post, named } = await app(t);
  const root = await named('Purchasing lead');
  const scout = await named('Price scout');
  const send = (body) => post('/api/operator/requests', { agent: root.id, ...body });
  await post('/api/vendor/actions/refund', { open: false });
  assert.equal((await send({ action: 'refund' })).code, 'HLM_7001');
  await post('/api/vendor/actions/refund', { open: true });
  assert.equal((await send({ action: 'refund' })).outcome, 'admitted');
  const over = await send({ action: 'order', amount: 500_01 });
  assert.equal(over.outcome, 'refused');
  assert.ok(!(await get('/api/vendor')).requests.some((r) => r.id === over.id), 'it never reached the vendor');
  assert.equal((await post('/api/operator/agents', { name: 'x', caps: ['order'], parent: scout.id })).status, 400);
  assert.equal((await post('/api/operator/agents', { name: 'x', caps: ['browse'], limit: -1 })).status, 400);
  const r = await post('/api/operator/requests', { agent: scout.id, action: 'order', amount: 1 });
  assert.equal((await post(`/api/operator/requests/${r.id}/decision`, { approve: true })).outcome, 'refused');
});

test('agents nest to the allowed depth', async (t) => {
  const { post, named } = await app(t);
  let parent = (await named('Price scout')).id;
  for (const name of ['third', 'fourth']) parent = (await post('/api/operator/agents', { name, caps: ['browse'], parent })).id;
  const r = await post('/api/operator/requests', { agent: parent, action: 'browse' });
  const done = await post(`/api/operator/requests/${r.id}/decision`, { approve: true });
  assert.equal(done.outcome, 'admitted', done.reason);
  assert.equal((await post('/api/operator/agents', { name: 'fifth', caps: ['browse'], parent })).status, 400);
});

test('private keys and names stay on the right side', async (t) => {
  const { get, base } = await app(t);
  const operator = JSON.stringify(await get('/api/operator'));
  const vendor = JSON.stringify(await get('/api/vendor'));
  for (const s of [operator, vendor]) assert.doesNotMatch(s, /"d":|priv|attestation"/);
  assert.doesNotMatch(vendor, /Sample operator/);
  assert.equal((await fetch(`${base}/shop/orders`, { method: 'POST' })).status, 401);
  assert.equal((await fetch(`${base}/api/operator/agents`, { method: 'POST', body: '{}' })).status, 415);
  assert.equal((await fetch(`${base}/server.mjs`)).status, 404);
  assert.match(await (await fetch(base)).text(), /Hallmark/);
});
