import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createControl } from '../server.mjs';

const CURRENT = '2026-07-28';
const VERSION = 'io.modelcontextprotocol/protocolVersion';

async function app(t) {
  const c = createControl({ port: 0 });
  const port = await c.start();
  const base = `http://127.0.0.1:${port}`;
  t.after(() => c.close());
  const get = async (p, headers = {}) => { const r = await fetch(base + p, { headers }); return { status: r.status, ...(await r.json()) }; };
  const post = async (p, body = {}, headers = {}) => {
    const r = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
    const text = await r.text();
    return { status: r.status, ...(text ? JSON.parse(text) : {}) };
  };
  const state = () => get('/api/operator');
  const { id, key } = await post('/api/operator/agents', { name: 'Connected', caps: ['pages', 'records', 'payments', 'delete'], limit: 300_00 });
  const auth = { authorization: `Bearer ${key}` };
  const mcp = (method, params = {}, headers = {}) => post('/mcp', { jsonrpc: '2.0', id: 1, method, params: { ...params, _meta: { [VERSION]: CURRENT } } }, {
    ...auth, 'mcp-protocol-version': CURRENT, 'mcp-method': method, ...(params.name ? { 'mcp-name': params.name } : {}), ...headers,
  });
  const tool = async (name, args = {}) => {
    const { result } = await mcp('tools/call', { name, arguments: args });
    return result.isError ? { error: result.content[0].text } : result.structuredContent;
  };
  return { port, base, get, post, state, id, key, auth, mcp, tool };
}

test('MCP follows the current version and still answers older clients', async (t) => {
  const { post, mcp, auth, base, get } = await app(t);
  const d = await mcp('server/discover');
  assert.equal(d.result.resultType, 'complete');
  assert.ok(d.result.supportedVersions.includes(CURRENT) && d.result.capabilities.tools && d.result.ttlMs);
  assert.equal((await mcp('tools/list')).result.tools.length, 10);
  for (const [headers, status, code] of [[{ 'mcp-method': 'x' }, 400, -32020], [{ 'mcp-protocol-version': '2025-11-25' }, 400, -32020], [{ 'mcp-name': 'x' }, 400, -32020]]) {
    const r = await mcp('tools/call', { name: 'who_am_i' }, headers);
    assert.deepEqual([r.status, r.error.code], [status, code]);
  }
  assert.ok((await mcp('tools/call', { name: 'who_am_i' }, { 'mcp-name': '=?base64?d2hvX2FtX2k=?=' })).result);
  const nope = await mcp('nothing/here');
  assert.deepEqual([nope.status, nope.error.code], [404, -32601]);
  const future = await post('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { [VERSION]: '2099-01-01' } } }, { ...auth, 'mcp-protocol-version': '2099-01-01', 'mcp-method': 'tools/list' });
  assert.deepEqual([future.status, future.error.code, future.error.data.supported[0]], [400, -32022, CURRENT]);
  const old = await post('/mcp', { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'older' } } }, auth);
  assert.equal(old.result.protocolVersion, '2025-06-18');
  assert.equal((await post('/mcp', { jsonrpc: '2.0', method: 'notifications/initialized' }, auth)).status, 202);
  assert.equal((await post('/mcp', { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { ...auth, 'mcp-protocol-version': '2025-06-18' })).result.tools.length, 10);
  assert.equal((await fetch(`${base}/mcp`, { headers: auth })).status, 405);
  assert.equal((await get('/api/operator')).agents.at(-1).connection.client, 'older');
});

test('a connection needs its own key, and web pages elsewhere are refused', async (t) => {
  const { mcp, post, get, state, id, key, auth } = await app(t);
  const list = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
  assert.equal((await post('/mcp', list)).status, 401);
  assert.equal((await post('/mcp', list, { authorization: `Bearer hmk_${'A'.repeat(43)}` })).status, 401);
  assert.equal((await mcp('tools/list', {}, { origin: 'https://evil.example' })).status, 403);
  assert.equal((await get('/v1/me', { ...auth, origin: 'https://evil.example' })).status, 403);
  assert.ok(!JSON.stringify(await state()).includes(key), 'a key is never shown again');
  const next = await post(`/api/operator/agents/${id}/key`, { via: 'api' });
  assert.equal((await get('/v1/me', auth)).status, 401, 'the old key stops working');
  assert.equal((await get('/v1/me', { authorization: `Bearer ${next.key}` })).id, id);
  await post(`/api/operator/agents/${id}/remove`);
  assert.equal((await get('/v1/me', { authorization: `Bearer ${next.key}` })).status, 401);
});

test('a root agent runs its sub-agents over MCP but cannot approve for its person', async (t) => {
  const { tool, state, post, id } = await app(t);
  const sub = await tool('add_sub_agent', { name: 'Helper', permissions: ['records', 'payments'] });
  assert.equal((await tool('who_am_i')).imprint.covers[0], sub.id, 'the Imprint covers it');
  assert.match((await tool('add_sub_agent', { name: 'x', permissions: ['docs'] })).error, /parent lacks/);
  const asked = await tool('request', { agent: sub.id, place: 'records' });
  assert.equal(asked.waiting_for, 'you');
  assert.equal((await tool('decide_request', { request: asked.id, approve: true })).outcome, 'admitted');

  // Above £100 the Leash asks the person too, after the root agent.
  const big = await tool('request', { agent: sub.id, place: 'payments', amount: 150_00 });
  assert.equal((await tool('decide_request', { request: big.id, approve: true })).waiting_for, 'your responsible person');
  assert.match((await tool('decide_request', { request: big.id, approve: true })).error, /responsible person/);
  assert.equal((await post(`/api/operator/requests/${big.id}/decision`, { approve: true })).outcome, 'admitted');
  const own = await tool('request', { place: 'delete' });
  assert.equal(own.waiting_for, 'your responsible person');
  assert.match((await tool('decide_request', { request: own.id, approve: true })).error, /responsible person/);

  assert.deepEqual((await tool('trackline', { agent: sub.id })).stops.map((s) => s.place), ['payments', 'records']);
  const other = (await state()).agents.find((a) => a.name === 'Research agent');
  const theirs = (await state()).requests.find((r) => r.agent !== id && r.waitsOn === 'root');
  assert.match((await tool('request', { agent: other.id, place: 'pages' })).error, /not one of yours/);
  assert.match((await tool('decide_request', { request: theirs.id, approve: true })).error, /does not exist/);
  assert.match((await tool('remove_sub_agent', { agent: id })).error, /Only your responsible person/);
  assert.match((await tool('who_am_i', { leash: 1 })).error, /Unknown field/);
  await post(`/api/operator/agents/${id}/pause`, { paused: true });
  assert.match((await tool('request', { place: 'pages' })).error, /only look/);
  assert.equal((await tool('who_am_i')).status, 'paused');
  await post(`/api/operator/agents/${id}/pause`, { paused: false });
  assert.equal((await tool('request', { place: 'pages' })).outcome, 'observed');
});

test('the API does the same things as MCP', async (t) => {
  const { get, post, auth } = await app(t);
  assert.equal((await get('/v1/me', auth)).leash.ask_person_above, 100_00);
  const sub = await post('/v1/agents', { name: 'Helper', permissions: ['pages', 'records'] }, auth);
  const r = await post('/v1/requests', { agent: sub.id, place: 'records' }, auth);
  assert.equal((await post(`/v1/requests/${r.id}/decision`, { approve: true }, auth)).outcome, 'admitted');
  assert.equal((await get(`/v1/requests/${r.id}`, auth)).outcome, 'admitted');
  assert.equal((await get(`/v1/trackline?agent=${sub.id}`, auth)).stops.length, 1);
  assert.equal((await post(`/v1/agents/${sub.id}/remove`, {}, auth)).removed, 1);
  assert.equal((await get('/v1/agents', auth)).agents.length, 1);
  assert.equal((await post('/v1/requests', {}, auth)).status, 400);
});

test('the Leash limits how much an agent does', async (t) => {
  const { tool, post, id } = await app(t);
  const leash = { askPlaces: [], askAbove: null, perHour: 2, maxAgents: 1 };
  assert.equal((await post(`/api/operator/agents/${id}/leash`, leash)).ok, true);
  assert.ok((await tool('add_sub_agent', { name: 'a', permissions: ['pages'] })).id);
  assert.match((await tool('add_sub_agent', { name: 'b', permissions: ['pages'] })).error, /allows 1/);
  assert.equal((await tool('request', { place: 'delete' })).outcome, 'admitted');
  assert.equal((await tool('request', { place: 'pages' })).outcome, 'observed');
  assert.match((await tool('request', { place: 'pages' })).error, /2 requests an hour/);
  assert.equal((await post(`/api/operator/agents/${id}/leash`, { ...leash, perHour: 0 })).status, 400);
});

test('Grants only ever narrow on the way down', async (t) => {
  const { tool, post, state, id } = await app(t);
  const sub = await tool('add_sub_agent', { name: 'Payer', permissions: ['records', 'payments'], limit: 50_00 });
  const deep = await tool('add_sub_agent', { name: 'Deep', parent: sub.id, permissions: ['records', 'payments'] });
  const pay = async (agent, amount) => { const r = await tool('request', { agent, place: 'payments', amount }); return tool('decide_request', { request: r.id, approve: true }); };
  assert.equal((await pay(deep.id, 40_00)).outcome, 'admitted');
  assert.match((await pay(sub.id, 10_01)).reason, /Grants/);
  assert.equal((await pay(sub.id, 10_00)).outcome, 'admitted');
  const grants = (a, body) => post(`/api/operator/agents/${a}/grants`, body);
  assert.equal((await grants(deep.id, { caps: ['records', 'delete'] })).status, 400);
  assert.equal((await grants(id, { caps: ['records', 'docs'] })).status, 400, 'not in the Imprint');
  await grants(id, { caps: ['records'] });
  const now = (await state()).agents;
  assert.deepEqual([sub.id, deep.id].map((x) => now.find((a) => a.id === x).caps), [['records'], ['records']]);
  assert.equal((await tool('request', { place: 'payments', amount: 1 })).outcome, 'refused');
  await grants(id, { caps: ['records', 'payments'] });
  assert.deepEqual((await state()).agents.find((a) => a.id === sub.id).caps, ['records'], 'widening is never automatic');
});

test('renewing an Imprint withdraws the old one', async (t) => {
  const { post, state, id, tool } = await app(t);
  const before = (await state()).agents.find((a) => a.id === id).imprint;
  assert.equal((await post(`/api/operator/agents/${id}/imprint`, { caps: ['pages', 'docs', 'records'], limit: 10_00 })).ok, true);
  const a = (await state()).agents.find((x) => x.id === id);
  assert.notEqual(a.imprint.id, before.id);
  assert.deepEqual([a.caps, a.left], [['docs', 'pages', 'records'], 10_00]);
  assert.equal((await tool('request', { place: 'records' })).outcome, 'admitted');
});

test('removing an agent takes everything below it and keeps the history', async (t) => {
  const { state, post } = await app(t);
  const root = (await state()).agents[0];
  await post(`/api/operator/agents/${root.id}/remove`);
  const s = await state();
  assert.ok(s.agents.slice(0, 3).every((a) => a.removed));
  assert.ok(s.requests.filter((r) => r.agent === root.id || r.chain[0].id === root.id).every((r) => r.outcome !== 'waiting'));
  assert.ok(s.requests.some((r) => r.receipt), 'the Trackline stays');
  assert.equal((await post(`/api/operator/agents/${root.id}/pause`, { paused: false })).status, 404);
});

test('seals name the agent and person, and show when a file changed', async (t) => {
  const { tool, post, id } = await app(t);
  const b64 = (s) => Buffer.from(s).toString('base64');
  const sub = await tool('add_sub_agent', { name: 'Writer', permissions: ['pages'] });
  const s = await tool('seal_file', { agent: sub.id, name: 'note.md', file: b64('# Hello\n') });
  const check = (file, extra) => post('/api/seals/check', { name: 'note.md', file, ...extra });
  const v = await check(s.file);
  assert.deepEqual([v.status, v.agents, v.withdrawn], ['genuine', ['Connected', 'Writer'], false]);
  const text = Buffer.from(s.file, 'base64').toString();
  assert.equal((await check(b64(text.replace('Hello', 'Hullo')))).status, 'changed');
  const bare = await check(b64('# Hello\n'));
  assert.deepEqual([bare.status, bare.known.agents], ['none', ['Connected', 'Writer']], 'the register remembers the contents');
  assert.match((await tool('seal_file', { name: 'note.md', file: s.file })).error, /already has a seal/);
  const loose = await tool('seal_file', { name: 'a.csv', file: b64('a,b') });
  assert.deepEqual([loose.inside, loose.name], [false, 'a.csv.seal']);
  assert.equal((await check(b64('a,b'), { seal: Buffer.from(loose.file, 'base64').toString() })).status, 'genuine');
  await post(`/api/operator/agents/${id}/remove`);
  assert.equal((await check(s.file)).withdrawn, true);
  for (const file of ['', 'not base64!', 7]) assert.equal((await check(file)).status, 400);
});

test('outside agents are recognised at Freeroam but still need a pass at a barricade', async (t) => {
  const { base, get, post, port } = await app(t);
  const signed = await post('/api/vendor/freeroam/visitor', { signed: true });
  assert.deepEqual([signed.outcome, signed.identified], ['observed', true]);
  await post('/api/vendor/providers', { origin: 'https://signed-agent.example', on: false });
  assert.equal((await post('/api/vendor/freeroam/visitor', { signed: true })).identified, false, 'the vendor chooses who to recognise');
  assert.equal((await fetch(`${base}/service/docs`)).status, 200);
  assert.equal((await fetch(`${base}/service/records`)).status, 401);
  // A bad signature header must never crash or block Freeroam.
  const status = await new Promise((resolve, reject) => {
    http.get({ port, path: '/service/docs', headers: { signature: 'x', 'signature-input': '((', 'signature-agent': '?' } }, (r) => { r.resume(); resolve(r.statusCode); }).on('error', reject);
  });
  assert.equal(status, 200);
  const seen = (await get('/api/vendor')).requests.filter((r) => r.outside);
  assert.deepEqual(seen.map((r) => r.outcome).sort(), ['observed', 'observed', 'refused']);
});

test('overlapping requests keep their own log entries', async (t) => {
  const { tool, get } = await app(t);
  const out = await Promise.all(['pages', 'records', 'pages', 'records', 'payments', 'pages'].map((place) => tool('request', { place, ...(place === 'payments' ? { amount: 1 } : {}) })));
  assert.deepEqual(out.map((r) => r.outcome), ['observed', 'admitted', 'observed', 'admitted', 'admitted', 'observed']);
  assert.equal(new Set(out.map((r) => r.log_entry)).size, 6);
  assert.equal((await get('/api/vendor')).requests.filter((r) => r.outside).length, 0);
});

test('a vendor can ask for signed requests, but not stop asking for payments', async (t) => {
  const { post, tool } = await app(t);
  assert.equal((await post('/api/vendor/places/records', { signed: true })).id, 'records');
  assert.equal((await tool('request', { place: 'records' })).outcome, 'admitted');
  assert.equal((await post('/api/vendor/places/payments', { signed: false })).status, 400);
});
