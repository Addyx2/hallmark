import test from 'node:test';
import assert from 'node:assert/strict';
import { hallmark } from './helper.mjs';
import { levelOf, outsiderLevel, WINDOW } from '../security.mjs';
import { usageOf, heat } from '../public/usage.js';

const NOW = 2_000_000_000;
const visit = (o) => ({ at: NOW - 60, outcome: 'observed', ...o });
const level = (...visits) => levelOf({ visits }, NOW).level;

test('a level comes from what an agent proved and what it was refused for', () => {
  assert.equal(level(visit()), 'basic');
  assert.equal(level(visit({ outcome: 'admitted' })), 'good');
  assert.equal(level(visit({ outcome: 'admitted', signed: true })), 'strong');
  const over = visit({ outcome: 'refused', code: 'HLM_5001' });
  assert.equal(level(over, visit({ outcome: 'admitted', signed: true })), 'watch', 'one good visit does not hide a refusal');
  assert.equal(level(visit({ outcome: 'refused', code: 'HLM_2004' }), over), 'risk');
  assert.equal(level(visit({ flags: ['Many places in a minute'] })), 'watch');
  assert.equal(level(visit({ flags: ['First visit'] })), 'basic');
  assert.equal(level(visit({ outcome: 'refused', code: 'HLM_7001', closed: true })), 'basic', 'a closed place is the vendor’s choice');
  assert.equal(level(visit({ outcome: 'refused', code: 'HLM_6004' })), 'basic', 'a stale stop list is not the agent’s fault');
  assert.equal(level({ ...over, at: NOW - WINDOW - 1 }, visit()), 'basic', 'old trouble is forgotten');
  assert.equal(levelOf({ visits: [over], stopped: 'You blocked it.' }, NOW).level, 'stopped');
  assert.deepEqual([outsiderLevel({ known: true, refused: 2 }).level, outsiderLevel({ refused: 0 }).level, outsiderLevel({ refused: 1 }).level], ['basic', 'watch', 'risk']);
});

test('usage adds up by place, time of day and agent user', () => {
  const at = new Date(2026, 5, 1, 10).getTime() / 1000;
  const row = (o) => ({ at, place: 'a', observed: 0, admitted: 0, refused: 0, identified: 0, ...o });
  const u = usageOf([
    row({ who: 'x', user: 'p1', observed: 3, identified: 3 }), row({ who: 'x', user: 'p1', place: 'wall', admitted: 1 }),
    row({ who: 'y', user: 'p1', place: 'b', observed: 1, identified: 1 }), row({ who: 'z', user: 'p2', place: 'wall', refused: 1 }), row({ who: 'unknown', observed: 4 }),
  ], [{ id: 'a' }, { id: 'b' }]);
  assert.deepEqual([u.visits, u.identified, u.agents, u.further, u.users.length], [8, 4, 2, 1, 1]);
  assert.deepEqual([u.grid[0].parts[3], u.grid[0].visits, u.grid[0].agents, u.grid[1].visits], [7, 7, 1, 1]);
  assert.deepEqual([u.users[0].agents, u.users[0].visits, u.users[0].favourite], [2, 4, 'a']);
  assert.deepEqual([0, 1, 4, 8].map((n) => heat(n, 8)), [0, 1, 2, 4]);
});

async function vendor(t) {
  const h = await hallmark(t);
  const me = await h.signIn('shop@example.com', 'Shop', 'vendor');
  await me.post('/api/vendor/samples');
  const state = () => me.get('/api/vendor');
  const agent = async (n) => (await state()).users.flatMap((u) => u.agents).find((a) => a.name === n);
  return { h, me, state, agent };
}

test('the vendor sees every agent user and the level of each agent', async (t) => {
  const { me, state, agent } = await vendor(t);
  const { users } = await state();
  assert.equal(users.filter((u) => u.kind === 'user').length, 4);
  assert.deepEqual(await Promise.all(['Booking agent', 'Itinerary agent', 'Reading agent', 'Basket agent', 'Research agent'].map(async (n) => (await agent(n)).level)), ['strong', 'good', 'basic', 'watch', 'watch']);
  await me.post('/api/vendor/tests/copied');
  const after = (await state()).users;
  assert.equal(after.find((u) => u.kind === 'test').agents[0].level, 'risk');
  assert.ok(after.filter((u) => u.kind === 'user').every((u) => u.agents.every((a) => a.level !== 'risk')), 'a copied pass is not held against the agent it was taken from');
});

test('blocking an agent user stops all of its agents and nobody else’s', async (t) => {
  const { h, me, state } = await vendor(t);
  const block = (user, blocked) => me.post('/api/vendor/users/block', { user, blocked });
  assert.equal((await block('person_nobody', true)).status, 404);
  assert.equal((await block('person_sample_2', 'yes')).status, 400);
  await block('person_sample_2', true);
  const levels = async () => Object.fromEntries((await state()).users.map((u) => [u.id, new Set(u.agents.map((a) => a.level))]));
  assert.deepEqual([...(await levels()).person_sample_2], ['stopped']);
  assert.ok(!(await levels()).person_sample_3.has('stopped'));
  const { agents } = await me.get('/api/operator');
  const go = async (n) => me.post('/api/operator/requests', { agent: agents.find((a) => a.name === n).id, action: 'payments', amount: 1_00 });
  assert.equal((await go('Trip planner')).code, 'HLM_6001');
  assert.equal((await go('Shopping assistant')).outcome, 'admitted');
  await h.again();
  assert.equal((await go('Trip planner')).code, 'HLM_6001', 'still blocked after a restart');
  await block('person_sample_2', false);
  assert.equal((await go('Trip planner')).outcome, 'admitted');
});

test('usage counts survive a restart, skip tests and outlast the visitor list', async (t) => {
  const { h, me, state } = await vendor(t);
  const sum = async () => (await state()).usage.reduce((n, u) => n + u.observed + u.admitted + u.refused, 0);
  const d = await state();
  const before = await sum();
  assert.equal(before, d.requests.filter((r) => !r.test).length);
  await me.post('/api/vendor/freeroam/visitor');
  assert.equal(await sum(), before);
  for (let i = 0; i < 205; i++) await (await fetch(`${me.home}/service/pages`)).text();
  assert.equal((await state()).requests.filter((r) => r.outside).length, 200);
  assert.equal(await sum(), before + 205);
  await h.again();
  assert.equal(await sum(), before + 205);
});

test('nobody can name someone else as the owner of an agent', async (t) => {
  const h = await hallmark(t);
  const me = await h.signIn();
  await me.post('/api/operator/agents', { name: 'Sly', caps: ['pages'], limit: 0, person: 'person_sample', owner: 'person_sample' });
  const { agents, person } = await me.get('/api/operator');
  await me.post('/api/operator/requests', { agent: agents[0].id, action: 'pages' });
  assert.equal((await me.get('/api/vendor')).users[0].id, person.id);
});

test('every file a page loads is served', async (t) => {
  const h = await hallmark(t);
  const seen = new Set(['app.js']);
  for (const file of seen) {
    const r = await fetch(`${h.base}/app/${file}`);
    assert.equal(r.status, 200, file);
    for (const [, next] of (await r.text()).matchAll(/from '\.\/([\w.]+)'/g)) seen.add(next);
  }
  assert.ok(seen.has('usage.js'));
});
