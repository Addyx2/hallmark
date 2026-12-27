import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { hallmark } from './helper.mjs';
import { createServer } from '../server.mjs';

const other = (code) => String((Number(code) + 1) % 1e6).padStart(6, '0');

test('an emailed code signs in once, from the sign-in that asked for it', async (t) => {
  const { post, get } = await hallmark(t);
  const a = await post('/api/session/code', { email: ' Ada@Example.com ' });
  const b = await post('/api/session/code', { email: 'bob@example.com' });
  assert.match(a.code, /^\d{6}$/);
  if (a.code !== b.code) assert.equal((await post('/api/session', { challenge: b.challenge, code: a.code })).status, 401);
  const inn = await post('/api/session', a);
  assert.equal(inn.status, 200);
  assert.equal((await get('/api/session', { cookie: inn.cookie })).account.email, 'ada@example.com');
  assert.equal((await post('/api/session', a)).status, 401, 'a code works once');
  for (const email of ['', 'x', 'a@b', 'a b@c.d', 7, 'a@b.c,d@e.f']) assert.equal((await post('/api/session/code', { email })).status, 400);
});

test('guessing a code and asking for many are both limited', async (t) => {
  const { post } = await hallmark(t);
  const a = await post('/api/session/code', { email: 'ada@example.com' });
  for (let i = 0; i < 5; i++) assert.equal((await post('/api/session', { challenge: a.challenge, code: other(a.code) })).status, 401);
  assert.equal((await post('/api/session', a)).status, 401, 'the right code no longer works');
  for (let i = 0; i < 4; i++) assert.equal((await post('/api/session/code', { email: 'ada@example.com' })).status, 200);
  assert.equal((await post('/api/session/code', { email: 'ada@example.com' })).status, 429);
  assert.equal((await post('/api/session/code', { email: 'bob@example.com' })).status, 200);
});

test('live mode emails the code and never shows it', async (t) => {
  const sent = [];
  const h = await hallmark(t, { preview: false, publicUrl: 'https://hallmark.example', sendMail: async (m) => { sent.push(m); } });
  const r = await h.post('/api/session/code', { email: 'ada@example.com' });
  assert.equal(r.code, undefined);
  assert.equal(sent[0].to, 'ada@example.com');
  const res = await fetch(`${h.base}/api/session`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-hallmark': '1' }, body: JSON.stringify({ challenge: r.challenge, code: sent[0].code }) });
  assert.match(res.headers.get('set-cookie'), /HttpOnly; SameSite=Lax; Max-Age=\d+; Secure/);
  const { token } = await res.json();
  assert.equal(token, undefined, 'only the cookie holds the session');
  const session = res.headers.get('set-cookie').split(';')[0].split('=')[1];
  assert.equal((await h.get('/api/account', { 'x-hallmark-session': session })).status, 401);
  assert.equal((await h.get('/api/account', { cookie: `hallmark_agentuser=${session}` })).status, 200);
  assert.equal((await h.post('/api/session/code', { email: 'a@b.co' }, { origin: 'https://evil.example' })).status, 403);
  await h.stop();
  assert.throws(() => createServer({ dir: h.dir, preview: true }), /live mode/, 'live data never opens in preview mode');
  assert.throws(() => createServer({ dir: h.dir }), /HALLMARK_URL/);
});

test('changes need the page’s own header and a session', async (t) => {
  const h = await hallmark(t);
  const me = await h.signIn();
  assert.equal((await me.post('/api/operator/samples', {}, { 'x-hallmark': '' })).status, 403);
  assert.equal((await h.post('/api/operator/samples')).status, 401);
  assert.equal((await h.get('/api/vendor')).status, 401);
  assert.equal((await fetch(`${h.base}/w/${me.me.workspace.id}/api/operator`)).status, 404);
});

test('one account never sees or touches another', async (t) => {
  const h = await hallmark(t);
  const ada = await h.signIn();
  const bob = await h.signIn('bob@example.com', 'Bob');
  await ada.post('/api/operator/samples');
  const s = await ada.get('/api/operator');
  assert.deepEqual([(await bob.get('/api/operator')).agents, (await bob.get('/api/vendor')).requests], [[], []]);
  assert.equal((await bob.post(`/api/operator/agents/${s.agents[0].id}/pause`, { paused: true })).status, 404);
  assert.equal((await bob.get(`/api/evidence/${s.requests.find((r) => r.evidence).id}`)).status, 404);
  const { sessions } = await ada.get('/api/account');
  assert.equal((await bob.post(`/api/account/sessions/${sessions[0].id}/end`)).status, 404);
  const { key } = await bob.post('/api/operator/agents', { name: 'Bob’s agent', caps: ['pages'], limit: 0 });
  assert.equal((await h.get('/v1/agents', { authorization: `Bearer ${key}` })).agents.length, 1);
  await bob.post('/api/vendor/places/pages', { mode: 'barricade' });
  assert.equal((await fetch(`${ada.home}/service/pages`)).status, 200);
  assert.equal((await fetch(`${bob.home}/service/pages`)).status, 401);
});

test('sessions can be seen and ended', async (t) => {
  const h = await hallmark(t);
  const one = await h.signIn();
  const two = await h.signIn();
  const three = await h.signIn();
  const { sessions } = await three.get('/api/account');
  assert.deepEqual([sessions.length, sessions.filter((s) => s.current).length], [3, 1]);
  assert.ok(!JSON.stringify(sessions).includes(three.cookie.split('=')[1]));
  await three.post('/api/account/sign-out');
  assert.equal((await three.get('/api/account')).status, 401);
  assert.equal((await one.post('/api/account/sessions/end-others')).ended, 1);
  assert.equal((await two.get('/api/account')).status, 401);
  assert.equal((await one.get('/api/account')).status, 200);
});

test('Google and GitHub sign in with a verified email only, back in the same browser', async (t) => {
  let emails = [{ email: 'ada@example.com', primary: true, verified: true }];
  const asked = [];
  const fake = async (url, init) => {
    asked.push([url, init]);
    const body = url.includes('access_token') || url.includes('/token') ? { access_token: 'at' } : url.endsWith('/emails') ? emails : url.includes('userinfo') ? { sub: 'g1', email: 'ada@example.com', email_verified: true, name: 'Ada' } : { id: 42, login: 'ada' };
    return new Response(JSON.stringify(body));
  };
  const h = await hallmark(t, { preview: false, publicUrl: 'https://hallmark.example', fetch: fake, providers: { google: { id: 'gid', secret: 'gs' }, github: { id: 'hid', secret: 'hs' } } });
  const begin = async (name, kind = 'agentuser') => {
    const r = await fetch(`${h.base}/auth/${name}?as=${kind}`, { redirect: 'manual' });
    return { to: new URL(r.headers.get('location')), cookie: r.headers.get('set-cookie').split(';')[0] };
  };
  const finish = async (name, state, cookie) => {
    const r = await fetch(`${h.base}/auth/${name}/callback?code=c&state=${state}`, { redirect: 'manual', headers: { cookie } });
    return { to: r.headers.get('location'), cookie: r.headers.getSetCookie().find((c) => /^hallmark_(vendor|agentuser)=/.test(c))?.split(';')[0] };
  };
  const g = await begin('google');
  const state = g.to.searchParams.get('state');
  assert.deepEqual([g.to.host, g.to.searchParams.get('code_challenge_method'), g.to.searchParams.get('redirect_uri')], ['accounts.google.com', 'S256', 'https://hallmark.example/auth/google/callback']);
  assert.equal((await finish('google', state, 'hallmark_state=x')).to, '/agentuser#sign-in-failed', 'another browser cannot finish it');
  const inn = await finish('google', state, g.cookie);
  assert.equal(inn.to, '/agentuser');
  assert.equal((await finish('google', state, g.cookie)).cookie, undefined, 'it finishes once');
  const me = await h.get('/api/session', { cookie: inn.cookie });
  const gh = await begin('github');
  const again = await finish('github', gh.to.searchParams.get('state'), gh.cookie);
  assert.equal((await h.get('/api/session', { cookie: again.cookie })).account.id, me.account.id, 'the same verified email is the same account');
  assert.ok(asked.some(([, i]) => i.body?.get?.('code_verifier')?.length === 43));
  const v = await begin('google', 'vendor');
  const vendor = await finish('google', v.to.searchParams.get('state'), v.cookie);
  assert.equal(vendor.to, '/vendor');
  const side = (await h.get('/api/session', { cookie: vendor.cookie })).account;
  assert.deepEqual([side.kind, side.email, side.id === me.account.id], ['vendor', 'ada@example.com', false], 'the vendor account is a separate one');
  assert.equal((await fetch(`${h.base}/auth/google?as=admin`, { redirect: 'manual' })).status, 400);
  emails = [{ email: 'eve@example.com', primary: true, verified: false }];
  const e = await begin('github');
  const bad = await finish('github', e.to.searchParams.get('state'), e.cookie);
  assert.equal(bad.to, '/agentuser#no-verified-email');
  assert.equal(bad.cookie, undefined);
});

test('everything is still there after a restart', async (t) => {
  const h = await hallmark(t);
  const me = await h.signIn();
  const { id, key } = await me.post('/api/operator/agents', { name: 'Buyer', caps: ['records', 'payments'], limit: 100_00 });
  const auth = { authorization: `Bearer ${key}` };
  await me.post(`/api/operator/agents/${id}/leash`, { askPlaces: ['records'], askAbove: null, perHour: 60, maxAgents: 1 });
  assert.equal((await h.post('/v1/requests', { place: 'payments', amount: 70_00 }, auth)).outcome, 'admitted');
  const waiting = await h.post('/v1/requests', { place: 'records' }, auth);
  await me.post('/api/vendor/places/search', { mode: 'closed' });
  const sealed = await me.post(`/api/operator/agents/${id}/seal`, { name: 'a.md', file: Buffer.from('# a\n').toString('base64') });
  const strip = ({ version, ...s }) => ({ ...s, log: undefined });
  const before = [strip(await me.get('/api/operator')), strip(await me.get('/api/vendor'))];

  await h.again();
  assert.deepEqual([strip(await me.get('/api/operator')), strip(await me.get('/api/vendor'))], before);
  assert.equal((await h.get('/v1/me', auth)).left_to_spend, 30_00, 'spending limits do not start again');
  assert.equal((await h.post('/v1/requests', { place: 'payments', amount: 30_01 }, auth)).outcome, 'refused');
  assert.equal((await me.post(`/api/operator/requests/${waiting.id}/decision`, { approve: true })).outcome, 'admitted');
  assert.equal((await me.post('/api/seals/check', { name: 'a.md', file: sealed.file })).status, 'genuine');
  assert.equal((await me.post('/api/vendor/log/check')).ok, true);
  const paid = before[0].requests.find((r) => r.evidence).id;
  assert.equal((await me.post('/api/evidence/check', await me.get(`/api/evidence/${paid}`))).ok, true);
  await me.post(`/api/vendor/agents/${id}/block`, { blocked: true });
  await h.again();
  await me.post(`/api/operator/agents/${id}/leash`, { askPlaces: [], askAbove: null, perHour: 60, maxAgents: 1 });
  assert.equal((await me.post('/api/operator/requests', { agent: id, action: 'records' })).code, 'HLM_6001', 'a block holds');
});

test('a request cut off by a restart is not sent twice and still counts as spent', async (t) => {
  const h = await hallmark(t);
  const me = await h.signIn();
  const { id } = await me.post('/api/operator/agents', { name: 'Buyer', caps: ['payments'], limit: 100_00 });
  await me.post('/api/operator/requests', { agent: id, action: 'payments', amount: 60_00 });
  await h.stop();
  const db = new Database(join(h.dir, 'hallmark.db'));
  const row = db.prepare("SELECT n, body FROM records WHERE kind = 'request'").get();
  db.prepare('UPDATE records SET body = ? WHERE n = ?').run(Buffer.from(JSON.stringify({ ...JSON.parse(row.body), outcome: 'sending' })), row.n);
  db.close();
  await h.again();
  const s = await me.get('/api/operator');
  assert.deepEqual([s.requests[0].outcome, s.agents[0].left, s.agents[0].spent], ['interrupted', 40_00, 60_00]);
});

test('a changed or shortened log stops the workspace from opening', async (t) => {
  for (const change of ["UPDATE log SET body = replace(body, 'HLM_1005', 'HLM_1003')", 'DELETE FROM log WHERE seq = (SELECT max(seq) FROM log)']) {
    const h = await hallmark(t);
    const me = await h.signIn();
    await me.post('/api/vendor/tests/nopass');
    await h.stop();
    const db = new Database(join(h.dir, 'hallmark.db'));
    assert.throws(() => db.exec(change), /append-only/);
    db.exec(`DROP TRIGGER log_no_change; DROP TRIGGER log_no_delete; ${change}`);
    db.close();
    await h.again();
    const r = await me.get('/api/vendor');
    assert.equal(r.status, 500);
    assert.match(r.error, /changed outside Hallmark/);
  }
});

test('keys, codes and sessions are not readable in the saved files', async (t) => {
  const h = await hallmark(t);
  const me = await h.signIn();
  const { key } = await me.post('/api/operator/agents', { name: 'Secretive', caps: ['pages'], limit: 0 });
  await h.stop();
  const files = readdirSync(h.dir).filter((f) => f.startsWith('hallmark.db'));
  const all = Buffer.concat(files.map((f) => readFileSync(join(h.dir, f)))).toString('latin1');
  for (const s of [key, key.slice(4), me.cookie.split('=')[1], '"d":']) assert.ok(!all.includes(s));
  assert.throws(() => createServer({ dir: h.dir, preview: true, secret: Buffer.alloc(32).toString('base64') }), /master key/);
});

test('a connection key can expire or be revoked', async (t) => {
  const h = await hallmark(t);
  const me = await h.signIn();
  const { id, key } = await me.post('/api/operator/agents', { name: 'A', caps: ['pages'], limit: 0, days: 30 });
  const auth = { authorization: `Bearer ${key}` };
  const { connection } = (await me.get('/api/operator')).agents[0];
  assert.equal(connection.expiresAt - connection.createdAt, 30 * 86400);
  assert.ok(key.startsWith(connection.hint));
  assert.equal((await h.get('/v1/me', auth)).status, 'active');
  const real = Date.now;
  t.after(() => { Date.now = real; });
  Date.now = () => real() + 31 * 86400_000;
  assert.match((await h.get('/v1/me', auth)).error, /expired/);
  Date.now = real;
  await me.post(`/api/operator/agents/${id}/key/revoke`);
  assert.equal((await h.get('/v1/me', auth)).error, 'This connection key is not valid.');
  assert.equal((await me.post(`/api/operator/agents/${id}/key`, { days: 7 })).status, 400);
});

test('a vendor and an agent user are separate accounts, each with its own page and side of the API', async (t) => {
  const h = await hallmark(t);
  const user = await h.signIn('ada@example.com', 'Ada');
  const vendor = await h.signIn('ada@example.com', '', 'vendor');
  assert.notEqual(user.me.account.id, vendor.me.account.id);
  assert.deepEqual([user.me.account.kind, vendor.me.account.kind], ['agentuser', 'vendor']);
  const both = `${user.cookie}; ${vendor.cookie}`;
  for (const [area, mine, other] of [['agentuser', 'operator', 'vendor'], ['vendor', 'vendor', 'operator']]) {
    const as = { cookie: both, 'x-hallmark-area': area };
    assert.equal((await h.get('/api/session', as)).account.kind, area);
    assert.equal((await h.get(`/api/${mine}`, as)).status, 200);
    assert.equal((await h.get(`/api/${other}`, as)).status, 403);
    assert.equal((await h.post(`/api/${other}/samples`, {}, as)).status, 403);
    assert.match(await (await fetch(`${h.base}/${area}`)).text(), new RegExp(`name="hallmark-area" content="${area}"`));
  }
  assert.equal((await h.get('/api/vendor', { cookie: user.cookie, 'x-hallmark-area': 'vendor' })).status, 401);
  assert.equal((await h.get('/api/vendor', { cookie: `hallmark_vendor=${user.cookie.split('=')[1]}` })).status, 401, 'one cookie cannot stand in for the other');
  assert.equal((await h.post('/api/session/code', { email: 'a@b.co', kind: 'admin' })).status, 400);
  const as = { cookie: vendor.cookie };
  await h.post('/api/vendor/samples', {}, as);
  const s = await h.get('/api/vendor', as);
  assert.ok(s.users.length && s.users.every((u) => u.kind !== 'user' || /^person_sample/.test(u.id)), 'the vendor does not answer for its visitors');
});

test('accounts saved before there were types become agent users and keep everything', async (t) => {
  const h = await hallmark(t);
  const me = await h.signIn();
  await me.post('/api/operator/samples');
  await h.stop();
  const db = new Database(join(h.dir, 'hallmark.db'));
  db.pragma('foreign_keys = OFF');
  db.exec(`CREATE TABLE a (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, created_at INTEGER NOT NULL) STRICT; INSERT INTO a SELECT id, email, name, created_at FROM accounts; DROP TABLE accounts; ALTER TABLE a RENAME TO accounts; ALTER TABLE codes DROP COLUMN kind;`);
  db.close();
  await h.again();
  const now = await me.asIs('/api/session');
  assert.deepEqual([now.account.id, now.account.kind], [me.me.account.id, 'agentuser']);
  assert.equal((await me.get('/api/operator')).agents.length, 3);
  assert.equal((await h.signIn('ada@example.com', '', 'vendor')).me.account.kind, 'vendor');
});
