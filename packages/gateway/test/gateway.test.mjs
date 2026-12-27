import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { generateKeyPairSync } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { jwsParse, jwsSign, jkt, kid } from '@pascaal/hallmark';
import {
  Gateway, RevocationStore, signRevocation, AuditLog, verifyEntries, verifyCheckpoint, verifyProvenance,
  issueAttestation, issueRootPassport, spawnPassport, approveRequest, provePossession, PASSPORT_TYP,
} from '../src/index.js';
import { merkleRoot, merkleProof, verifyMerkleProof } from '../src/audit.js';

const T = 1772323200;
const AUD = 'https://gw.test/';
const pair = (type = 'ed25519', opt) => {
  const k = generateKeyPairSync(type, opt);
  return { priv: k.privateKey.export({ format: 'jwk' }), pub: k.publicKey.export({ format: 'jwk' }) };
};
const ec = () => pair('ec', { namedCurve: 'P-256' });
const budget = (o = {}) => ({ req: 10, tin: 1000, tout: 1000, cost: 100, conc: 4, depth: 3, wid: 2, ...o });
const small = (o = {}) => budget({ req: 2, tin: 100, tout: 100, cost: 10, conc: 1, depth: 2, ...o });
const code = (c) => (e) => { assert.equal(e.code, c, e.message); return true; };
const policy = {
  id: 'P', v: 1, maxDepth: 4, maxTtlSec: 120, revocation: 'strict',
  capabilities: {
    pay: { methods: ['POST'], pathPrefixes: ['/pay'], profiles: ['std'] },
    read: { methods: ['GET'], pathPrefixes: ['/docs'], profiles: ['std'] },
  },
};

function world(o = {}) {
  const w = { idp: ec(), ca: ec(), root: pair(), child: pair(), auditKey: pair(), now: T };
  w.audit = new AuditLog({ signingKey: w.auditKey.priv, tenant: 'acme', file: o.file });
  w.gw = new Gateway({
    tenant: 'acme', audience: AUD, idpKeys: [w.idp.pub], policies: [policy], revocation: new RevocationStore([w.ca.pub]),
    audit: w.audit, clock: () => w.now,
  });
  w.manifest = (v, body = {}) => signRevocation(w.ca.priv, { v, iat: w.now, exp: w.now + 60, ...body });
  w.gw.applyRevocation(w.manifest(1));
  w.attest = (over = {}) => issueAttestation({
    idpKey: w.idp.priv, issuer: 'https://idp.test/', human: 'usr_1', audience: AUD, tenant: 'acme', agentKey: w.root.pub,
    spid: 'spid://acme/root', caps: ['pay', 'read'], policy: { id: 'P', v: 1 }, budget: budget(), amr: ['hwk', 'user_presence'], now: w.now, ...over,
  });
  w.at = w.attest(o.attestation);
  w.gw.registerAttestation(w.at);
  w.rootPass = (over = {}) => issueRootPassport({ attestation: w.at, agentKey: w.root.priv, profile: 'std', budget: small({ req: 4 }), now: w.now, ...over });
  w.spawn = (parent, over = {}) => spawnPassport({
    parent, parentKey: w.root.priv, agentKey: w.child.priv, spid: 'spid://acme/child', profile: 'std', caps: ['pay'],
    budget: small({ req: 1, cost: 5, tin: 10, tout: 10, depth: 1, wid: 1 }), now: w.now, ttl: 30, ...over,
  });
  return w;
}
const ok = (w, passport, req = pay) => ({ ...req, approvalJws: approveRequest({ rootKey: w.root.priv, passport, now: w.now, ...req }) });
const reg = (w) => { const p = w.rootPass(); w.gw.registerRoot(p, w.root.pub); return p; };
const pay = { method: 'POST', path: '/pay' };
/** Re-sign altered claims, as a dishonest holder of the key could. */
const forge = (key, jws, change) => {
  const c = structuredClone(jwsParse(jws).payload); change(c);
  return jwsSign('EdDSA', key, { typ: PASSPORT_TYP, kid: kid(key) }, c).jws;
};

test('a delegated agent traces to its human, online and offline', () => {
  const w = world();
  const p = reg(w);
  const s = w.spawn(p);
  const id = w.gw.registerSpawn({ parent: p, ...s, key: w.child.pub });
  const r = w.gw.verify(s.passport, ok(w, s.passport));
  assert.deepEqual([r.human.sub, r.level, r.capability, r.claims.hlm.depth], ['usr_1', '1D', 'pay', 2]);
  const report = verifyProvenance(JSON.parse(JSON.stringify(w.gw.exportProvenance(id))), { idpKeys: [w.idp.pub], auditKeys: [w.auditKey.pub], tenant: 'acme' });
  assert.equal(report.level, '2');
  assert.deepEqual(report.agents.map((a) => a.spid), ['spid://acme/root', 'spid://acme/child']);
  assert.deepEqual(report.receipts.map((e) => e.event), ['session.accepted', 'passport.accepted']);
});

test('the root agent cannot exceed the human grant', () => {
  const w = world({ attestation: { caps: ['read'] } });
  const p = w.rootPass();
  for (const [change, c] of [
    [(x) => { x.hlm.caps = ['pay']; }, 'HLM_4012'],
    [(x) => { x.hlm.budget.cost = 101; }, 'HLM_5001'],
    [(x) => { delete x.hlm.budget.cost; }, 'HLM_1005'],
    [(x) => { x.azp = 'usr_2'; }, 'HLM_4006'],
    [(x) => { x.hlm.root.iss = 'https://evil/'; }, 'HLM_4002'],
  ]) assert.throws(() => w.gw.registerRoot(forge(w.root.priv, p, change), w.root.pub), code(c));
  const thief = pair();
  assert.throws(() => w.gw.registerRoot(forge(thief.priv, p, () => {}), thief.pub), code('HLM_4002'));
  assert.equal(w.gw.keys.size, 0, 'refused registrations install no keys');
});

test('approval must be live, trusted and made in person', () => {
  const w = world({ attestation: { ttl: 20 } });
  assert.throws(() => w.rootPass(), code('HLM_4003'));
  const p = w.rootPass({ ttl: 20 });
  w.gw.registerRoot(p, w.root.pub);
  w.now += 20;
  w.gw.applyRevocation(w.manifest(2));
  assert.throws(() => w.gw.verify(p, pay), code('HLM_2001'));
  assert.throws(() => w.gw.registerAttestation(w.attest({ amr: ['pwd'] })), code('HLM_1005'));
  assert.throws(() => w.gw.registerAttestation(w.attest({ idpKey: ec().priv })), code('HLM_1001'));
});

test('spawning needs the parent signature for that exact child', () => {
  const w = world();
  const p = reg(w);
  const s = w.spawn(p);
  const attack = (over) => w.gw.registerSpawn({ parent: p, ...s, key: w.child.pub, ...over });
  // An attacker with a copied parent passport but not the parent key.
  const other = w.spawn(p, { parentKey: w.child.priv });
  assert.throws(() => attack(other), code('HLM_1001'));
  assert.throws(() => attack({ authorization: w.spawn(p).authorization }), code('HLM_4005'));
  for (const [change, c] of [
    [(x) => { x.hlm.caps = ['admin', 'pay']; }, 'HLM_4012'],
    [(x) => { x.exp += 100; }, 'HLM_2003'],
    [(x) => { x.azp = 'usr_2'; }, 'HLM_4006'],
    [(x) => { x.hlm.budget.req = 9; }, 'HLM_5001'],
    [(x) => { x.hlm.budget.depth = 2; }, 'HLM_5004'],
  ]) assert.throws(() => attack({ passport: forge(w.child.priv, s.passport, change) }), code(c));
  attack({});
  assert.throws(() => attack({}), code('HLM_4010'));
});

test('a registered agent cannot re-sign its session with wider powers', () => {
  const w = world();
  const p = reg(w);
  const s = w.spawn(p);
  w.gw.registerSpawn({ parent: p, ...s, key: w.child.pub });
  const wide = forge(w.child.priv, s.passport, (c) => { c.hlm.caps = ['pay', 'read']; });
  assert.throws(() => w.gw.verify(wide, ok(w, wide, { method: 'GET', path: '/docs' })), code('HLM_4003'));
});

test('budgets are disjoint from the human down', () => {
  const w = world();
  const p = reg(w); // 4 of 10 requests
  w.gw.registerSpawn({ parent: p, ...w.spawn(p, { budget: small({ req: 3, cost: 5, tin: 10, tout: 10, depth: 1, conc: 0 }) }), key: w.child.pub });
  assert.throws(() => w.gw.registerSpawn({ parent: p, ...w.spawn(p, { budget: small({ req: 2, cost: 1, tin: 1, tout: 1, depth: 1, conc: 0 }) }), key: w.child.pub }), code('HLM_5003'));
  w.gw.registerRoot(w.rootPass(), w.root.pub);
  assert.throws(() => w.gw.registerRoot(w.rootPass(), w.root.pub), code('HLM_5003'));
  const id = jwsParse(p).payload.sub;
  assert.deepEqual(w.gw.charge(id, { req: 1, cost: 6 }).over, ['cost']);
  assert.throws(() => w.gw.verify(p, pay), code('HLM_5002'));
  assert.throws(() => w.gw.charge(id, { cost: -5 }), code('HLM_1005'));
});

test('proof of possession is bound to passport, request, key and time', () => {
  const w = world();
  const attempt = (proof, bind = w.root.pub) => {
    const p = w.rootPass({ bindKey: bind, budget: small({ req: 1, tin: 1, tout: 1, cost: 1, conc: 0 }) });
    w.gw.registerRoot(p, w.root.pub);
    return w.gw.verify(p, { ...pay, ...proof(p) });
  };
  const prove = (p, o = {}) => ({ popJws: provePossession({ key: w.root.priv, passport: p, now: T, ...pay, ...o }) });
  attempt((p) => prove(p));
  attempt(() => ({ tlsCertJkt: jkt(w.root.pub) }));
  assert.throws(() => attempt(() => ({})), code('HLM_8001'));
  assert.throws(() => attempt((p) => prove(p, { path: '/pay/other' })), code('HLM_8002'));
  assert.throws(() => attempt((p) => prove(p, { now: T - 31 })), code('HLM_8002'));
  assert.throws(() => attempt((p) => prove(p), w.child.pub), code('HLM_8002'));
});

test('revocation is signed, moves forward only, and fails closed', () => {
  const w = world();
  const p = reg(w);
  assert.throws(() => w.gw.applyRevocation({ ...w.manifest(2), sessions: ['x'] }), code('HLM_1003'));
  w.gw.applyRevocation(w.manifest(3, { attestations: [jwsParse(w.at).payload.jti] }));
  assert.throws(() => w.gw.applyRevocation(w.manifest(2)), code('HLM_6004'));
  assert.throws(() => w.gw.verify(p, pay), code('HLM_6003'));
  const x = world();
  const q = reg(x);
  x.now += 31;
  assert.throws(() => x.gw.verify(q, pay), code('HLM_6004'));
});

test('the root agent must approve each request made below it', () => {
  const attempt = (make, options) => {
    const w = world();
    Object.assign(w.gw, options);
    const p = reg(w);
    const s = w.spawn(p);
    const id = w.gw.registerSpawn({ parent: p, ...s, key: w.child.pub });
    const approvalJws = make(w, s.passport, p);
    return { r: w.gw.verify(s.passport, { ...pay, approvalJws }), w, id };
  };
  const sign = (o = {}) => (w, passport) => approveRequest({ rootKey: w.root.priv, passport, now: w.now, ...pay, ...o });
  const { r, w, id } = attempt(sign());
  assert.ok(r.approvedBy);
  const trust = { idpKeys: [w.idp.pub], auditKeys: [w.auditKey.pub] };
  assert.equal(verifyProvenance(w.gw.exportProvenance(id), trust).receipts.at(-1).approvedBy, r.approvedBy);
  assert.throws(() => attempt(() => undefined), code('HLM_3003'));
  assert.throws(() => attempt(sign({ path: '/pay/more' })), code('HLM_4005'));
  assert.throws(() => attempt(sign({ now: T - 31 })), code('HLM_4005'));
  const old = world();
  const p = reg(old);
  const s = old.spawn(p, { ttl: 60 });
  old.gw.registerSpawn({ parent: p, ...s, key: old.child.pub });
  const stale = ok(old, s.passport);
  old.now += 31;
  old.gw.applyRevocation(old.manifest(2));
  assert.throws(() => old.gw.verify(s.passport, stale), code('HLM_2001'));
  assert.throws(() => attempt((x, passport) => approveRequest({ rootKey: x.child.priv, passport, now: T, ...pay })), code('HLM_4005'));
  assert.throws(() => attempt((x, _, p) => approveRequest({ rootKey: x.root.priv, passport: x.spawn(p).passport, now: T, ...pay })), code('HLM_4005'));
  attempt(() => undefined, { rootApproval: false });
});

test('revoking an ancestor stops the agents below it', () => {
  for (const [body, c] of [
    [(p) => ({ sessions: [jwsParse(p).payload.sub] }), 'HLM_6002'],
    [(p, w) => ({ keys: [jkt(w.root.pub)] }), 'HLM_6001'],
  ]) {
    const w = world();
    const p = reg(w);
    const s = w.spawn(p);
    w.gw.registerSpawn({ parent: p, ...s, key: w.child.pub });
    w.gw.applyRevocation(w.manifest(2, body(p, w)));
    assert.throws(() => w.gw.verify(s.passport, pay), code(c));
  }
});

test('routes match on segment boundaries and ambiguous paths are refused', () => {
  for (const path of ['/payroll', '//pay', '/pay/../docs', '/pay%2fx', '/PAY', '/%ZZ']) {
    const w = world();
    assert.throws(() => w.gw.verify(reg(w), { method: 'POST', path }), code('HLM_7001'), path);
  }
  const w = world();
  w.gw.verify(reg(w), { method: 'POST', path: '/pay/a%20b?x=1' });
});

test('Merkle proofs hold for every position and reject everything else', () => {
  for (let n = 1; n <= 17; n++) {
    const h = Array.from({ length: n }, (_, i) => Buffer.alloc(32, i + 1).toString('base64url'));
    const root = merkleRoot(h);
    for (let i = 0; i < n; i++) {
      const proof = merkleProof(h, i);
      assert.ok(verifyMerkleProof(h[i], i, n, proof, root));
      assert.ok(!verifyMerkleProof(h[(i + 1) % n], i, n, proof, root) || n === 1);
      assert.ok(!verifyMerkleProof(h[i], i, n, [...proof, h[0]], root));
    }
  }
});

test('altering, removing or truncating the log is detected, also after restart', () => {
  const file = join(mkdtempSync(join(tmpdir(), 'hallmark-')), 'audit.jsonl');
  const w = world({ file });
  w.gw.verify(reg(w), pay);
  const cp = w.audit.checkpoint(T);
  const log = new AuditLog({ file }).entries;
  assert.equal(verifyCheckpoint(cp, [w.auditKey.pub], log).size, log.length);
  assert.throws(() => verifyEntries(log.map((e, i) => (i === 1 ? { ...e, ts: 1 } : e))), code('HLM_1005'));
  assert.throws(() => verifyEntries(log.filter((_, i) => i !== 1)), code('HLM_1005'));
  assert.throws(() => verifyCheckpoint(cp, [w.auditKey.pub], log.slice(0, -1)), code('HLM_1005'));
  assert.ok(!readFileSync(file, 'utf8').includes('usr_1'), 'log does not contain the human id');
  writeFileSync(file, readFileSync(file, 'utf8').replace('/pay', '/pax'));
  assert.throws(() => new AuditLog({ file }), code('HLM_1005'));
});

test('a request is not allowed when its receipt cannot be written', () => {
  const w = world();
  const p = reg(w);
  w.audit.append = () => { throw new Error('disk full'); };
  assert.throws(() => w.gw.verify(p, pay), /disk full/);
});

test('tampered evidence fails offline', () => {
  const w = world();
  const p = reg(w);
  const s = w.spawn(p);
  const id = w.gw.registerSpawn({ parent: p, ...s, key: w.child.pub });
  const trust = { idpKeys: [w.idp.pub], auditKeys: [w.auditKey.pub] };
  const make = () => JSON.parse(JSON.stringify(w.gw.exportProvenance(id)));
  for (const change of [
    (b) => { b.chain.shift(); },
    (b) => { delete b.chain[1].authorization; },
    (b) => { b.chain[1].authorization = w.spawn(p).authorization; },
    (b) => { b.receipts[0].entry.event = 'passport.accepted'; },
    (b) => { b.receipts[0].proof = []; },
    (b) => { b.attestation = w.attest({ idpKey: w.child.priv.crv === 'Ed25519' ? ec().priv : w.child.priv }); },
  ]) { const b = make(); change(b); assert.throws(() => verifyProvenance(b, trust)); }
  verifyProvenance(make(), trust);
  assert.throws(() => verifyProvenance(make(), { ...trust, tenant: 'other' }), code('HLM_3002'));
});

test('middleware gates HTTP, charges usage once, and CLI verifies the evidence', async () => {
  const w = world();
  const p = reg(w);
  const gate = w.gw.middleware();
  const server = http.createServer((req, res) => gate(req, res, () => { req.hallmarkUsage = { cost: 3 }; res.end(req.hallmark.human.sub); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}/pay`;
  const call = (h) => fetch(url, { method: 'POST', headers: { connection: 'close', ...h } });
  assert.equal((await call({})).status, 401);
  const ok = await call({ authorization: `Hallmark ${p}` });
  assert.equal(await ok.text(), 'usr_1');
  assert.equal((await call({ authorization: `Hallmark ${p}` })).status, 401);
  await new Promise((r) => server.close(r));
  const id = jwsParse(p).payload.sub;
  assert.deepEqual([w.gw.budgets.remaining(id).cost, w.gw.budgets.remaining(id).req], [7, 3]);

  const dir = mkdtempSync(join(tmpdir(), 'hallmark-'));
  const put = (n, v) => { const f = join(dir, n); writeFileSync(f, JSON.stringify(v)); return f; };
  const bundle = w.gw.exportProvenance(id);
  const args = (b) => [fileURLToPath(new URL('../src/cli.js', import.meta.url)), 'verify', b, '--idp-key', put('idp.json', w.idp.pub), '--audit-key', put('audit.json', w.auditKey.pub)];
  assert.equal(JSON.parse(execFileSync(process.execPath, args(put('b.json', bundle)))).human.sub, 'usr_1');
  bundle.receipts[0].entry.ts += 1;
  assert.equal(spawnSync(process.execPath, args(put('bad.json', bundle))).status, 1);
});

test('an expired slice returns only what was not spent', () => {
  const w = world();
  const p = reg(w); // holds cost 10 of 100
  const s = w.spawn(p); // holds cost 5 of 10
  const child = w.gw.registerSpawn({ parent: p, ...s, key: w.child.pub });
  w.gw.charge(child, { cost: 3 });
  const at = jwsParse(w.at).payload.jti;
  assert.equal(w.gw.budgets.remaining(at).cost, 90);
  w.gw.inflight.add(child);
  w.now += 61;
  assert.equal(w.gw.prune(), 0, 'unsettled sessions and their parents are kept');
  w.gw.inflight.clear();
  assert.equal(w.gw.prune(), 2);
  assert.equal(w.gw.budgets.remaining(at).cost, 97);
});

test('prune drops only what has expired', () => {
  const w = world();
  const p = reg(w);
  assert.equal(w.gw.prune(), 0);
  w.gw.verify(p, pay);
  w.now += 61;
  assert.equal(w.gw.prune(), 1);
  assert.equal(w.gw.keys.size, 0);
  assert.equal(w.gw.attestations.size, 1);
});
