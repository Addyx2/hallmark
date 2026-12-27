// Two interfaces on one Hallmark gateway: vendors who receive agents, and
// people who run them. Requests really cross HTTP through the gateway.
//
// Preview only: no sign-in, a sample identity provider, and state in memory.
// It binds to localhost because anyone who can reach it can use both sides.

import http from 'node:http';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { jwsParse, jwsSign, jkt, kid, HallmarkError } from '@pascaal/hallmark';
import {
  Gateway, RevocationStore, signRevocation, AuditLog, verifyEntries, verifyCheckpoint, verifyProvenance,
  issueAttestation, issueRootPassport, spawnPassport, approveRequest, PASSPORT_TYP,
} from '@pascaal/gateway';

const TENANT = 'sample-shop';
const AUDIENCE = 'https://shop.example/';
const APPROVAL_SEC = 8 * 3600;
const MAX_DEPTH = 4;
const LIMIT = { agents: 50, requests: 200, body: 262144 };

const ACTIONS = {
  browse: { label: 'Browse the catalogue', method: 'GET', path: '/shop/catalogue', spends: false },
  order: { label: 'Place an order', method: 'POST', path: '/shop/orders', spends: true },
  refund: { label: 'Request a refund', method: 'POST', path: '/shop/refunds', spends: false },
};

const REASONS = {
  HLM_1001: 'The signing key is not known to this gate.',
  HLM_1003: 'The signature does not match the pass.',
  HLM_1005: 'No readable Hallmark pass was shown.',
  HLM_2001: 'The pass or its approval has expired.',
  HLM_2003: 'The pass asks to live longer than allowed.',
  HLM_2004: 'This pass has already been used.',
  HLM_3003: 'The root agent has not approved this request.',
  HLM_4002: 'The chain does not lead back to an approved person.',
  HLM_4003: 'The pass was altered after it was registered.',
  HLM_4005: 'The approval was signed for something else.',
  HLM_4010: 'This session has already been registered.',
  HLM_4011: 'This agent was never registered by its parent.',
  HLM_4012: 'The agent asked for a permission it was not given.',
  HLM_5001: 'The request is larger than the person’s limit.',
  HLM_5002: 'The agent has nothing left to spend.',
  HLM_5003: 'There is not enough left of the person’s limit.',
  HLM_6001: 'This agent, or one above it, has been stopped.',
  HLM_6002: 'This session has been cancelled.',
  HLM_6003: 'The person’s approval has been withdrawn.',
  HLM_6004: 'The stop list is out of date, so the gate stayed shut.',
  HLM_7001: 'The shop does not let agents do this.',
};

const pair = (type = 'ed25519', o) => {
  const k = generateKeyPairSync(type, o);
  return { priv: k.privateKey.export({ format: 'jwk' }), pub: k.publicKey.export({ format: 'jwk' }) };
};
const ec = () => pair('ec', { namedCurve: 'P-256' });
const nowSec = () => Math.floor(Date.now() / 1000);

class Problem extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const need = (ok, message, status = 400) => { if (!ok) throw new Problem(status, message); };

export function createControl({ port = 4330, host = '127.0.0.1', seed = true } = {}) {
  const idp = ec();
  const stopKey = ec();
  const auditKey = pair();
  const trust = { idpKeys: [idp.pub], auditKeys: [auditKey.pub], tenant: TENANT };
  const audit = new AuditLog({ signingKey: auditKey.priv, tenant: TENANT });
  const rule = (a) => ({ methods: [a.method], pathPrefixes: [a.path] });
  const policy = {
    id: 'shop', v: 1, maxDepth: MAX_DEPTH, maxTtlSec: 120, revocation: 'strict',
    capabilities: Object.fromEntries(Object.entries(ACTIONS).map(([id, a]) => [id, rule(a)])),
  };
  const gateway = new Gateway({
    tenant: TENANT, audience: AUDIENCE, idpKeys: [idp.pub], policies: [policy],
    revocation: new RevocationStore([stopKey.pub]), audit,
  });

  const person = { id: `person_${randomUUID().slice(0, 8)}`, name: 'Sample operator' };
  const agents = new Map();
  const requests = [];
  const startedAt = nowSec();
  let base;
  let manifestAt = 0;

  /** The signed stop list joins what operators stopped and what the vendor blocked. */
  function publishStops() {
    const list = [...agents.values()];
    const now = nowSec();
    gateway.applyRevocation(signRevocation(stopKey.priv, {
      v: gateway.revocation.version + 1, iat: now, exp: now + 60,
      keys: list.filter((a) => a.stopped || a.blocked).map((a) => jkt(a.key.pub)),
    }));
    manifestAt = now;
  }
  const freshStops = () => { if (nowSec() - manifestAt > 10) publishStops(); };

  const lineage = (a) => (a.parent ? [...lineage(agents.get(a.parent)), a] : [a]);
  const halted = (a) => lineage(a).find((x) => x.stopped || x.blocked);
  const budget = (depth, cost) => ({ req: 1, tin: 0, tout: 0, cost, conc: 1, depth: MAX_DEPTH - depth, wid: 1 });

  function addAgent({ name, caps, parent, limit }) {
    need(typeof name === 'string' && name.trim() && name.trim().length <= 60, 'Give the agent a name of up to 60 characters.');
    need(Array.isArray(caps) && caps.length && caps.every((c) => Object.hasOwn(ACTIONS, c)), 'Choose at least one permission.');
    need(agents.size < LIMIT.agents, 'This preview holds up to 50 agents.');
    const id = `agt_${randomUUID().slice(0, 8)}`;
    const a = { id, name: name.trim(), caps: [...new Set(caps)].sort(), key: pair(), spid: `spid://${TENANT}/${id}`, createdAt: nowSec() };
    if (parent) {
      const p = agents.get(parent);
      need(p, 'That parent agent does not exist.', 404);
      need(!halted(p), 'The parent agent is stopped or blocked.', 409);
      need(lineage(p).length < MAX_DEPTH, `Agents can be at most ${MAX_DEPTH} levels deep.`);
      need(a.caps.every((c) => p.caps.includes(c)), 'An agent cannot have a permission its parent lacks.');
      a.parent = parent;
    } else {
      need(Number.isSafeInteger(limit) && limit >= 0 && limit <= 100_000_00, 'Set a spending limit between £0 and £100,000.');
      a.limit = limit;
      a.attestation = issueAttestation({
        idpKey: idp.priv, issuer: 'https://identity.sample/', human: person.id, audience: AUDIENCE, tenant: TENANT,
        agentKey: a.key.pub, spid: a.spid, name: a.name, caps: a.caps, policy: { id: policy.id, v: policy.v },
        budget: { req: 1000, tin: 0, tout: 0, cost: limit, conc: 1000, depth: MAX_DEPTH, wid: 1 },
        amr: ['user_presence'], ttl: APPROVAL_SEC,
      });
      a.attestationId = gateway.registerAttestation(a.attestation);
      a.expiresAt = nowSec() + APPROVAL_SEC;
    }
    agents.set(id, a);
    return a;
  }

  /** Issue one single-use pass per level, each signed by the agent above it. */
  function issuePasses(chain, cost) {
    const [root] = chain;
    const passes = [];
    let passport = issueRootPassport({ attestation: root.attestation, agentKey: root.key.priv, profile: 'default', budget: budget(1, cost), ttl: 60 });
    gateway.registerRoot(passport, root.key.pub);
    passes.push(passport);
    chain.slice(1).forEach((a, i) => {
      const parent = passport;
      const s = spawnPassport({
        parent, parentKey: chain[i].key.priv, agentKey: a.key.priv, spid: a.spid, name: a.name,
        profile: 'default', caps: a.caps, budget: budget(i + 2, cost),
        // Never outlive the parent if the clock ticks between the two.
        ttl: 30,
      });
      gateway.registerSpawn({ parent, ...s, key: a.key.pub });
      passport = s.passport;
      passes.push(passport);
    });
    return passes;
  }

  const send = (action, { passport, approval, amount = 0 } = {}) => fetch(`${base}${action.path}`, {
    method: action.method,
    headers: {
      connection: 'close',
      ...(passport ? { authorization: `Hallmark ${passport}` } : {}),
      ...(approval ? { 'x-hallmark-root-approval': approval } : {}),
      ...(action.method === 'POST' ? { 'content-type': 'application/json' } : {}),
    },
    body: action.method === 'POST' ? JSON.stringify({ amount }) : undefined,
  });

  /** Carry a request to the vendor and record what the gate decided. */
  async function deliver(r, run) {
    freshStops();
    gateway.prune();
    const from = audit.entries.length;
    try {
      const { response, passport } = await run();
      const body = await response.json();
      r.outcome = response.ok ? 'admitted' : 'refused';
      r.code = body.hallmark_error;
      if (!r.code && !response.ok) r.reason = body.error;
      if (passport) {
        r.session = jwsParse(passport).payload.sub;
        r.bundle = gateway.exportProvenance(r.session);
      }
    } catch (e) {
      if (!(e instanceof HallmarkError)) throw e;
      r.outcome = 'refused';
      r.code = e.code;
    }
    r.reason ??= r.code ? (REASONS[r.code] ?? 'The pass did not meet the gate’s rules.') : 'Every check passed.';
    const entry = audit.entries.slice(from).filter((e) => /^(passport|session)\./.test(e.event)).at(-1);
    if (entry) r.receipt = { seq: entry.seq, hash: entry.hash };
    r.decidedAt = nowSec();
    return r;
  }

  const record = (r) => {
    requests.unshift({ id: `req_${randomUUID().slice(0, 8)}`, at: nowSec(), ...r });
    if (requests.length > LIMIT.requests) requests.length = LIMIT.requests;
    return requests[0];
  };

  const sendFor = (r) => deliver(r, async () => {
    const chain = lineage(agents.get(r.agent));
    const action = ACTIONS[r.action];
    const passport = issuePasses(chain, r.amount).at(-1);
    const approval = chain.length > 1
      ? approveRequest({ rootKey: chain[0].key.priv, passport, method: action.method, path: action.path }) : undefined;
    return { passport, response: await send(action, { passport, approval, amount: r.amount }) };
  });

  async function addRequest({ agent, action, amount = 0 }) {
    const a = agents.get(agent);
    need(a, 'That agent does not exist.', 404);
    need(Object.hasOwn(ACTIONS, action), 'Choose an action.');
    need(Number.isSafeInteger(amount) && amount >= 0 && amount <= 100_000_00, 'Enter an amount between £0 and £100,000.');
    need(!ACTIONS[action].spends || amount > 0, 'Enter the order amount.');
    const r = record({
      agent, action, amount: ACTIONS[action].spends ? amount : 0, person: person.id,
      chain: lineage(a).map(({ id, name }) => ({ id, name })), outcome: a.parent ? 'waiting' : 'sending',
    });
    return a.parent ? r : sendFor(r);
  }

  async function decide(id, approve) {
    const r = requests.find((x) => x.id === id);
    need(r, 'That request does not exist.', 404);
    need(r.outcome === 'waiting', 'That request has already been decided.', 409);
    need(typeof approve === 'boolean', 'Choose approve or decline.');
    r.approval = approve ? 'approved' : 'declined';
    if (!approve) { r.outcome = 'declined'; r.decidedAt = nowSec(); r.reason = 'The root agent declined, so nothing was sent.'; return r; }
    r.outcome = 'sending';
    return sendFor(r);
  }

  /** Dishonest visitors, each with a throwaway identity, sent through the real gate. */
  const TESTS = {
    nopass: { label: 'Visitor with no pass', run: async () => ({ response: await send(ACTIONS.browse) }) },
    reused: {
      label: 'Agent reusing a pass',
      run: async (chain) => {
        const passport = issuePasses(chain.slice(0, 1), 0)[0];
        await (await send(ACTIONS.browse, { passport })).arrayBuffer();
        return { passport, response: await send(ACTIONS.browse, { passport }) };
      },
    },
    unapproved: {
      label: 'Sub-agent without root approval',
      run: async (chain) => { const passport = issuePasses(chain, 0).at(-1); return { passport, response: await send(ACTIONS.browse, { passport }) }; },
    },
    altered: {
      label: 'Sub-agent that widened its own pass',
      run: async (chain) => {
        const passport = issuePasses(chain, 0).at(-1);
        const c = structuredClone(jwsParse(passport).payload);
        c.hlm.caps = ['browse', 'order'];
        const key = chain[1].key.priv;
        const forged = jwsSign('EdDSA', key, { typ: PASSPORT_TYP, kid: kid(key) }, c).jws;
        const approval = approveRequest({ rootKey: chain[0].key.priv, passport: forged, ...ACTIONS.order });
        return { passport, response: await send(ACTIONS.order, { passport: forged, approval, amount: 100 }) };
      },
    },
  };

  async function test(name) {
    need(Object.hasOwn(TESTS, name), 'Unknown test.', 404);
    const root = { ...pairAgent('Test root'), caps: ['browse', 'order'] };
    const child = { ...pairAgent('Test sub-agent'), caps: ['browse'] };
    if (name !== 'nopass') {
      root.attestation = issueAttestation({
        idpKey: idp.priv, issuer: 'https://identity.sample/', human: 'person_test', audience: AUDIENCE, tenant: TENANT,
        agentKey: root.key.pub, spid: root.spid, name: root.name, caps: root.caps, policy: { id: policy.id, v: policy.v },
        budget: { req: 2, tin: 0, tout: 0, cost: 0, conc: 2, depth: MAX_DEPTH, wid: 1 }, amr: ['user_presence'], ttl: 120,
      });
      gateway.registerAttestation(root.attestation);
    }
    const shown = { nopass: [], reused: [root], unapproved: [root, child], altered: [root, child] }[name];
    const r = record({
      test: true, label: TESTS[name].label, action: name === 'altered' ? 'order' : 'browse', amount: 0,
      person: name === 'nopass' ? undefined : 'person_test', chain: shown.map(({ name: n }) => ({ name: n })), outcome: 'sending',
    });
    return deliver(r, () => TESTS[name].run([root, child]));
  }
  const pairAgent = (name) => ({ name, key: pair(), spid: `spid://${TENANT}/test-${randomUUID().slice(0, 8)}` });

  // ---- views: each side only gets what it needs, and never a private key ----

  const requestView = ({ bundle, ...r }) => ({ ...r, evidence: !!bundle, actionLabel: ACTIONS[r.action].label });
  const actionView = () => Object.entries(ACTIONS).map(([id, a]) => ({ id, label: a.label, spends: a.spends, open: Object.hasOwn(policy.capabilities, id) }));

  function operatorState() {
    gateway.prune();
    return {
      person, actions: actionView(), maxDepth: MAX_DEPTH, startedAt,
      agents: [...agents.values()].map((a) => {
        const by = halted(a);
        return {
          id: a.id, name: a.name, caps: a.caps, parent: a.parent, depth: lineage(a).length, limit: a.limit, expiresAt: a.expiresAt,
          left: a.attestationId ? gateway.budgets.remaining(a.attestationId)?.cost ?? 0 : undefined,
          status: !by ? 'active' : by !== a ? 'parent' : a.stopped ? 'stopped' : 'blocked',
        };
      }),
      requests: requests.filter((r) => !r.test).map(requestView),
    };
  }

  function vendorState() {
    // Without a log entry the request was stopped on the operator's side and never arrived.
    const seen = requests.filter((r) => r.receipt);
    const visitors = new Map();
    for (const r of seen) {
      if (r.test) continue;
      const v = visitors.get(r.agent) ?? { id: r.agent, chain: r.chain, person: r.person, admitted: 0, refused: 0, lastSeen: r.at };
      v[r.outcome]++;
      visitors.set(r.agent, v);
    }
    return {
      actions: actionView(), startedAt,
      requests: seen.map(requestView),
      agents: [...visitors.values()].map((v) => {
        const a = agents.get(v.id);
        return { ...v, blocked: !!a.blocked, stopped: lineage(a).some((x) => x.stopped), blockedAbove: lineage(a).some((x) => x !== a && x.blocked) };
      }),
      log: { entries: audit.entries.length },
      tests: Object.entries(TESTS).map(([id, t]) => ({ id, label: t.label })),
    };
  }

  function evidence(id) {
    const r = requests.find((x) => x.id === id);
    need(r?.bundle, 'There is no evidence file for that request.', 404);
    return r.bundle;
  }

  function checkEvidence(bundle) {
    try {
      const v = verifyProvenance(bundle, trust);
      return {
        ok: true, person: v.human.sub, identityProvider: v.human.idpIssuer, agents: v.agents.map((a) => a.name),
        receipts: v.receipts.map((e) => ({ seq: e.seq, event: e.event, ts: e.ts, method: e.method, path: e.path, rootApproved: !!e.approvedBy })),
      };
    } catch {
      return { ok: false };
    }
  }

  function checkLog() {
    const checkpoint = audit.checkpoint();
    verifyEntries(audit.entries);
    verifyCheckpoint(checkpoint, [auditKey.pub], audit.entries);
    return { ok: true, entries: audit.entries.length, checkedAt: nowSec() };
  }

  // ---- HTTP ----

  const readBody = async (req) => {
    need((req.headers['content-type'] ?? '').startsWith('application/json'), 'Send JSON.', 415);
    const parts = [];
    let size = 0;
    for await (const p of req) { size += p.length; need(size <= LIMIT.body, 'That is too large.', 413); parts.push(p); }
    let body;
    try { body = JSON.parse(Buffer.concat(parts).toString('utf8')); } catch { throw new Problem(400, 'That is not valid JSON.'); }
    need(body && typeof body === 'object' && !Array.isArray(body), 'Send a JSON object.');
    return body;
  };

  const agentOr404 = (id) => { const a = agents.get(id); need(a, 'That agent does not exist.', 404); return a; };
  const routes = [
    ['GET', /^\/api\/operator$/, () => operatorState()],
    ['GET', /^\/api\/vendor$/, () => vendorState()],
    ['POST', /^\/api\/operator\/agents$/, (_, b) => ({ id: addAgent(b).id })],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/stop$/, ([id]) => { agentOr404(id).stopped = true; publishStops(); return { ok: true }; }],
    ['POST', /^\/api\/operator\/requests$/, async (_, b) => requestView(await addRequest(b))],
    ['POST', /^\/api\/operator\/requests\/(\w+)\/decision$/, async ([id], b) => requestView(await decide(id, b.approve))],
    ['POST', /^\/api\/vendor\/agents\/(\w+)\/block$/, ([id], b) => {
      need(typeof b.blocked === 'boolean', 'Choose block or allow.');
      agentOr404(id).blocked = b.blocked; publishStops(); return { ok: true };
    }],
    ['POST', /^\/api\/vendor\/actions\/(\w+)$/, ([id], b) => {
      need(Object.hasOwn(ACTIONS, id), 'Unknown action.', 404);
      need(typeof b.open === 'boolean', 'Choose open or closed.');
      if (b.open) policy.capabilities[id] = rule(ACTIONS[id]); else delete policy.capabilities[id];
      audit.append({ ts: nowSec(), event: 'policy.changed', tid: TENANT, action: id, open: b.open });
      return { ok: true };
    }],
    ['POST', /^\/api\/vendor\/tests\/(\w+)$/, async ([name]) => requestView(await test(name))],
    ['POST', /^\/api\/vendor\/log\/check$/, () => checkLog()],
    ['POST', /^\/api\/evidence\/check$/, (_, b) => checkEvidence(b)],
    ['GET', /^\/api\/evidence\/(\w+)$/, ([id]) => evidence(id)],
  ];

  const json = (res, status, body) => {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify(body));
  };

  const gate = gateway.middleware({ onError: (e) => process.stderr.write(`gateway: ${e.message}\n`) });
  async function shop(req, res) {
    const action = Object.values(ACTIONS).find((a) => a.method === req.method && a.path === req.url);
    if (!action) return json(res, 404, { error: 'not_found' });
    if (!action.spends) return json(res, 200, { ok: true });
    const { amount } = await readBody(req);
    need(Number.isSafeInteger(amount) && amount > 0, 'Enter the order amount.');
    need(amount <= req.hallmark.remaining.cost, 'The order is larger than this pass allows.', 403);
    req.hallmarkUsage = { cost: amount };
    return json(res, 200, { ok: true });
  }

  const FILES = { '/': ['index.html', 'text/html'], '/app.js': ['app.js', 'text/javascript'], '/styles.css': ['styles.css', 'text/css'] };
  const server = http.createServer(async (req, res) => {
    const path = req.url.split('?')[0];
    try {
      if (path.startsWith('/shop/')) {
        gate(req, res, () => shop(req, res).catch((e) => json(res, e.status ?? 500, { error: e.status ? e.message : 'internal' })));
        return;
      }
      const file = req.method === 'GET' && Object.hasOwn(FILES, path) && FILES[path];
      if (file) {
        const body = await readFile(new URL(`public/${file[0]}`, import.meta.url));
        res.setHeader('Content-Type', `${file[1]}; charset=utf-8`);
        res.setHeader('Cache-Control', 'no-store');
        res.end(body);
        return;
      }
      for (const [method, pattern, handle] of routes) {
        const m = req.method === method && path.match(pattern);
        if (m) return json(res, 200, await handle(m.slice(1), method === 'POST' ? await readBody(req) : undefined));
      }
      json(res, 404, { error: 'Not found.' });
    } catch (e) {
      const status = e instanceof Problem ? e.status : 500;
      if (status === 500) process.stderr.write(`${e.stack}\n`);
      json(res, status, { error: status === 500 ? 'Something went wrong. Try again.' : e.message });
    }
  });

  async function start() {
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
    base = `http://127.0.0.1:${server.address().port}`;
    publishStops();
    if (seed) {
      const root = addAgent({ name: 'Purchasing lead', caps: ['browse', 'order', 'refund'], limit: 500_00 });
      const scout = addAgent({ name: 'Price scout', caps: ['browse'], parent: root.id });
      const buyer = addAgent({ name: 'Order placer', caps: ['browse', 'order'], parent: root.id });
      await addRequest({ agent: root.id, action: 'browse' });
      await decide((await addRequest({ agent: scout.id, action: 'browse' })).id, true);
      await test('nopass');
      await addRequest({ agent: buyer.id, action: 'order', amount: 42_00 });
    }
    return server.address().port;
  }
  return { start, close: () => new Promise((r) => { server.close(r); server.closeAllConnections?.(); }), gateway };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = await createControl({ port: Number(process.env.PORT ?? 4330) }).start();
  process.stdout.write(`Hallmark control preview: http://127.0.0.1:${port}/\nSample identities, no sign-in, state is lost on restart.\n`);
}
