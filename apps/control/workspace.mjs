// One account's workspace: the agents it runs and the service that receives
// them, on one Hallmark gateway. Requests really cross HTTP through the gateway.
//
// server.mjs checks who is signed in before anything here runs. Draft v1: the
// identity provider and the receiving service are samples.

import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { jwsParse, jwsSign, jkt, kid, HallmarkError } from '@pascaal/hallmark';
import { freeroam, createKeyResolver } from '@pascaal/freeroam';
import { signPolicy, loadPolicy, matchSurface } from '@pascaal/barricade';
import {
  Gateway, RevocationStore, signRevocation, AuditLog, verifyEntries, verifyCheckpoint, verifyProvenance,
  issueAttestation, issueRootPassport, spawnPassport, approveRequest, PASSPORT_TYP,
} from '@pascaal/gateway';
import { sealFile, checkSeal } from '@pascaal/seal';
import { signRequest, verifyRequest, createDirectory, contentDigest, DIRECTORY_PATH, SignatureProblem } from '@pascaal/webbotauth';
import { createMcp } from './mcp.mjs';
import { createTools } from './tools.mjs';
import { LEVELS, WINDOW, levelOf, outsiderLevel } from './security.mjs';

const TENANT = 'sample-service';
const AUTHORITY = 'service.example';
const AUDIENCE = `https://${AUTHORITY}/`;
// Where Hallmark publishes the keys its agents sign requests with.
const HALLMARK = 'https://agents.hallmark.example';
const APPROVAL_SEC = 8 * 3600;
const MAX_DEPTH = 4;
const LIMIT = { agents: 50, ever: 300, requests: 2000, outside: 200, places: 20, seals: 500, body: 262144, file: 4 * 1048576 };

// Freeroam watches a place and never refuses. A barricade needs a full pass.
// Responsible places (money moves, data goes) can be barricaded or closed, never
// free to roam, and the agent has to sign the request itself.
const PLACES = {
  pages: { name: 'Public pages', label: 'Read public pages', kind: 'Web page', method: 'GET', path: '/service/pages', mode: 'freeroam' },
  docs: { name: 'Documentation', label: 'Read documentation', kind: 'Web page', method: 'GET', path: '/service/docs', mode: 'freeroam' },
  search: { name: 'Search', label: 'Search the service', kind: 'API', method: 'GET', path: '/service/search', mode: 'freeroam' },
  records: { name: 'Customer records', label: 'Read customer records', kind: 'API', method: 'GET', path: '/service/records', mode: 'barricade' },
  payments: { name: 'Payments', label: 'Make a payment', kind: 'API', method: 'POST', path: '/service/payments', mode: 'barricade', responsible: true, signed: true, spends: true, limit: 250_00 },
  delete: { name: 'Delete data', label: 'Delete data', kind: 'MCP tool', method: 'POST', path: '/service/delete', mode: 'barricade', responsible: true, signed: true },
};
const KINDS = ['Web page', 'API', 'MCP tool'];
// Made-up agent users for a vendor to look at. Their requests cross the real gate.
const SAMPLE_USERS = [
  ['person_sample_2', [
    ['Trip planner', ['pages', 'docs', 'search', 'records', 'payments'], [['pages'], ['search'], ['payments', 60_00]]],
    ['Price checker', ['pages', 'search'], [['pages'], ['search'], ['search']]],
    ['Booking agent', ['search', 'records', 'payments'], [['search'], ['records'], ['payments', 95_00]]],
    ['Itinerary agent', ['pages', 'records'], [['pages'], ['records']]],
  ]],
  ['person_sample_3', [
    ['Shopping assistant', ['pages', 'search', 'payments'], [['search'], ['payments', 24_00]]],
    ['Basket agent', ['pages', 'payments'], [['pages'], ['payments', 300_00]]],
  ]],
  ['person_sample_4', [
    ['Reading agent', ['pages', 'docs', 'search'], [['pages'], ['docs'], ['docs']]],
    ['Summary agent', ['docs'], [['docs']]],
  ]],
];
// Outside providers whose published keys a vendor can choose to recognise.
const PROVIDERS = {
  'https://chatgpt.com': { name: 'ChatGPT', on: true },
  'https://agent.bot.goog': { name: 'Google agent', on: false },
  'https://signed-agent.example': { name: 'Sample signed agent', on: true, sample: true },
};
// A request cut off by a restart may have gone through, so it still counts as spent.
const SPENT = ['admitted', 'sending', 'interrupted'];
const USAGE_HOURS = 90 * 24;
const BURST = { places: 4, seconds: 60 };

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
  HLM_7001: 'The agent has no permission for this.',
  HLM_7002: 'The agent has no permission for this.',
  GRANT_LIMIT: 'This is more than the Grants of the agent, or one above it, allow it to spend. Nothing was sent.',
  REQUEST_UNSIGNED: 'The agent did not sign this request itself, so the pass could be a copy.',
  REQUEST_SIGNATURE: 'The request was not signed by the agent named on the pass.',
};

const pair = (type = 'ed25519', o) => {
  const k = generateKeyPairSync(type, o);
  return { priv: k.privateKey.export({ format: 'jwk' }), pub: k.publicKey.export({ format: 'jwk' }) };
};
const ec = () => pair('ec', { namedCurve: 'P-256' });
const nowSec = () => Math.floor(Date.now() / 1000);

export class Problem extends Error {
  constructor(status, message) { super(message); this.status = status; this.expected = true; }
}
export const need = (ok, message, status = 400) => { if (!ok) throw new Problem(status, message); };

export const readBody = async (req, max = LIMIT.body, digest) => {
  need((req.headers['content-type'] ?? '').startsWith('application/json'), 'Send JSON.', 415);
  const parts = [];
  let size = 0;
  for await (const p of req) { size += p.length; need(size <= max, 'That is too large.', 413); parts.push(p); }
  // A signed request covers the digest, so the body has to match it.
  need(digest === undefined || digest === contentDigest(Buffer.concat(parts)), 'The body was changed after it was signed.');
  let body;
  try { body = JSON.parse(Buffer.concat(parts).toString('utf8')); } catch { throw new Problem(400, 'That is not valid JSON.'); }
  need(body && typeof body === 'object' && !Array.isArray(body), 'Send a JSON object.');
  return body;
};

export const json = (res, status, body, type = 'application/json; charset=utf-8') => {
  res.statusCode = status;
  res.setHeader('Content-Type', type);
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};
/** Tell the caller what they can act on, and keep the rest in the server's own log. */
export function fail(res, e) {
  const known = e instanceof Problem;
  const status = known ? e.status : 500;
  if (!known) process.stderr.write(`${e.stack}\n`);
  if (e.challenge) res.setHeader('WWW-Authenticate', 'Bearer');
  if (res.headersSent) return res.destroy();
  return json(res, status, { error: known ? e.message : 'Something went wrong. Try again.' });
}

/** Only a hash is kept, so a key can be shown once and never read back. */
export const keyHash = (k) => createHash('sha256').update(k).digest('base64url');
export const bearer = (req) => /^Bearer (hmk_[A-Za-z0-9_-]{43})$/.exec(req.headers.authorization ?? '')?.[1];

/**
 * `base` is this workspace's own address. `store` keeps it across restarts:
 * see storage.mjs. `person` answers for every root agent in it.
 */
export function createWorkspace({ base, person, store }) {
  const saved = store.load();
  const meta = saved.meta ?? { keys: { idp: ec(), stop: ec(), audit: pair(), vendor: pair(), sample: pair() }, withdrawn: [], providers: {}, startedAt: nowSec(), size: 0 };
  const { idp, stop: stopKey, audit: auditKey, vendor: vendorKey, sample: sampleAgent } = meta.keys;
  const trust = { idpKeys: [idp.pub], auditKeys: [auditKey.pub], tenant: TENANT };
  const audit = new AuditLog({ signingKey: auditKey.priv, tenant: TENANT, store: store.log });
  // The hash chain shows edits. The saved length and head also show a log cut short.
  if (audit.entries.length < meta.size || (meta.size && audit.entries[meta.size - 1].hash !== meta.head)) throw new Error('the log was cut short');
  const places = new Map(saved.meta ? saved.place.map((p) => [p.id, p]) : Object.entries(PLACES).map(([id, p]) => [id, { id, ...p }]));
  const rule = (p) => ({ methods: [p.method], pathPrefixes: [p.path], ...(p.limit === undefined ? {} : { limits: { cost: p.limit } }) });
  const policy = {
    id: 'service', v: 1, maxDepth: MAX_DEPTH, maxTtlSec: 120, revocation: 'strict',
    capabilities: {},
  };
  const gateway = new Gateway({
    tenant: TENANT, audience: AUDIENCE, idpKeys: [idp.pub], policies: [policy],
    revocation: new RevocationStore([stopKey.pub], audit.entries.findLast((e) => e.event === 'revocation.applied')?.version ?? 0), audit,
  });

  /** The vendor signs which places are barricaded. The service routes on the verified copy. */
  let barricades;
  function publishPolicy() {
    const walled = [...places.values()].filter((p) => p.mode !== 'freeroam');
    const capabilities = Object.fromEntries(walled.map((p) => [p.id, rule(p)]));
    barricades = loadPolicy(signPolicy(vendorKey.priv, {
      v: 1, id: policy.id, tenant: TENANT, audience: AUDIENCE, capabilities,
      surfaces: walled.map((p) => ({
        id: p.id, gate: 'grant', tier: 1, capability: p.id, methods: [p.method], pathPrefixes: [p.path], revocation: 'strict',
      })),
    }), createKeyResolver([vendorKey.pub]));
    // A closed place stays walled but no permission opens it.
    policy.capabilities = Object.fromEntries(walled.filter((p) => p.mode === 'barricade').map((p) => [p.id, rule(p)]));
  }
  publishPolicy();

  const agents = new Map(saved.agent.map((a) => [a.id, a]));
  const withdrawn = new Set(meta.withdrawn); // Imprints replaced by a newer one
  const seals = saved.seal.reverse();
  const outside = saved.outside.reverse(); // visitors that did not come through Hallmark
  const deliveries = new Map(); // our own requests on their way, so they are not counted twice
  // Requests overlap, so each one keeps hold of the log entries it caused.
  const visit = new AsyncLocalStorage();
  const append = audit.append.bind(audit);
  audit.append = (e) => {
    const entry = append(e);
    const here = visit.getStore();
    if (here && /^(passport|session|agent)\./.test(e.event)) here.entry = audit.entries.at(-1);
    return entry;
  };
  const providers = new Map(Object.entries(PROVIDERS).map(([origin, p]) => [origin, { ...p, on: meta.providers[origin] ?? p.on }]));
  const requests = saved.request.reverse();
  const usage = new Map(saved.usage.map((u) => [u.id, u])); // visits an hour, kept after old visitors are forgotten
  const blockedUsers = new Set(meta.blockedUsers); // agent users whose agents are all blocked
  let version = 0; // goes up with every change, so an idle page can skip the download
  let manifestAt = 0;

  /** Save anything small that changed. Requests, seals and visitors are saved where they change. */
  function save() {
    version++;
    meta.withdrawn = [...withdrawn];
    meta.blockedUsers = [...blockedUsers];
    meta.providers = Object.fromEntries([...providers].map(([o, p]) => [o, p.on]));
    meta.size = audit.entries.length;
    meta.head = audit.entries.at(-1)?.hash;
    store.save({ meta, agents: [...agents.values()], places: [...places.values()], keys: [...agents.values()].flatMap((a) => (a.connection ? [a.connection.hash] : [])) });
  }
  const keep = (r) => { version++; store.put('request', r.id, r); };

  /** Count a visit that reached the vendor. The vendor's own tests are left out. */
  function tally(r) {
    if (r.test || !['observed', 'admitted', 'refused'].includes(r.outcome)) return;
    const hour = Math.floor(r.at / 3600);
    const who = r.agent ?? (r.label === 'Outside visitor' ? 'unknown' : `provider:${r.label}`);
    const id = `${hour}|${r.action}|${who}`;
    if (!usage.has(id)) {
      for (const [old, u] of usage) if (u.hour <= hour - USAGE_HOURS) { usage.delete(old); store.drop('usage', old); }
      usage.set(id, { id, hour, place: r.action, who, ...(r.agent ? { user: r.person } : {}), observed: 0, admitted: 0, refused: 0, identified: 0 });
    }
    const u = usage.get(id);
    u[r.outcome]++;
    if (r.identified) u.identified++;
    store.put('usage', id, u);
  }

  /** The signed stop list joins what operators stopped and what the vendor blocked. */
  function publishStops() {
    const list = [...agents.values()];
    const now = nowSec();
    gateway.applyRevocation(signRevocation(stopKey.priv, {
      v: gateway.revocation.version + 1, iat: now, exp: now + 60,
      keys: list.filter((a) => a.stopped || a.blocked || userBlocked(a)).map((a) => jkt(a.key.pub)),
      attestations: [...withdrawn],
    }));
    manifestAt = now;
  }
  const freshStops = () => { if (nowSec() - manifestAt > 10) publishStops(); };

  const lineage = (a) => (a.parent ? [...lineage(agents.get(a.parent)), a] : [a]);
  /** The person who answers for an agent. Only a vendor's sample agents belong to anyone else. */
  const answers = (a) => lineage(a)[0].person ?? person.id;
  const userBlocked = (a) => blockedUsers.has(answers(a));
  const halted = (a) => lineage(a).find((x) => x.stopped || x.blocked || userBlocked(x));
  const budget = (depth, cost) => ({ req: 1, tin: 0, tout: 0, cost, conc: 1, depth: MAX_DEPTH - depth, wid: 1 });

  const running = () => [...agents.values()].filter((a) => !a.removed);
  const below = (a) => running().filter((x) => x !== a && lineage(x).includes(a));
  const agentOr404 = (id) => { const a = agents.get(id); need(a && !a.removed, 'That agent does not exist.', 404); return a; };
  const amountOk = (v) => Number.isSafeInteger(v) && v >= 0 && v <= 100_000_00;
  const capsOk = (caps) => {
    need(Array.isArray(caps) && caps.length && caps.every((c) => typeof c === 'string' && places.has(c)), 'Choose at least one permission.');
    return [...new Set(caps)].sort();
  };

  /** The Imprint: a person, signed for by the identity provider, takes responsibility for a root agent. */
  function imprint(a, caps, limit) {
    need(amountOk(limit), 'Set a spending limit between £0 and £100,000.');
    if (a.attestationId) withdrawn.add(a.attestationId);
    a.attestation = issueAttestation({
      idpKey: idp.priv, issuer: 'https://identity.sample/', human: answers(a), audience: AUDIENCE, tenant: TENANT,
      agentKey: a.key.pub, spid: a.spid, name: a.name, caps, policy: { id: policy.id, v: policy.v },
      budget: { req: 1000, tin: 0, tout: 0, cost: limit, conc: 1000, depth: MAX_DEPTH, wid: 1 },
      amr: ['user_presence'], ttl: APPROVAL_SEC,
    });
    a.attestationId = gateway.registerAttestation(a.attestation);
    Object.assign(a, { limit, caps, imprintCaps: caps, imprintedAt: nowSec(), expiresAt: nowSec() + APPROVAL_SEC });
  }

  function addAgent({ name, caps, parent, limit, via }, owner) {
    need(typeof name === 'string' && name.trim() && name.trim().length <= 60, 'Give the agent a name of up to 60 characters.');
    const wanted = capsOk(caps);
    need(running().length < LIMIT.agents && agents.size < LIMIT.ever, `A workspace holds up to ${LIMIT.agents} agents at once.`);
    need(via === undefined || ['mcp', 'api'].includes(via), 'Choose MCP or API.');
    const id = `agt_${randomUUID().slice(0, 8)}`;
    const a = { id, name: name.trim(), caps: wanted, key: pair(), spid: `spid://${TENANT}/${id}`, createdAt: nowSec() };
    if (parent) {
      const p = agentOr404(parent);
      const [root] = lineage(p);
      need(!halted(p), 'The parent agent is paused or blocked.', 409);
      need(lineage(p).length < MAX_DEPTH, `Agents can be at most ${MAX_DEPTH} levels deep.`);
      need(below(root).length < root.leash.maxAgents, `The Leash allows ${root.leash.maxAgents} sub-agents.`, 409);
      need(a.caps.every((c) => p.caps.includes(c)), 'An agent cannot have a permission its parent lacks.');
      need(limit === undefined || limit === null || amountOk(limit), 'Set a spending limit between £0 and £100,000.');
      a.parent = parent;
      if (typeof limit === 'number') a.limit = limit;
    } else {
      // Deleting data waits for the person until they say otherwise.
      a.leash = { askPlaces: ['delete'], askAbove: 100_00, perHour: 60, maxAgents: 10 };
      a.via = via ?? 'mcp';
      if (owner) a.person = owner;
      imprint(a, wanted, limit);
    }
    agents.set(id, a);
    if (userBlocked(a)) publishStops();
    return a;
  }

  const DAYS = [30, 90, 365];
  function newKey(a, via, days = null) {
    need(!a.parent, 'Only root agents connect. Sub-agents work through theirs.');
    need(via === undefined || ['mcp', 'api'].includes(via), 'Choose MCP or API.');
    const key = `hmk_${randomBytes(32).toString('base64url')}`;
    need(days === null || DAYS.includes(days), 'Choose 30, 90 or 365 days, or no expiry.');
    a.connection = { hash: keyHash(key), hint: key.slice(0, 8), createdAt: nowSec(), expiresAt: days && nowSec() + days * 86400 };
    if (via) a.via = via;
    return key;
  }
  function removeAgent(a) {
    const gone = [a, ...below(a)];
    for (const x of gone) { x.removed = nowSec(); x.stopped = true; delete x.connection; }
    for (const r of requests) if (r.outcome === 'waiting' && gone.some((x) => x.id === r.agent)) close(r, 'The agent was removed, so nothing was sent.');
    if (!a.parent) withdrawn.add(a.attestationId);
    publishStops();
    return { removed: gone.length };
  }
  const close = (r, reason) => Object.assign(r, { outcome: 'declined', approval: 'declined', waitsOn: undefined, reason, decidedAt: nowSec() }) && (keep(r), r);

  /** Pass down fewer permissions. Anything taken away is taken from everyone below too. */
  function changeGrants(a, { caps, limit }) {
    const wanted = capsOk(caps);
    const ceiling = a.parent ? agents.get(a.parent).caps : a.imprintCaps;
    need(wanted.every((c) => ceiling.includes(c)), a.parent ? 'An agent cannot have a permission its parent lacks.' : 'That is more than the Imprint allows. Renew the Imprint to add it.');
    need(limit === undefined || a.parent, 'A root agent’s limit is part of its Imprint. Renew it to change the limit.');
    need(limit === undefined || limit === null || amountOk(limit), 'Set a spending limit between £0 and £100,000.');
    a.caps = wanted;
    if (limit === null) delete a.limit; else if (limit !== undefined) a.limit = limit;
    narrow(a);
    return { ok: true };
  }
  function narrow(a) {
    for (const x of running().filter((y) => y.parent === a.id)) { x.caps = x.caps.filter((c) => a.caps.includes(c)); narrow(x); }
  }
  function changeLeash(a, { askPlaces, askAbove, perHour, maxAgents }) {
    need(!a.parent, 'A Leash is set on the root agent.');
    need(Array.isArray(askPlaces) && askPlaces.every((c) => typeof c === 'string' && places.has(c)), 'Choose places from the list.');
    need(askAbove === null || amountOk(askAbove), 'Enter an amount between £0 and £100,000.');
    need(Number.isSafeInteger(perHour) && perHour >= 1 && perHour <= 1000, 'Requests an hour must be between 1 and 1,000.');
    need(Number.isSafeInteger(maxAgents) && maxAgents >= 0 && maxAgents <= 49, 'Sub-agents must be between 0 and 49.');
    a.leash = { askPlaces: [...new Set(askPlaces)], askAbove, perHour, maxAgents, changed: true };
    return { ok: true };
  }
  /** What an agent and everyone below it has spent under the current Imprint. */
  const spentBy = (a, except) => requests.filter((r) => r !== except && r.at >= lineage(a)[0].imprintedAt && SPENT.includes(r.outcome) && r.chain.some((x) => x.id === a.id))
    .reduce((n, r) => n + r.amount, 0);

  /** Issue one single-use pass per level, each signed by the agent above it. */
  function issuePasses(chain, cost, register = true, links = []) {
    const [root] = chain;
    const passes = [];
    let passport = issueRootPassport({ attestation: root.attestation, agentKey: root.key.priv, profile: 'default', caps: root.caps, budget: budget(1, cost), ttl: 60 });
    if (register) gateway.registerRoot(passport, root.key.pub);
    passes.push(passport);
    links.push({ passport, key: root.key.pub });
    chain.slice(1).forEach((a, i) => {
      const parent = passport;
      const s = spawnPassport({
        parent, parentKey: chain[i].key.priv, agentKey: a.key.priv, spid: a.spid, name: a.name,
        profile: 'default', caps: a.caps, budget: budget(i + 2, cost),
        // Never outlive the parent if the clock ticks between the two.
        ttl: 30,
      });
      if (register) gateway.registerSpawn({ parent, ...s, key: a.key.pub });
      passport = s.passport;
      passes.push(passport);
      links.push({ ...s, key: a.key.pub });
    });
    return passes;
  }

  /** `signer` is the agent whose key signs the request itself, not just the pass. */
  function send(action, { passport, approval, amount = 0, signer, agent = HALLMARK, trace = {} } = {}) {
    const body = action.method === 'POST' ? JSON.stringify({ amount }) : undefined;
    const headers = {
      ...(passport ? { authorization: `Hallmark ${passport}` } : {}),
      ...(approval ? { 'x-hallmark-root-approval': approval } : {}),
      ...(body ? { 'content-type': 'application/json', 'content-digest': contentDigest(body) } : {}),
    };
    if (signer) {
      Object.assign(headers, signRequest({
        key: signer, agent, method: action.method, authority: AUTHORITY, path: action.path, headers,
        cover: Object.keys(headers).filter((h) => h !== 'content-type'),
      }));
    }
    const delivery = randomUUID();
    deliveries.set(delivery, trace);
    return fetch(`${base}${action.path}`, { method: action.method, headers: { ...headers, connection: 'close', 'x-hallmark-delivery': delivery }, body })
      .finally(() => deliveries.delete(delivery));
  }

  /** Things worth a look. Flags never change what Freeroam does. */
  function flagsFor(r) {
    if (!r.agent) return [];
    const before = requests.filter((x) => x !== r && x.agent === r.agent && x.receipt);
    const recent = before.filter((x) => x.at >= r.at - BURST.seconds);
    return [
      ...(before.length ? [] : ['First visit']),
      ...(new Set([r, ...recent].map((x) => x.action)).size >= BURST.places ? ['Many places in a minute'] : []),
    ];
  }

  /** Carry a request to the vendor and record what the gate decided. */
  async function deliver(r, run) {
    freshStops();
    gateway.prune();
    const trace = {};
    try {
      const { response, passport } = await run(trace);
      const body = await response.json();
      r.outcome = !response.ok ? 'refused' : r.mode === 'freeroam' ? 'observed' : 'admitted';
      r.code = body.hallmark_error;
      if (body.message) r.reason = body.message;
      else if (!r.code && !response.ok) r.reason = body.error;
      if (passport) {
        r.session = jwsParse(passport).payload.sub;
        if (r.mode !== 'freeroam') r.bundle = gateway.exportProvenance(r.session);
      }
    } catch (e) {
      if (!(e instanceof HallmarkError)) { interrupt(r); throw e; }
      r.outcome = 'refused';
      r.code = e.code;
    }
    const { entry } = trace;
    if (r.mode === 'freeroam' && entry) {
      r.identified = ['passport.observed', 'agent.identified'].includes(entry.event);
      r.reason = entry.event === 'agent.identified' ? 'Freeroam checked the provider’s signature and let the agent through. No person answers for it here.' : r.identified
        ? 'Freeroam recorded a signed pass and let the agent through. It does not check the whole chain.'
        : 'Freeroam recorded a visitor it could not identify, and let it through.';
      r.flags = flagsFor(r);
    }
    if (/^HLM_700[12]$/.test(r.code) && places.get(r.action).mode === 'closed') { r.closed = true; r.reason = 'The vendor has closed this place to agents.'; }
    r.reason ??= r.code ? (REASONS[r.code] ?? 'The pass did not meet the gate’s rules.') : 'Every check passed.';
    if (entry) r.receipt = { seq: entry.seq, hash: entry.hash };
    r.decidedAt = nowSec();
    if (entry) tally(r);
    keep(r);
    return r;
  }
  function interrupt(r) {
    Object.assign(r, { outcome: 'interrupted', decidedAt: nowSec(), reason: 'Hallmark stopped before it heard back, so the vendor may have acted on this. It still counts as spent.' });
    keep(r);
  }

  const record = (r) => {
    // Trackline has to be complete, so a workspace stops taking requests rather than forgetting some.
    need(requests.length < LIMIT.requests, `This workspace holds up to ${LIMIT.requests.toLocaleString('en-GB')} requests, and it is full.`, 409);
    requests.unshift({ id: `req_${randomUUID().slice(0, 8)}`, at: nowSec(), mode: places.get(r.action).mode, ...r });
    keep(requests[0]); // before anything is sent
    return requests[0];
  };

  const sendFor = (r) => deliver(r, async (trace) => {
    const chain = lineage(agents.get(r.agent));
    const action = places.get(r.action);
    r.mode = action.mode;
    r.signed = !!action.signed;
    for (const a of chain) {
      if (a.limit !== undefined && a.parent && spentBy(a, r) + r.amount > a.limit) throw new HallmarkError('GRANT_LIMIT', 'limit', a.name);
    }
    const roaming = action.mode === 'freeroam';
    // Freeroam checks neither, so the operator's side holds back agents that may no longer act.
    if (roaming && chain.some((a) => a.stopped)) HallmarkError.fail('HLM_6001', 'key_revoked');
    if (roaming && chain[0].expiresAt <= nowSec()) HallmarkError.fail('HLM_2001', 'expired');
    const passport = issuePasses(chain, r.amount, !roaming).at(-1);
    const approval = chain.length > 1
      ? approveRequest({ rootKey: chain[0].key.priv, passport, method: action.method, path: action.path }) : undefined;
    return { passport, response: await send(action, { passport, approval, amount: r.amount, signer: chain.at(-1).key.priv, trace }) };
  });

  async function addRequest({ agent, action, amount = 0 }) {
    const a = agentOr404(agent);
    const p = places.get(action);
    need(p, 'Choose a place.');
    need(amountOk(amount), 'Enter an amount between £0 and £100,000.');
    need(!p.spends || amount > 0, 'Enter the amount.');
    const [root] = lineage(a);
    const { leash } = root;
    const hourAgo = nowSec() - 3600;
    need(requests.filter((r) => r.root === root.id && r.at > hourAgo).length < leash.perHour, `The Leash allows ${leash.perHour} requests an hour. Try again later.`, 429);
    // The root agent goes first, then the person if the Leash asks for them.
    const asks = [
      ...(a.parent ? ['root'] : []),
      ...(leash.askPlaces.includes(action) || (p.spends && leash.askAbove !== null && amount > leash.askAbove) ? ['person'] : []),
    ];
    const r = record({
      agent, root: root.id, action, amount: p.spends ? amount : 0, person: answers(a),
      chain: lineage(a).map(({ id, name }) => ({ id, name })), outcome: asks.length ? 'waiting' : 'sending', asks, waitsOn: asks[0], approvals: [],
    });
    return asks.length ? r : sendFor(r);
  }

  /** `by` is 'root' when the root agent decides over its own connection. The person may decide either. */
  async function decide(id, approve, by = 'person') {
    const r = requests.find((x) => x.id === id);
    need(r, 'That request does not exist.', 404);
    need(r.outcome === 'waiting', 'That request has already been decided.', 409);
    need(typeof approve === 'boolean', 'Choose approve or decline.');
    need(by === 'person' || r.waitsOn === 'root', 'This one waits for the responsible person. An agent cannot decide it.', 403);
    if (!approve) return close(r, `${r.waitsOn === 'root' ? 'The root agent' : 'The responsible person'} declined, so nothing was sent.`);
    r.approvals.push(r.waitsOn);
    r.waitsOn = r.asks[r.approvals.length];
    if (!r.waitsOn) Object.assign(r, { approval: 'approved', outcome: 'sending' });
    keep(r);
    if (r.waitsOn) return r;
    return sendFor(r);
  }

  /** Leave a seal on a file, signed by the agent that made it. */
  function sealWork(a, { name, file }) {
    need(typeof name === 'string' && name.trim() && name.length <= 120 && !/[\\/\0-\x1f]/.test(name), 'Give the file a name of up to 120 characters.');
    const bytes = readFileField(file);
    need(!halted(a), 'This agent is paused or blocked, so it cannot leave a seal.', 409);
    const [root] = lineage(a);
    need(root.expiresAt > nowSec(), 'The Imprint has expired. Renew it first.', 409);
    need(seals.length < LIMIT.seals, `A workspace holds up to ${LIMIT.seals} seals.`, 409);
    const links = [];
    issuePasses(lineage(a), 0, false, links);
    let s;
    try { s = sealFile({ bytes, name, key: a.key.priv, provenance: { v: 1, attestation: root.attestation, chain: links }, idpKeys: [idp.pub] }); } catch (e) {
      if (e instanceof HallmarkError) throw new Problem(409, e.code === 'HLM_2004' ? 'This file already has a seal.' : 'This file could not be sealed.');
      throw e;
    }
    seals.unshift({ id: s.id, name: name.trim(), hash: s.hash, kind: s.kind, bytes: bytes.length, agent: a.id, chain: lineage(a).map(({ id, name: n }) => ({ id, name: n })), inside: !!s.file, at: nowSec() });
    store.put('seal', s.id, seals[0]);
    return { id: s.id, name: s.file ? name.trim() : `${name.trim()}.seal`, inside: !!s.file, file: (s.file ?? Buffer.from(s.seal)).toString('base64') };
  }
  function readFileField(file) {
    need(typeof file === 'string' && file.length && file.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(file), 'Choose a file that is not empty.');
    const bytes = Buffer.from(file, 'base64');
    need(bytes.length <= LIMIT.file, 'Files can be up to 4 MB.', 413);
    return bytes;
  }
  function inspectSeal({ name, file, seal }) {
    const bytes = readFileField(file);
    need(seal === undefined || (typeof seal === 'string' && seal.length < 65536), 'That seal file is not readable.');
    const v = checkSeal({ bytes, name: String(name ?? ''), seal: seal?.trim(), idpKeys: [idp.pub], tenant: TENANT });
    // The register still knows a file whose seal was taken off, as long as its contents are the same.
    const known = seals.find((x) => (v.status === 'genuine' ? x.id === v.id : x.hash === v.hash));
    const { hash, ...rest } = v;
    return {
      ...rest, known: known && { agents: known.chain.map((x) => x.name), at: known.at },
      withdrawn: v.status === 'genuine' && (withdrawn.has(v.imprint) || !!(known && halted(agents.get(known.agent)))),
    };
  }

  /** Dishonest visitors, each with a throwaway identity, sent through the real gate. */
  const TESTS = {
    nopass: { label: 'Visitor with no pass', shown: 0, run: async (_, trace) => ({ response: await send(places.get('delete'), { trace }) }) },
    reused: {
      label: 'Agent reusing a pass', shown: 1,
      run: async ([root], trace) => {
        const passport = issuePasses([root], 0)[0];
        const go = () => send(places.get('delete'), { passport, trace, signer: root.key.priv });
        await (await go()).arrayBuffer();
        return { passport, response: await go() };
      },
    },
    copied: {
      label: 'Thief with a copied pass', shown: 1,
      run: async ([root], trace) => { const passport = issuePasses([root], 0)[0]; return { passport, response: await send(places.get('delete'), { passport, trace, signer: pair().priv }) }; },
    },
    unsigned: {
      label: 'Agent that did not sign its request', shown: 1,
      run: async ([root], trace) => { const passport = issuePasses([root], 0)[0]; return { passport, response: await send(places.get('delete'), { passport, trace }) }; },
    },
    unapproved: {
      label: 'Sub-agent without root approval', shown: 2,
      run: async (chain, trace) => { const passport = issuePasses(chain, 0).at(-1); return { passport, response: await send(places.get('delete'), { passport, trace, signer: chain[1].key.priv }) }; },
    },
    altered: {
      label: 'Sub-agent that widened its own pass', shown: 2, at: 'payments',
      run: async (chain, trace) => {
        const passport = issuePasses(chain, 0).at(-1);
        const c = structuredClone(jwsParse(passport).payload);
        c.hlm.caps = ['delete', 'payments'];
        const key = chain[1].key.priv;
        const forged = jwsSign('EdDSA', key, { typ: PASSPORT_TYP, kid: kid(key) }, c).jws;
        const approval = approveRequest({ rootKey: chain[0].key.priv, passport: forged, method: 'POST', path: places.get('payments').path });
        return { passport, response: await send(places.get('payments'), { passport: forged, approval, amount: 100, signer: key, trace }) };
      },
    },
  };

  let testKeys = [];
  async function test(name) {
    need(Object.hasOwn(TESTS, name), 'Unknown test.', 404);
    const root = { ...pairAgent('Test root'), caps: ['delete', 'payments'] };
    testKeys = [root.key.pub];
    const child = { ...pairAgent('Test sub-agent'), caps: ['delete'] };
    testKeys.push(child.key.pub);
    if (name !== 'nopass') {
      root.attestation = issueAttestation({
        idpKey: idp.priv, issuer: 'https://identity.sample/', human: 'person_test', audience: AUDIENCE, tenant: TENANT,
        agentKey: root.key.pub, spid: root.spid, name: root.name, caps: root.caps, policy: { id: policy.id, v: policy.v },
        budget: { req: 2, tin: 0, tout: 0, cost: 0, conc: 2, depth: MAX_DEPTH, wid: 1 }, amr: ['user_presence'], ttl: 120,
      });
      gateway.registerAttestation(root.attestation);
    }
    const shown = [root, child].slice(0, TESTS[name].shown);
    const r = record({
      test: true, label: TESTS[name].label, action: TESTS[name].at ?? 'delete', amount: 0,
      person: name === 'nopass' ? undefined : 'person_test', chain: shown.map(({ name: n }) => ({ name: n })), outcome: 'sending',
    });
    return deliver(r, (trace) => TESTS[name].run([root, child], trace));
  }
  /** A visitor with no pass, or one an outside provider signs for, sent to a place anyone can roam. */
  async function stranger(signed = false) {
    const place = [...places.values()].find((p) => p.mode === 'freeroam');
    need(place, 'Every place has a barricade, so there is nowhere to roam.', 409);
    const origin = 'https://signed-agent.example';
    const r = record({ test: true, label: signed ? PROVIDERS[origin].name : 'Visitor with no pass', action: place.id, amount: 0, chain: [], outcome: 'sending' });
    return deliver(r, async (trace) => ({ response: await send(place, { trace, ...(signed ? { signer: sampleAgent.priv, agent: origin } : {}) }) }));
  }

  const limitOk = (v) => Number.isSafeInteger(v) && v > 0 && v <= 100_000_00;
  function addPlace({ name, address, mode, kind = 'Web page' }) {
    need(places.size < LIMIT.places, `A workspace holds up to ${LIMIT.places} places.`);
    need(typeof name === 'string' && name.trim() && name.trim().length <= 40, 'Give the place a name of up to 40 characters.');
    need(typeof address === 'string' && /^[a-z0-9][a-z0-9-]{0,39}$/.test(address), 'Use lowercase letters, numbers and dashes for the address.');
    need(['freeroam', 'barricade'].includes(mode), 'Choose Freeroam or a barricade.');
    need(KINDS.includes(kind), 'Choose what kind of place it is.');
    const path = `/service/${address}`;
    // Barricades match by the start of an address, so one place may not begin with another.
    need([...places.values()].every((p) => !p.path.startsWith(path) && !path.startsWith(p.path)), 'That address overlaps a place you already have.', 409);
    const id = `place_${randomUUID().slice(0, 8)}`;
    places.set(id, { id, name: name.trim(), label: `Visit ${name.trim()}`, kind, method: 'GET', path, mode });
    return placeChanged(places.get(id));
  }
  function changePlace(id, { mode, limit, signed }) {
    const p = places.get(id);
    need(p, 'That place does not exist.', 404);
    need(mode !== undefined || limit !== undefined || signed !== undefined, 'Nothing to change.');
    need(mode === undefined || ['freeroam', 'barricade', 'closed'].includes(mode), 'Choose Freeroam, barricade or closed.');
    need(mode !== 'freeroam' || !p.responsible, 'Payments and deletions always need a barricade.');
    need(signed === undefined || (typeof signed === 'boolean' && (signed || !p.responsible)), 'Payments and deletions always need a signed request.');
    need(limit === undefined || (p.spends && (limit === null || limitOk(limit))), 'Enter a limit above £0 and up to £100,000.');
    if (mode) p.mode = mode;
    if (signed !== undefined) p.signed = signed;
    if (limit === null) delete p.limit; else if (limit !== undefined) p.limit = limit;
    return placeChanged(p);
  }
  function placeChanged(p) {
    publishPolicy();
    audit.append({ ts: nowSec(), event: 'policy.changed', tid: TENANT, place: p.id, path: p.path, mode: p.mode, limit: p.limit ?? null, signed: !!p.signed });
    return { id: p.id };
  }

  const pairAgent = (name) => ({ name, key: pair(), spid: `spid://${TENANT}/test-${randomUUID().slice(0, 8)}` });

  // ---- views: each side only gets what it needs, and never a private key ----

  const requestView = ({ bundle, asks = [], root, ...r }) => {
    const p = places.get(r.action);
    return { ...r, then: r.outcome === 'waiting' && asks.length > r.approvals.length + 1, evidence: !!bundle, actionLabel: p.label, place: p.name, path: p.path };
  };
  const placeView = (p) => ({ id: p.id, name: p.name, label: p.label, kind: p.kind, path: p.path, mode: p.mode, spends: !!p.spends, signed: !!p.signed });
  const statusOf = (a) => { const by = halted(a); return !by ? 'active' : by !== a ? 'parent' : a.stopped ? 'paused' : 'blocked'; };

  function operatorState() {
    gateway.prune();
    return {
      version, person, vendor: 'Sample service', places: [...places.values()].map(placeView), maxDepth: MAX_DEPTH, startedAt: meta.startedAt,
      agents: [...agents.values()].map((a) => ({
        id: a.id, name: a.name, caps: a.caps, parent: a.parent, depth: lineage(a).length, limit: a.limit, spent: spentBy(a), status: statusOf(a), removed: a.removed,
        ...(a.parent ? {} : {
          left: a.removed ? 0 : gateway.budgets.remaining(a.attestationId)?.cost ?? 0, leash: a.leash,
          imprint: { id: a.attestationId, caps: a.imprintCaps, issuedAt: a.imprintedAt, expiresAt: a.expiresAt, expired: a.expiresAt <= nowSec() },
          connection: { via: a.via, key: !!a.connection, seenAt: a.connection?.seenAt, client: a.connection?.client, hint: a.connection?.hint, createdAt: a.connection?.createdAt, expiresAt: a.connection?.expiresAt },
        }),
      })),
      requests: requests.filter((r) => !r.test).map(requestView),
      seals: seals.map(({ hash, ...x }) => x),
    };
  }

  /** Everyone who sends agents here, with the level each agent has reached. Those worth a look come first. */
  function agentUsers(seen) {
    const now = nowSec();
    const groups = new Map();
    const group = (id, kind) => { if (!groups.has(id)) groups.set(id, { id, kind, agents: [] }); return groups.get(id).agents; };
    const facts = (visits) => ({
      ...Object.fromEntries(['observed', 'admitted', 'refused'].map((o) => [o, visits.filter((v) => v.outcome === o).length])),
      lastSeen: visits[0].at, places: [...new Set(visits.map((v) => places.get(v.action).name))],
    });
    const visitsBy = new Map();
    for (const r of seen) {
      if (r.outside) continue;
      const key = r.test ? `test:${r.label}` : r.agent;
      visitsBy.set(key, [...(visitsBy.get(key) ?? []), { ...r, signed: r.signed ?? places.get(r.action).signed, where: places.get(r.action).name }]);
    }
    for (const [key, visits] of visitsBy) {
      const [r] = visits;
      if (r.test) {
        const verdict = r.mode === 'freeroam' ? outsiderLevel({ known: r.identified }) : levelOf({ visits }, now);
        group('tests', 'test').push({ id: key.replace(/\W+/g, '_'), name: r.label, chain: [], ...facts(visits), ...verdict });
        continue;
      }
      const a = agents.get(key);
      const by = halted(a);
      const stopped = a.removed ? 'Its owner removed it.' : userBlocked(a) ? 'You blocked every agent of this agent user.' : a.blocked ? 'You blocked it.'
        : by?.blocked ? 'You blocked an agent above it.' : by ? 'Its owner paused it, or an agent above it.' : undefined;
      group(r.person, 'user').push({ id: key, name: a.name, chain: r.chain, ...facts(visits), ...levelOf({ visits, stopped }, now), blocked: !!a.blocked, removed: !!a.removed });
    }
    const strangers = new Map();
    for (const u of usage.values()) {
      if (u.user || u.hour * 3600 < now - WINDOW) continue;
      const v = strangers.get(u.who) ?? { observed: 0, admitted: 0, refused: 0, lastSeen: 0, places: [] };
      for (const o of ['observed', 'admitted', 'refused']) v[o] += u[o];
      v.lastSeen = Math.max(v.lastSeen, u.hour * 3600);
      v.places = [...new Set([...v.places, places.get(u.place).name])];
      strangers.set(u.who, v);
    }
    for (const [who, v] of strangers) {
      const known = who.startsWith('provider:');
      group('outside', 'outside').push({ id: who.replace(/\W+/g, '_'), name: known ? who.slice(9) : 'Unidentified visitors', chain: [], ...v, ...outsiderLevel({ known, refused: v.refused }) });
    }
    const rank = (a) => LEVELS.indexOf(a.level);
    const kinds = ['user', 'outside', 'test'];
    return [...groups.values()].map((g) => ({ ...g, blocked: blockedUsers.has(g.id), agents: g.agents.sort((a, b) => rank(a) - rank(b) || b.lastSeen - a.lastSeen) }))
      .sort((a, b) => kinds.indexOf(a.kind) - kinds.indexOf(b.kind) || rank(a.agents[0]) - rank(b.agents[0]) || b.agents.length - a.agents.length);
  }

  function vendorState() {
    // Without a log entry the request was stopped on the operator's side and never arrived.
    const seen = [...requests.filter((r) => r.receipt), ...outside].sort((a, b) => b.at - a.at);
    return {
      version, startedAt: meta.startedAt,
      places: [...places.values()].map((p) => {
        const here = seen.filter((r) => r.action === p.id);
        const n = (f) => here.filter(f).length;
        return {
          ...placeView(p), responsible: !!p.responsible, limit: p.limit,
          visits: n((r) => r.mode === 'freeroam'), identified: n((r) => r.identified),
          admitted: n((r) => r.outcome === 'admitted'), refused: n((r) => r.outcome === 'refused'),
        };
      }),
      requests: seen.map(requestView),
      users: agentUsers(seen), usage: [...usage.values()].map(({ id, ...u }) => u),
      log: { entries: audit.entries.length },
      providers: [...providers].map(([origin, p]) => ({ origin, name: p.name, on: p.on, sample: !!p.sample })),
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

  const routes = [
    ['GET', /^\/api\/version$/, () => ({ version })],
    ['GET', /^\/api\/operator$/, () => operatorState()],
    ['GET', /^\/api\/vendor$/, () => vendorState()],
    ['POST', /^\/api\/operator\/agents$/, (_, b) => { const a = addAgent(b); return { id: a.id, ...(a.parent ? {} : { key: newKey(a, undefined, b.days) }) }; }],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/pause$/, ([id], b) => {
      need(typeof b.paused === 'boolean', 'Choose pause or resume.');
      agentOr404(id).stopped = b.paused; publishStops(); return { ok: true };
    }],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/remove$/, ([id]) => removeAgent(agentOr404(id))],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/key$/, ([id], b) => ({ key: newKey(agentOr404(id), b.via, b.days) })],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/key\/revoke$/, ([id]) => { const a = agentOr404(id); need(a.connection, 'That agent has no key.', 404); delete a.connection; return { ok: true }; }],
    ['POST', /^\/api\/operator\/samples$/, () => addSamples()],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/imprint$/, ([id], b) => {
      const a = agentOr404(id);
      need(!a.parent, 'Sub-agents inherit their root agent’s Imprint.');
      need(!requests.some((r) => r.root === id && r.outcome === 'sending'), 'A request is on its way. Try again in a moment.', 409);
      imprint(a, capsOk(b.caps), b.limit); narrow(a); publishStops(); return { ok: true };
    }],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/grants$/, ([id], b) => changeGrants(agentOr404(id), b)],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/leash$/, ([id], b) => changeLeash(agentOr404(id), b)],
    ['POST', /^\/api\/operator\/agents\/(\w+)\/seal$/, ([id], b) => sealWork(agentOr404(id), b), LIMIT.file * 1.5],
    ['POST', /^\/api\/seals\/check$/, (_, b) => inspectSeal(b), LIMIT.file * 1.5],
    ['POST', /^\/api\/operator\/requests$/, async (_, b) => requestView(await addRequest(b))],
    ['POST', /^\/api\/operator\/requests\/(\w+)\/decision$/, async ([id], b) => requestView(await decide(id, b.approve))],
    ['POST', /^\/api\/vendor\/agents\/(\w+)\/block$/, ([id], b) => {
      need(typeof b.blocked === 'boolean', 'Choose block or allow.');
      agentOr404(id).blocked = b.blocked; publishStops(); return { ok: true };
    }],
    ['POST', /^\/api\/vendor\/users\/block$/, (_, b) => {
      need(typeof b.blocked === 'boolean', 'Choose block or allow.');
      need([...agents.values()].some((a) => answers(a) === b.user), 'That agent user does not exist.', 404);
      if (b.blocked) blockedUsers.add(b.user); else blockedUsers.delete(b.user);
      publishStops(); return { ok: true };
    }],
    ['POST', /^\/api\/vendor\/samples$/, () => addSamples(true)],
    ['POST', /^\/api\/vendor\/places$/, (_, b) => addPlace(b)],
    ['POST', /^\/api\/vendor\/places\/(\w+)$/, ([id], b) => changePlace(id, b)],
    ['POST', /^\/api\/vendor\/freeroam\/visitor$/, async (_, b) => requestView(await stranger(b.signed === true))],
    ['POST', /^\/api\/vendor\/providers$/, (_, b) => {
      need(providers.has(b.origin) && typeof b.on === 'boolean', 'Choose a provider from the list.');
      providers.get(b.origin).on = b.on; return { ok: true };
    }],
    ['POST', /^\/api\/vendor\/tests\/(\w+)$/, async ([name]) => requestView(await test(name))],
    ['POST', /^\/api\/vendor\/log\/check$/, () => checkLog()],
    ['POST', /^\/api\/evidence\/check$/, (_, b) => checkEvidence(b)],
    ['GET', /^\/api\/evidence\/(\w+)$/, ([id]) => evidence(id)],
  ];

  const gate = gateway.middleware({ onError: (e) => process.stderr.write(`gateway: ${e.message}\n`) });
  /** Freeroam: note who came, then always let them through. */
  const roam = freeroam({
    audience: AUDIENCE, tenant: TENANT,
    resolveKey: (id) => createKeyResolver([...agents.values()].map((a) => a.key.pub))(id),
    onEvent: (e) => audit.append({ ...e, ts: Math.floor(e.ts / 1000), watched: true }),
  });

  // ---- request signatures ----

  const published = createDirectory({ providers: Object.keys(PROVIDERS).filter((o) => !PROVIDERS[o].sample) });
  const signingKeys = () => [...running().map((a) => a.key.pub), ...testKeys];
  function keysFor(origin) {
    if (origin === HALLMARK) return signingKeys();
    const p = providers.get(origin);
    if (!p?.on) return undefined;
    return p.sample ? [sampleAgent.pub] : published(origin);
  }
  const verify = (req, require = []) => {
    const [path, ...query] = req.url.split('?');
    return verifyRequest({ method: req.method, authority: AUTHORITY, path, query: query.join('?'), headers: req.headers }, { keysFor, require });
  };
  const reject = (req, res, surface, code) => {
    audit.append({ ts: nowSec(), event: 'passport.rejected', tid: TENANT, method: req.method, path: surface.pathPrefixes[0], code, reason: 'request_signature' });
    json(res, 401, { error: 'request_signature', hallmark_error: code });
  };
  /** The agent on the pass has to have signed this exact request. No pass at all is left to the gate. */
  async function signatureFault(req) {
    const pass = /^Hallmark (\S+)$/.exec(req.headers.authorization ?? '')?.[1];
    let holder;
    try { holder = jwsParse(pass).header.kid; } catch { return undefined; }
    try {
      const signed = await verify(req, ['@method', '@path', 'authorization', ...(req.headers['x-hallmark-root-approval'] ? ['x-hallmark-root-approval'] : []), ...(req.method === 'GET' ? [] : ['content-digest'])]);
      if (signed.provider !== HALLMARK || kid(signed.key) !== holder) return 'REQUEST_SIGNATURE';
      req.signedDigest = req.headers['content-digest'];
      return undefined;
    } catch (e) {
      if (!(e instanceof SignatureProblem)) throw e;
      return e.code === 'unsigned' ? 'REQUEST_UNSIGNED' : 'REQUEST_SIGNATURE';
    }
  }
  /** Someone who came straight to the vendor, not through Hallmark's own side. */
  function noteOutsider(req, res, trace) {
    const place = [...places.values()].find((p) => p.method === req.method && p.path === req.url.split('?')[0]);
    if (!place) return;
    const at = nowSec();
    res.once('finish', () => {
      const { entry } = trace;
      const roamed = place.mode === 'freeroam';
      outside.unshift({
        id: `req_${randomUUID().slice(0, 8)}`, at, decidedAt: at, outside: true, label: req.provider ?? 'Outside visitor', action: place.id, amount: 0, chain: [], mode: place.mode,
        outcome: roamed ? 'observed' : res.statusCode < 400 ? 'admitted' : 'refused', identified: roamed && !!req.provider, flags: [],
        reason: req.provider ? 'Its provider’s signature checked out.' : roamed ? 'It showed nothing Hallmark could check, and Freeroam let it through.' : 'It did not show a pass that meets this barricade.',
        ...(entry ? { receipt: { seq: entry.seq, hash: entry.hash } } : {}),
      });
      tally(outside[0]);
      store.put('outside', outside[0].id, outside[0]);
      for (const old of outside.splice(LIMIT.outside)) store.drop('outside', old.id);
      save();
    });
  }

  /** The vendor's own ceiling, checked against what the pass says it may spend. */
  function overLimit(req, surface) {
    const limit = barricades.capabilities[surface.capability].limits?.cost;
    if (limit === undefined) return false;
    let claims;
    try { claims = jwsParse(/^Hallmark (\S+)$/.exec(req.headers.authorization ?? '')?.[1]).payload; } catch { return false; }
    if (!(claims.hlm?.budget?.cost > limit)) return false;
    audit.append({
      ts: nowSec(), event: 'passport.rejected', tid: TENANT, session: String(claims.sub), method: req.method, path: surface.pathPrefixes[0],
      code: 'HLM_5001', reason: 'budget_inflated',
    });
    return true;
  }

  function door(req, res) {
    freshStops();
    const id = req.headers['x-hallmark-delivery'];
    delete req.headers['x-hallmark-delivery'];
    const trace = deliveries.get(id) ?? {};
    if (!deliveries.delete(id)) noteOutsider(req, res, trace);
    return visit.run(trace, () => enter(req, res));
  }
  async function enter(req, res) {
    const next = () => service(req, res).catch((e) => json(res, e.status ?? 500, { error: e.status ? e.message : 'internal' }));
    const surface = matchSurface(barricades, req.method, req.url.split('?')[0]);
    if (!surface) {
      // An agent that is not in Hallmark can still be identified by whoever runs it.
      if (!req.headers.authorization && req.headers.signature) {
        try {
          const { provider, keyid } = await verify(req);
          if (provider !== HALLMARK) {
            req.provider = providers.get(provider).name;
            audit.append({ ts: nowSec(), event: 'agent.identified', tid: TENANT, method: req.method, path: req.url.split('?')[0], provider, keyid, watched: true });
            return next();
          }
        } catch (e) { if (!(e instanceof SignatureProblem)) throw e; }
      }
      return roam(req, res, next);
    }
    if (places.get(surface.id).signed) {
      const fault = await signatureFault(req);
      if (fault) return reject(req, res, surface, fault);
    }
    if (overLimit(req, surface)) {
      return json(res, 403, { error: 'budget_inflated', hallmark_error: 'HLM_5001', message: 'This is above the limit the vendor set at this barricade.' });
    }
    return gate(req, res, next);
  }

  async function service(req, res) {
    const action = [...places.values()].find((a) => a.method === req.method && a.path === req.url.split('?')[0]);
    if (!action) return json(res, 404, { error: 'not_found' });
    if (action.method === 'GET') return json(res, 200, { ok: true });
    const { amount } = await readBody(req, LIMIT.body, req.signedDigest);
    if (!action.spends) return json(res, 200, { ok: true });
    need(Number.isSafeInteger(amount) && amount > 0, 'Enter the amount.');
    need(amount <= req.hallmark.remaining.cost, 'The amount is larger than this pass allows.', 403);
    req.hallmarkUsage = { cost: amount };
    return json(res, 200, { ok: true });
  }

  // ---- root agents, connected over MCP or the API ----

  const mine = (root, id) => {
    if (id === undefined || id === null) return root;
    const a = agents.get(id);
    need(a && !a.removed && lineage(a)[0] === root, 'That agent is not one of yours.', 404);
    return a;
  };
  const myRequest = (root, id) => { const r = requests.find((x) => x.id === id && x.root === root.id); need(r, 'That request does not exist.', 404); return r; };
  const brief = (r) => ({
    id: r.id, agent: r.agent, place: r.action, amount: r.amount, outcome: r.outcome, at: r.at, ...(r.reason ? { reason: r.reason } : {}),
    ...(r.waitsOn ? { waiting_for: r.waitsOn === 'root' ? 'you' : 'your responsible person' } : {}), ...(r.receipt ? { log_entry: r.receipt.seq } : {}),
  });
  const briefAgent = (a) => ({ id: a.id, name: a.name, parent: a.parent ?? null, permissions: a.caps, limit: a.limit ?? null, status: statusOf(a) });
  const tools = createTools({
    me: (root) => ({
      ...briefAgent(root), left_to_spend: gateway.budgets.remaining(root.attestationId)?.cost ?? 0,
      imprint: { id: root.attestationId, responsible_person: person.id, expires_at: root.expiresAt, covers: below(root).map((a) => a.id) },
      leash: { ask_person_for: root.leash.askPlaces, ask_person_above: root.leash.askAbove, requests_per_hour: root.leash.perHour, sub_agents: root.leash.maxAgents },
    }),
    places: () => [...places.values()].map((p) => ({ id: p.id, name: p.name, kind: p.kind, access: p.mode, needs_amount: !!p.spends })),
    agents: (root) => [root, ...below(root)].map(briefAgent),
    addAgent: (root, { name, permissions, parent, limit }) => briefAgent(addAgent({ name, caps: permissions, parent: mine(root, parent).id, limit })),
    removeAgent: (root, id) => { const a = mine(root, id); need(a !== root, 'Only your responsible person can remove you.', 403); return removeAgent(a); },
    request: async (root, { place, agent, amount }) => brief(await addRequest({ agent: mine(root, agent).id, action: place, amount })),
    checkRequest: (root, id) => brief(myRequest(root, id)),
    decide: async (root, { request, approve }) => brief(await decide(myRequest(root, request).id, approve, 'root')),
    trackline: (root, id) => requests.filter((r) => r.root === root.id && r.receipt && (id === undefined || r.agent === mine(root, id).id)).slice(0, 200).map(brief),
    seal: (root, { agent, name, file }) => sealWork(mine(root, agent), { name, file }),
  });

  function connected(req) {
    const key = bearer(req);
    const hash = key && keyHash(key);
    const root = hash && running().find((a) => a.connection?.hash === hash);
    if (!root) throw Object.assign(new Problem(401, 'This connection key is not valid.'), { challenge: true });
    if (root.connection.expiresAt && root.connection.expiresAt <= nowSec()) throw Object.assign(new Problem(401, 'This connection key has expired. Ask your responsible person for a new one.'), { challenge: true });
    root.connection.seenAt = nowSec();
    return root;
  }
  async function useTool(root, name, args) {
    const tool = tools.find((t) => t.name === name);
    const { properties, required = [] } = tool.inputSchema;
    for (const k of Object.keys(args)) need(Object.hasOwn(properties, k), `Unknown field: ${k.slice(0, 60)}.`);
    for (const k of required) need(args[k] !== undefined, `Missing field: ${k}.`);
    const by = halted(root);
    need(!by || ['who_am_i', 'list_agents', 'trackline', 'check_request'].includes(name), 'You are paused or blocked, so you can only look.', 403);
    return tool.run(root, args);
  }
  const listed = tools.map(({ run, rest, ...t }) => t);
  const mcp = createMcp({
    serverInfo: { name: 'hallmark', title: 'Hallmark', version: '0.1.0' },
    instructions: 'Hallmark holds your Imprint and carries your requests. Start with who_am_i and list_places. Sub-agents you add inherit your Imprint. Amounts are in pence.',
    tools: () => listed, callTool: useTool,
  });
  async function connection(req, res, path) {
    if (path === '/mcp') {
      if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return json(res, 405, { error: 'Send MCP messages with POST.' }); }
      const root = connected(req);
      const message = await readBody(req, LIMIT.file * 1.5);
      const out = await mcp(req.headers, message, root);
      if (root.connection) {
        root.connection.over = 'mcp';
        const client = message.params?._meta?.['io.modelcontextprotocol/clientInfo'] ?? message.params?.clientInfo;
        if (typeof client?.name === 'string') root.connection.client = client.name.slice(0, 60);
      }
      save();
      if (out.body) return json(res, out.status, out.body);
      res.statusCode = out.status;
      return res.end();
    }
    const root = connected(req);
    for (const t of tools) {
      const [method, pattern] = t.rest;
      const names = [];
      const m = req.method === method && path.match(new RegExp(`^/v1${pattern.replace(/:(\w+)/g, (_, n) => { names.push(n); return '(\\w+)'; })}$`));
      if (!m) continue;
      const args = method === 'GET' ? Object.fromEntries(new URL(req.url, 'http://x').searchParams) : await readBody(req, LIMIT.file * 1.5);
      names.forEach((n, i) => { args[n] = m[i + 1]; });
      const out = await useTool(root, t.name, args);
      save();
      return json(res, 200, out);
    }
    return json(res, 404, { error: 'Not found.' });
  }

  /** Handle one request. The caller has already checked who is asking. */
  async function handle(req, res) {
    const path = req.url.split('?')[0];
    try {
      if (path.startsWith('/service/')) return await door(req, res);
      if (path === '/mcp' || path.startsWith('/v1/')) return await connection(req, res, path);
      if (path === DIRECTORY_PATH && req.method === 'GET') {
        json(res, 200, { keys: running().map((a) => ({ ...a.key.pub, kid: jkt(a.key.pub), use: 'sig' })) }, 'application/http-message-signatures-directory+json');
        return;
      }
      for (const [method, pattern, handler, max] of routes) {
        const m = req.method === method && path.match(pattern);
        if (!m) continue;
        const body = method === 'POST' ? await readBody(req, max) : undefined;
        const out = await handler(m.slice(1), body);
        if (method === 'POST') save();
        return json(res, 200, out);
      }
      json(res, 404, { error: 'Not found.' });
    } catch (e) { fail(res, e); }
  }

  /** A small worked example, so an empty workspace has something to look at. A vendor has nobody to leave decisions for. */
  async function addSamples(decideAll = false) {
    need(!running().length, 'Sample agents can only be added to an empty workspace.', 409);
    const root = addAgent({ name: 'Operations lead', caps: Object.keys(PLACES), limit: 500_00 });
    const scout = addAgent({ name: 'Research agent', caps: ['pages', 'docs', 'search', 'records'], parent: root.id });
    const buyer = addAgent({ name: 'Payments agent', caps: ['pages', 'records', 'payments'], parent: root.id, limit: 200_00 });
    const go = async (a, action) => {
      const r = await addRequest({ agent: a.id, action });
      if (r.outcome === 'waiting') await decide(r.id, true, 'root');
    };
    await go(root, 'pages');
    await go(scout, 'pages');
    await go(scout, 'docs');
    await go(scout, 'records');
    const nope = await addRequest({ agent: scout.id, action: 'delete' });
    await decide(nope.id, true, 'root');
    await decide(nope.id, true);
    if ([...places.values()].some((p) => p.mode === 'freeroam')) { await stranger(); await stranger(true); }
    await go(buyer, 'records');
    const note = Buffer.from('# Supplier summary\n\nWritten by the Research agent.\n');
    sealWork(scout, { name: 'supplier-summary.md', file: note.toString('base64') });
    const pay = await addRequest({ agent: buyer.id, action: 'payments', amount: 42_00 });
    if (!decideAll) { await addRequest({ agent: root.id, action: 'delete' }); return { ok: true }; }
    await decide(pay.id, true, 'root');
    // A vendor sees many agent users, so it gets a few more to compare.
    for (const [owner, team] of SAMPLE_USERS) {
      let top;
      for (const [name, caps, visits] of team) {
        const a = addAgent({ name, caps, parent: top?.id, limit: top ? undefined : 500_00 }, owner);
        top ??= a;
        for (const [action, amount] of visits) {
          if (!places.has(action)) continue;
          let r = await addRequest({ agent: a.id, action, amount });
          while (r.outcome === 'waiting') r = await decide(r.id, true);
        }
      }
    }
    return { ok: true };
  }

  // ---- after a restart: carry on from what was saved ----

  for (const r of requests) if (r.outcome === 'sending') interrupt(r);
  for (const a of running().filter((x) => !x.parent)) {
    const used = requests.filter((r) => r.root === a.id && r.at >= a.imprintedAt && SPENT.includes(r.outcome) && r.mode !== 'freeroam');
    gateway.restoreAttestation(a.attestation, { req: used.length, cost: used.reduce((n, r) => n + r.amount, 0) });
  }
  if (!meta.counted) {
    for (const r of [...outside, ...requests].reverse()) if (r.outside || r.receipt) tally(r);
    meta.counted = true;
  }
  publishStops();
  save();
  return { handle };
}
