// Lineage rules (spec §8.2, §8.5) and the request-time procedure (spec §16).
// Pure with respect to I/O: every key, policy and registry is supplied locally.

import { jwsVerify, seal, HallmarkError, BUDGET_FIELDS } from '@pascaal/hallmark';

export const PASSPORT_TYP = 'hallmark+agent-passport';
export const ATTESTATION_TYP = 'hallmark+root-attestation';
export const SPAWN_TYP = 'hallmark+spawn-authorization';
export const APPROVAL_TYP = 'hallmark+root-approval';
export const POP_TYP = 'hallmark-pop+jws';
export const POP_MAX_AGE_SEC = 30;

const fail = HallmarkError.fail;
const isStr = (v) => typeof v === 'string' && v.length > 0;
const isInt = (v) => Number.isSafeInteger(v) && v >= 0;
const isStrings = (v) => Array.isArray(v) && v.length > 0 && v.every(isStr);
export const list = (v) => (Array.isArray(v) ? v : [v]);

/** Every field is mandatory: an omitted field would read as "unlimited". */
export function assertBudget(budget) {
  if (!budget || typeof budget !== 'object' || BUDGET_FIELDS.some((f) => !isInt(budget[f]))) {
    fail('HLM_1005', 'malformed', `budget must set ${BUDGET_FIELDS.join(', ')} to non-negative safe integers`);
  }
}

function assertCommon(c) {
  if (!c.hlm || typeof c.hlm !== 'object' || c.hlm.v !== 1) fail('HLM_1005', 'malformed', 'hlm.v must be 1');
  if (![c.iss, c.sub, c.jti, c.hlm.tid].every(isStr) || !isStrings(list(c.aud))
      || ![c.iat, c.nbf, c.exp].every(isInt) || c.exp <= c.nbf) {
    fail('HLM_1005', 'malformed', 'registered claims are missing or invalid');
  }
  if (!isStr(c.hlm.pol?.id) || !isInt(c.hlm.pol?.v)) fail('HLM_1005', 'malformed', 'hlm.pol is invalid');
  if (c.cnf !== undefined && !isStr(c.cnf?.jkt)) fail('HLM_1005', 'malformed', 'cnf.jkt is invalid');
  assertBudget(c.hlm.budget);
}

export function assertPassport(c) {
  assertCommon(c);
  if (!isStr(c.azp) || !isInt(c.sqn) || !isStr(c.hlm.spid) || !isStr(c.hlm.prof) || !isStrings(c.hlm.caps)
      || !c.hlm.root || typeof c.hlm.root !== 'object') {
    fail('HLM_1005', 'malformed', 'passport claims are missing or invalid');
  }
  if (c.jti !== c.sub) fail('HLM_1005', 'malformed', 'jti must equal sub');
}

export function assertAttestation(c) {
  assertCommon(c);
  if (!isStr(c.cnf?.jkt) || !isStrings(c.amr) || !isStrings(c.hlm.agent?.caps) || !isStr(c.hlm.agent?.spid)) {
    fail('HLM_1005', 'malformed', 'attestation claims are missing or invalid');
  }
}

/** L1, L2, L9, L13. */
export function checkStructure(c) {
  const { ln, depth, root } = c.hlm;
  if (!Array.isArray(ln) || ln.length === 0 || depth !== ln.length
      || !ln.every((e) => isStr(e?.sid) && isStr(e?.h))) {
    fail('HLM_4001', 'lineage_depth_invalid', 'depth must equal the number of valid lineage entries');
  }
  const sids = new Set();
  for (const e of ln) {
    if (sids.has(e.sid)) fail('HLM_4010', 'lineage_session_reused', e.sid);
    sids.add(e.sid);
  }
  if (sids.has(c.sub) || c.sub === c.iss) fail('HLM_4009', 'lineage_cycle', c.sub);
  if (ln[0].sid !== root.at || ln[0].h !== root.h || !isStr(root.sub) || !isStr(root.iss)) {
    fail('HLM_4002', 'lineage_root_mismatch', 'lineage does not start at hlm.root');
  }
}

/** L8, L10, L11, L12: a grant may only shrink. `parent` is a passport or an attestation. */
export function checkNarrowing(child, parent, parentCaps) {
  for (const a of list(child.aud)) {
    if (!list(parent.aud).includes(a)) fail('HLM_4008', 'lineage_audience_widened', a);
  }
  if (child.nbf < parent.nbf || child.exp > parent.exp) {
    fail('HLM_4003', 'lineage_window_not_ancestor', 'validity window is not nested');
  }
  for (const cap of child.hlm.caps) {
    if (!parentCaps.includes(cap)) fail('HLM_4012', 'profile_not_narrowed', `capability ${cap} not held by parent`);
  }
  for (const f of BUDGET_FIELDS) {
    if (child.hlm.budget[f] > parent.hlm.budget[f]) {
      fail('HLM_5001', 'budget_inflated', `${f}: ${child.hlm.budget[f]} > ${parent.hlm.budget[f]}`);
    }
  }
}

/** L3–L12 against the actual parent passport. */
export function checkParentLink(child, parent, parentSeal) {
  const ln = child.hlm.ln;
  const pln = parent.hlm.ln;
  const tip = ln[ln.length - 1];
  if (tip.sid !== parent.sub || tip.h !== parentSeal) fail('HLM_4003', 'lineage_seal_mismatch', 'parent link does not match');
  if (ln.length !== pln.length + 1 || pln.some((e, i) => e.sid !== ln[i].sid || e.h !== ln[i].h)) {
    fail('HLM_4004', 'lineage_prefix_mutated', 'ancestry differs from the parent');
  }
  if (child.iss !== parent.sub) fail('HLM_4005', 'lineage_issuer_mismatch', 'issuer is not the parent');
  if (child.azp !== parent.azp) fail('HLM_4006', 'lineage_human_changed', 'responsible human changed');
  if (child.hlm.tid !== parent.hlm.tid) fail('HLM_4007', 'lineage_tenant_mixed', 'tenant changed');
  checkNarrowing(child, parent, parent.hlm.caps);
  if (child.hlm.budget.depth >= parent.hlm.budget.depth) {
    fail('HLM_5004', 'budget_depth_exceeded', 'parent may not delegate this deep');
  }
}

/** Bind a passport to the human's attestation. `rootKey` signed the depth-1 passport. */
export function checkAttestationLink(c, at, rootKey) {
  const { root, tid } = c.hlm;
  if (at.seal !== root.h || root.at !== at.claims.jti || root.iss !== at.claims.iss) {
    fail('HLM_4002', 'lineage_root_mismatch', 'passport does not match the attestation');
  }
  if (at.claims.hlm.tid !== tid) fail('HLM_4007', 'lineage_tenant_mixed', 'attestation is for another tenant');
  if (c.azp !== at.claims.sub || root.sub !== at.claims.sub) fail('HLM_4006', 'lineage_human_changed', 'azp is not the attested human');
  if (rootKey !== undefined && at.claims.cnf.jkt !== rootKey) {
    fail('HLM_4002', 'lineage_root_mismatch', 'human did not authorize the root signing key');
  }
}

/** Decode once and refuse spellings that routers may interpret differently. */
export function canonicalPath(raw) {
  let path;
  try { path = decodeURIComponent(String(raw).split('?')[0]); } catch { path = ''; }
  if (!path.startsWith('/') || /\/\/|\\|[\0-\x1f]|\/\.{1,2}(\/|$)/.test(path) || /%2f|%5c/i.test(raw)) {
    fail('HLM_7001', 'route_not_authorized', 'request path is ambiguous');
  }
  return path;
}

export const underPrefix = (path, prefix) =>
  path === prefix || path.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`);

/** §9.4: authorized when at least one held capability permits the request. */
export function authorizeRoute(policy, c, method, rawPath) {
  const path = canonicalPath(rawPath);
  const m = method.toUpperCase();
  const known = c.hlm.caps.filter((n) => Object.hasOwn(policy.capabilities, n));
  if (!known.length) fail('HLM_7001', 'capability_unknown', 'no held capability is in the policy');
  const byMethod = known.filter((n) => policy.capabilities[n].methods.includes(m));
  if (!byMethod.length) fail('HLM_7002', 'method_not_allowed', m);
  const byProfile = byMethod.filter((n) => !policy.capabilities[n].profiles
    || policy.capabilities[n].profiles.includes(c.hlm.prof));
  if (!byProfile.length) fail('HLM_4012', 'profile_not_narrowed', c.hlm.prof);
  const hit = byProfile.find((n) => policy.capabilities[n].pathPrefixes.some((p) => underPrefix(path, p)));
  if (!hit) fail('HLM_7001', 'route_not_authorized', `${m} ${path}`);
  return hit;
}

export function policyFor(ctx, c) {
  const policy = ctx.policies.get(`${c.hlm.pol.id}@${c.hlm.pol.v}`);
  if (!policy) fail('HLM_1005', 'malformed', 'unknown policy version');
  return policy;
}

function checkRevocation(ctx, policy, c, key) {
  const rev = ctx.revocation;
  const { degraded } = rev.checkFreshness(ctx.now, ctx.maxRevocationStalenessSec, policy.revocation !== 'bounded');
  if (rev.isKeyRevoked(key)) fail('HLM_6001', 'key_revoked', key);
  if (rev.isSessionRevoked(c.sub)) fail('HLM_6002', 'session_revoked', c.sub);
  if (rev.isTenantRevoked(c.hlm.tid)) fail('HLM_6001', 'key_revoked', 'tenant revoked');
  return degraded;
}

function checkWindow(ctx, policy, c) {
  if (ctx.now < c.nbf || c.iat > ctx.now + 30) fail('HLM_2002', 'not_yet_valid', `nbf=${c.nbf}`);
  if (ctx.now >= c.exp) fail('HLM_2001', 'expired', `exp=${c.exp}`);
  const max = Math.min(ctx.maxTtlSec, policy.maxTtlSec);
  if (c.exp - c.iat > max || c.exp - c.nbf > max) fail('HLM_2003', 'ttl_exceeds_max', `max=${max}`);
}

/** The reference suite leaves PoP content open; here it is bound to one request. */
function checkPop(ctx, c, passportSeal, opts) {
  const want = c.cnf?.jkt;
  if (!want) return;
  if (opts.tlsCertJkt) {
    if (opts.tlsCertJkt !== want) fail('HLM_8002', 'pop_key_mismatch', 'client certificate');
    return;
  }
  if (!opts.popJws) fail('HLM_8001', 'pop_missing', 'proof of possession required');
  const pop = jwsVerify(opts.popJws, POP_TYP, (k) => ctx.keys.get(k));
  const p = pop.payload;
  if (pop.keyThumbprint !== want || p.jkt !== want || p.ph !== passportSeal
      || p.htm !== opts.method?.toUpperCase() || p.htp !== opts.path
      || !isInt(p.iat) || Math.abs(ctx.now - p.iat) > POP_MAX_AGE_SEC) {
    fail('HLM_8002', 'pop_key_mismatch', 'proof is not for this key, passport and request');
  }
}

/**
 * The root agent's signed consent to one request by an agent below it.
 * `keyFor` resolves a kid; `at` names the only key the human accepted as root.
 */
export function checkRootApproval(jws, keyFor, at, c, passportSeal, { method, path }) {
  if (!jws) fail('HLM_3003', 'parent_required', 'the root agent has not approved this request');
  const { payload: a, keyThumbprint } = jwsVerify(jws, APPROVAL_TYP, keyFor);
  if (keyThumbprint !== at.claims.cnf.jkt || a.iss !== c.hlm.ln[1].sid || a.sub !== c.sub || a.ph !== passportSeal
      || a.htm !== method?.toUpperCase() || a.htp !== path || !isInt(a.iat) || a.iat < c.nbf - 30 || a.iat >= c.exp) {
    fail('HLM_4005', 'lineage_issuer_mismatch', 'root approval is not for this agent, passport and request');
  }
  return a;
}

/** Walk registered spawns from leaf to root (§8.5). Returns the root signing key. */
function anchor(ctx, c, ownSeal) {
  let sid = c.sub;
  let expected = ownSeal;
  let rootKey;
  for (let i = c.hlm.depth - 1; i > 0; i--) {
    const e = ctx.edges.get(sid);
    if (!e) fail('HLM_4011', 'edge_unregistered', sid);
    if (e.depth !== i + 1) fail('HLM_4001', 'lineage_depth_invalid', sid);
    if (e.parentSub !== c.hlm.ln[i].sid) fail('HLM_4005', 'lineage_issuer_mismatch', sid);
    // childH stops a registered agent re-signing its session with wider claims.
    if (e.tipH !== c.hlm.ln[i].h || e.childH !== expected) fail('HLM_4003', 'lineage_seal_mismatch', sid);
    if (e.rootAt !== c.hlm.ln[0].sid || e.rootH !== c.hlm.ln[0].h) fail('HLM_4002', 'lineage_root_mismatch', sid);
    // Revoking an agent stops everything it delegated to.
    if (ctx.revocation.isSessionRevoked(e.parentSub)) fail('HLM_6002', 'session_revoked', `ancestor ${e.parentSub}`);
    if (ctx.revocation.isKeyRevoked(e.parentSignerJkt)) fail('HLM_6001', 'key_revoked', `ancestor ${e.parentSub}`);
    if (i === 1) rootKey = e.parentSignerJkt;
    expected = e.tipH;
    sid = e.parentSub;
  }
  return rootKey;
}

/**
 * Verify one passport in the normative §16 order.
 * opts: { method, path, tlsCertJkt, popJws, approvalJws, parentJws, purpose }
 * purpose 'spawn' skips replay and route checks, and lets registerSpawn supply
 * the parent link instead of an edge that does not exist yet.
 */
export function verifyLineage(jws, ctx, opts = {}) {
  if (typeof jws !== 'string' || Buffer.byteLength(jws) > ctx.maxPassportBytes) {
    fail('HLM_1005', 'malformed', 'passport is missing or too large');
  }
  const parsed = jwsVerify(jws, PASSPORT_TYP, (k) => ctx.keys.get(k));
  const c = parsed.payload;
  const ownSeal = seal(parsed.signingInput);
  const result = { claims: c, seal: ownSeal, keyThumbprint: parsed.keyThumbprint, jwk: parsed.jwk };
  ctx.onAuthenticated?.(result);
  assertPassport(c);
  const policy = policyFor(ctx, c);
  result.degradedRevocation = checkRevocation(ctx, policy, c, parsed.keyThumbprint);
  checkWindow(ctx, policy, c);
  if (!list(c.aud).includes(ctx.audience)) fail('HLM_3001', 'audience_mismatch', 'not issued for this gateway');
  if (c.hlm.tid !== ctx.tenant) fail('HLM_3002', 'tenant_mismatch', 'not issued for this tenant');
  if (opts.purpose !== 'spawn') {
    if (!ctx.replay.admit(c.jti, parsed.keyThumbprint, c.sqn)) fail('HLM_2004', 'replay_detected', c.jti);
    checkPop(ctx, c, ownSeal, opts);
  }

  const at = ctx.attestations.get(c.hlm.root.at);
  if (!at) fail('HLM_4002', 'lineage_root_mismatch', 'attestation is not registered');
  if (ctx.revocation.isAttestationRevoked(c.hlm.root.at)) fail('HLM_6003', 'attestation_revoked', c.hlm.root.at);
  if (ctx.now >= at.claims.exp || ctx.now < at.claims.nbf) fail('HLM_2001', 'expired', 'human attestation is not live');
  checkAttestationLink(c, at);

  checkStructure(c);
  if (opts.parentJws) {
    const parent = jwsVerify(opts.parentJws, PASSPORT_TYP, (k) => ctx.keys.get(k));
    assertPassport(parent.payload);
    checkParentLink(c, parent.payload, seal(parent.signingInput));
  }
  if (!opts.unregistered) {
    checkAttestationLink(c, at, c.hlm.depth === 1 ? parsed.keyThumbprint : anchor(ctx, c, ownSeal));
  }
  if (ctx.rootApproval && c.hlm.depth > 1 && opts.purpose !== 'spawn') {
    const a = checkRootApproval(opts.approvalJws, (k) => ctx.keys.get(k), at, c, ownSeal, opts);
    if (Math.abs(ctx.now - a.iat) > POP_MAX_AGE_SEC) fail('HLM_2001', 'expired', 'root approval is too old');
    result.approvedBy = a.iss;
  }
  if (c.hlm.depth === 1) checkNarrowing(c, at.claims, at.claims.hlm.agent.caps);
  if (c.hlm.depth > Math.min(ctx.maxDepth, policy.maxDepth)) fail('HLM_5004', 'budget_depth_exceeded', `depth=${c.hlm.depth}`);
  if (opts.purpose !== 'spawn' && opts.method && opts.path) {
    result.capability = authorizeRoute(policy, c, opts.method, opts.path);
  }
  result.human = { sub: c.azp, idpIssuer: at.claims.iss, attestation: at.claims.jti, amr: at.claims.amr };
  result.level = opts.parentJws ? '1P' : '1D';
  result.policy = policy;
  return result;
}
