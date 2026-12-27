// The gateway: registration, request verification, charging and evidence export.
//
// State other than the audit file is in memory and belongs to one process.
// Draft v1: not ratified, not independently reviewed.

import { jkt, kid, HallmarkError, ReplayCache } from '@pascaal/hallmark';
import { extractPassport } from '@pascaal/freeroam';
import { list, assertPassport, checkParentLink, policyFor, verifyLineage } from './lineage.js';
import { verifyAttestation, verifySpawnAuthorization } from './provenance.js';
import { RevocationStore } from './revocation.js';
import { AuditLog, merkleProof } from './audit.js';
import { BudgetStore } from './budget.js';

const fail = HallmarkError.fail;

function publicOnly(jwk) {
  if (!jwk || typeof jwk !== 'object' || 'd' in jwk) throw new TypeError('expected a public JWK');
  return jwk;
}

export class Gateway {
  constructor(o) {
    if (!o?.tenant || !o.audience || !o.idpKeys?.length || !o.policies?.length || !(o.revocation instanceof RevocationStore)) {
      throw new TypeError('Gateway needs tenant, audience, idpKeys, policies and a RevocationStore');
    }
    for (const p of o.policies) {
      if (!p.id || !Number.isSafeInteger(p.v) || !Number.isSafeInteger(p.maxDepth) || !Number.isSafeInteger(p.maxTtlSec)
          || !p.capabilities || !Object.values(p.capabilities).every((c) => c.methods?.length && c.pathPrefixes?.length)) {
        throw new TypeError(`policy ${p.id ?? '?'} is malformed`);
      }
    }
    this.tenant = o.tenant;
    this.audience = o.audience;
    this.idpKeys = o.idpKeys.map(publicOnly);
    this.policies = new Map(o.policies.map((p) => [`${p.id}@${p.v}`, p]));
    this.revocation = o.revocation;
    this.audit = o.audit ?? new AuditLog({ tenant: o.tenant });
    this.rootApproval = o.rootApproval ?? true;
    this.requiredAmr = o.requiredAmr ?? ['user_presence'];
    this.maxRevocationStalenessSec = o.maxRevocationStalenessSec ?? 30;
    this.clock = o.clock ?? (() => Math.floor(Date.now() / 1000));
    this.replay = new ReplayCache();
    this.budgets = new BudgetStore();
    this.keys = new Map();
    this.attestations = new Map();
    this.edges = new Map();
    this.inflight = new Set(); // sessions whose usage is not settled yet
    this.evidence = new Map(); // session -> { passport, key, authorization?, parent?, attestation, exp }
  }

  context(onAuthenticated) {
    return {
      now: this.clock(), tenant: this.tenant, audience: this.audience, keys: this.keys, policies: this.policies,
      attestations: this.attestations, edges: this.edges, replay: this.replay, revocation: this.revocation.current,
      maxTtlSec: 300, maxDepth: 16, maxPassportBytes: 4096, rootApproval: this.rootApproval,
      maxRevocationStalenessSec: this.maxRevocationStalenessSec, onAuthenticated,
    };
  }

  /** Run `work`, recording success or refusal. If recording fails, the caller sees an error, never an allow. */
  record(event, base, work) {
    let seen;
    const describe = (r) => {
      const c = r?.claims;
      return c ? {
        session: c.sub, spid: c.hlm?.spid, depth: c.hlm?.depth, attestation: c.hlm?.root?.at,
        key: r.keyThumbprint, seal: r.seal,
      } : {};
    };
    const ts = this.clock();
    let result;
    try {
      result = work((r) => { seen = r; });
    } catch (e) {
      if (!(e instanceof HallmarkError)) throw e;
      this.audit.append({ ts, event: `${event}.rejected`, tid: this.tenant, ...base, ...describe(seen), code: e.code, reason: e.reason });
      throw e;
    }
    this.audit.append({
      ts, event: `${event}.accepted`, tid: this.tenant, ...base, ...describe(result),
      ...(result.capability ? { capability: result.capability } : {}),
      ...(result.degradedRevocation ? { degradedRevocation: true } : {}),
      ...(result.event ?? {}),
    });
    result.commit?.();
    return result;
  }

  registerAttestation(jws) {
    return this.record('attestation', {}, () => {
      const at = verifyAttestation(jws, this.idpKeys);
      const c = at.claims;
      const now = this.clock();
      if (c.hlm.tid !== this.tenant) fail('HLM_3002', 'tenant_mismatch', 'attestation');
      if (!list(c.aud).includes(this.audience)) fail('HLM_3001', 'audience_mismatch', 'attestation');
      if (now < c.nbf) fail('HLM_2002', 'not_yet_valid', 'attestation');
      if (now >= c.exp) fail('HLM_2001', 'expired', 'attestation');
      for (const m of this.requiredAmr) if (!c.amr.includes(m)) fail('HLM_1005', 'malformed', `attestation lacks ${m}`);
      if (this.revocation.current.isAttestationRevoked(c.jti)) fail('HLM_6003', 'attestation_revoked', c.jti);
      const known = this.attestations.get(c.jti);
      if (known && known.seal !== at.seal) fail('HLM_4010', 'lineage_session_reused', c.jti);
      policyFor(this, c);
      return {
        id: c.jti,
        event: { attestation: c.jti, seal: at.seal, amr: c.amr },
        commit: () => {
          this.attestations.set(c.jti, at);
          this.budgets.open(c.jti, c.hlm.budget, c.exp);
        },
      };
    }).id;
  }

  /**
   * Put an approval back after a restart, with what was already used, so its limits
   * carry on instead of starting again. Returns undefined once it has expired.
   */
  restoreAttestation(jws, used = {}) {
    if (verifyAttestation(jws, this.idpKeys).claims.exp <= this.clock()) return undefined;
    const id = this.registerAttestation(jws);
    this.budgets.charge(id, used);
    return id;
  }

  /** Verify with a key that is trusted only for this call until everything passes. */
  admitSession(jws, key, opts, onSeen, extra) {
    const id = kid(publicOnly(key));
    const known = this.keys.get(id);
    if (known && jkt(known) !== jkt(key)) fail('HLM_1001', 'unknown_kid', 'kid collision');
    const ctx = this.context(onSeen);
    ctx.keys = new Map([...this.keys, [id, key]]);
    const r = verifyLineage(jws, ctx, { purpose: 'spawn', ...opts });
    const c = r.claims;
    if (this.evidence.has(c.sub)) fail('HLM_4010', 'lineage_session_reused', c.sub);
    extra?.(r);
    // Last step that can refuse, and it changes nothing when it does.
    this.budgets.allocate(c.hlm.ln.at(-1).sid, c.sub, c.hlm.budget, c.exp, ctx.now, { countWidth: c.hlm.depth > 1 });
    this.keys.set(id, key);
    return r;
  }

  /** Register a depth-1 passport. Its key must be the one the human authorized. */
  registerRoot(jws, key) {
    return this.record('session', {}, (seen) => {
      const r = this.admitSession(jws, key, {}, seen, ({ claims }) => {
        if (claims.hlm.depth !== 1) fail('HLM_3003', 'parent_required', 'use registerSpawn for delegated agents');
      });
      this.evidence.set(r.claims.sub, { passport: jws, key, attestation: r.claims.hlm.root.at, exp: r.claims.exp });
      return r;
    }).claims.sub;
  }

  /** Register a delegated agent: parent live, narrowing holds, parent signed for this exact child. */
  registerSpawn({ parent, passport, authorization, key }) {
    return this.record('session', {}, (seen) => {
      const p = verifyLineage(parent, this.context(), { purpose: 'spawn' });
      if (this.evidence.get(p.claims.sub)?.passport !== parent) fail('HLM_4011', 'edge_unregistered', 'parent is not registered');
      const child = this.admitSession(passport, key, { unregistered: true }, seen, (r) => {
        assertPassport(r.claims);
        checkParentLink(r.claims, p.claims, p.seal);
        verifySpawnAuthorization(authorization, p, r);
      });
      const c = child.claims;
      this.edges.set(c.sub, {
        parentSub: p.claims.sub, tipH: p.seal, childH: child.seal, depth: c.hlm.depth,
        rootAt: c.hlm.root.at, rootH: c.hlm.root.h, parentSignerJkt: p.keyThumbprint,
      });
      this.evidence.set(c.sub, { passport, key, authorization, parent: p.claims.sub, attestation: c.hlm.root.at, exp: c.exp });
      child.event = { parent: p.claims.sub };
      return child;
    }).claims.sub;
  }

  /** Verify one request. Throws HallmarkError on refusal; both outcomes are recorded. */
  verify(jws, { method, path, tlsCertJkt, popJws, approvalJws } = {}) {
    if (!method || !path) throw new TypeError('method and path are required');
    return this.record('passport', { method: method.toUpperCase(), path: path.split('?')[0] }, (seen) => {
      const r = verifyLineage(jws, this.context(seen), { method, path: path.split('?')[0], tlsCertJkt, popJws, approvalJws });
      if (r.approvedBy) r.event = { approval: approvalJws, approvedBy: r.approvedBy };
      const id = r.claims.sub;
      if (this.evidence.get(id)?.passport !== jws) fail('HLM_4011', 'edge_unregistered', 'session is not registered');
      r.remaining = this.budgets.remaining(id);
      if (r.remaining.req < 1) fail('HLM_5002', 'budget_exhausted', 'req');
      return r;
    });
  }

  /** Charge what a request actually used. */
  charge(session, usage) {
    const over = this.budgets.charge(session, usage);
    const remaining = this.budgets.remaining(session);
    this.audit.append({ ts: this.clock(), event: over.length ? 'budget.exceeded' : 'budget.charged', tid: this.tenant, session, usage, ...(over.length ? { over } : {}) });
    return { remaining, over };
  }

  applyRevocation(manifest) {
    this.revocation.apply(manifest, this.clock());
    this.audit.append({ ts: this.clock(), event: 'revocation.applied', tid: this.tenant, version: manifest.v });
  }

  /** Export evidence a third party can check offline. Contains the human's subject id: treat as personal data. */
  exportProvenance(session) {
    const chain = [];
    for (let id = session; id; id = this.evidence.get(id).parent) {
      const e = this.evidence.get(id);
      if (!e) fail('HLM_4011', 'edge_unregistered', id);
      chain.unshift({ passport: e.passport, key: e.key, ...(e.authorization ? { authorization: e.authorization } : {}) });
    }
    if (!chain.length) fail('HLM_4011', 'edge_unregistered', String(session));
    const bundle = { v: 1, attestation: this.attestations.get(this.evidence.get(session).attestation).jws, chain };
    if (this.audit.signingKey) {
      const hashes = this.audit.entries.map((e) => e.hash);
      bundle.checkpoint = this.audit.checkpoint(this.clock());
      bundle.receipts = this.audit.entries.filter((e) => e.session === session)
        .map((entry) => ({ entry, proof: merkleProof(hashes, entry.seq) }));
    }
    return bundle;
  }

  /**
   * Drop expired sessions and approvals, returning unspent slices to the parent.
   * Export any evidence you must keep first, and charge usage before calling this;
   * sessions still being served by the middleware are left alone.
   */
  prune(now = this.clock()) {
    const held = new Set();
    for (const s of this.inflight) for (let id = s; id && !held.has(id); id = this.evidence.get(id)?.parent) held.add(id);
    let removed = 0;
    // Children are always registered after their parent, so newest first closes leaves first.
    for (const [id, e] of [...this.evidence].reverse()) {
      if (e.exp > now || held.has(id)) continue;
      this.budgets.close(e.parent ?? e.attestation, id);
      this.evidence.delete(id); this.edges.delete(id);
      removed++;
    }
    const live = new Set([...this.evidence.values()].map((e) => kid(e.key)));
    for (const id of this.keys.keys()) if (!live.has(id)) this.keys.delete(id);
    for (const [id, at] of this.attestations) {
      if (at.claims.exp <= now) { this.attestations.delete(id); this.budgets.accounts.delete(id); }
    }
    return removed;
  }

  /**
   * Express-compatible middleware. Everything behind it needs a valid passport.
   * Set req.hallmarkUsage ({tin, tout, cost}) before the response finishes.
   */
  middleware({ certThumbprint, onError } = {}) {
    return (req, res, next) => {
      let result;
      try {
        const found = extractPassport(req.headers);
        const pop = req.headers['x-hallmark-pop'];
        const approval = req.headers['x-hallmark-root-approval'];
        result = this.verify(found.present ? found.jws : undefined, {
          method: req.method, path: req.originalUrl ?? req.url, tlsCertJkt: certThumbprint?.(req),
          popJws: typeof pop === 'string' ? pop : undefined,
          approvalJws: typeof approval === 'string' ? approval : undefined,
        });
      } catch (e) {
        const known = e instanceof HallmarkError;
        if (!known) onError?.(e);
        const { http, body } = known ? e.toHTTP() : { http: 503, body: { error: 'gateway_unavailable' } };
        res.statusCode = http;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        if (known) res.setHeader('WWW-Authenticate', `Hallmark error="${body.error}", hallmark_error="${body.hallmark_error}"`);
        res.end(JSON.stringify({ error: body.error, hallmark_error: body.hallmark_error }));
        return;
      }
      const session = result.claims.sub;
      req.hallmark = {
        session, human: result.human, depth: result.claims.hlm.depth, spid: result.claims.hlm.spid,
        capability: result.capability, level: result.level, remaining: result.remaining,
      };
      this.inflight.add(session);
      let charged = false;
      const settle = () => {
        if (charged) return;
        charged = true;
        try { this.charge(session, { req: 1, ...req.hallmarkUsage }); } catch (e) { onError?.(e); }
        this.inflight.delete(session);
      };
      res.once('finish', settle);
      res.once('close', settle);
      next();
    };
  }
}
