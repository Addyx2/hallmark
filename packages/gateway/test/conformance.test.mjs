// Runs the repository's 38 published vectors against the gateway verifier.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { jwsVerify, jwsParse, kid, jkt, seal, sha256, b64u, ReplayCache, RevocationSet } from '@pascaal/hallmark';
import { verifyLineage, ATTESTATION_TYP } from '../src/index.js';
import { verifyAttestation } from '../src/provenance.js';

const read = (p) => JSON.parse(readFileSync(new URL(`../../../spec/test-vectors/${p}`, import.meta.url), 'utf8'));
const suite = read('vectors.json');
const K = read('fixtures/keys.json');
const now = suite.frozen_clock.t0;
const idp = K.idp_key.publicJwk;
const at = verifyAttestation(suite.attestation.jws, [idp]);
const agents = ['root_agent', 'child_agent_a', 'child_agent_b', 'rogue_agent', 'attacker_idp_key'].map((n) => K[n].publicJwk);

const edges = new Map();
for (const v of suite.vectors) {
  if (v.name === 'spawn-edge-never-registered') continue;
  let p;
  try { p = jwsParse(v.passport); } catch { continue; }
  const c = p.payload;
  if (!c.hlm?.ln) continue;
  const chain = [...c.hlm.ln, { sid: c.sub, h: seal(p.signingInput) }];
  for (let i = 2; i < chain.length; i++) {
    if (edges.has(chain[i].sid)) continue;
    const altered = v.name === 'intermediate-ancestry-rewritten' && i === chain.length - 1;
    edges.set(chain[i].sid, {
      parentSub: chain[i - 1].sid, tipH: altered ? b64u(sha256(Buffer.from('other'))) : chain[i - 1].h, childH: chain[i].h,
      depth: i, rootAt: chain[0].sid, rootH: chain[0].h, parentSignerJkt: jkt(K.root_agent.publicJwk),
    });
  }
}

assert.equal(suite.vectors.length, 38);
for (const v of suite.vectors) {
  test(`vector ${v.name}`, () => {
    const o = v.opts;
    const ctx = {
      now, tenant: suite.tenant.tid, audience: suite.tenant.audience, keys: new Map(agents.map((k) => [kid(k), k])),
      policies: new Map([[`${suite.policy.id}@${suite.policy.v}`, suite.policy]]),
      attestations: new Map([[at.claims.jti, at]]), edges, replay: new ReplayCache(),
      revocation: new RevocationSet(o.revocation ?? { v: 1, iat: now, exp: now + 60 }),
      maxTtlSec: 120, maxDepth: 4, maxPassportBytes: 4096, maxRevocationStalenessSec: 30,
    };
    if (o.preAdmitJti) ctx.replay.admit(o.preAdmitJti, o.preAdmitJkt, o.preAdmitSq);
    const run = () => {
      if (o.asAttestation) return jwsVerify(v.passport, ATTESTATION_TYP, (k) => (k === kid(idp) ? idp : undefined));
      if (o.expectTyp) return jwsVerify(v.passport, o.expectTyp, (k) => ctx.keys.get(k));
      return verifyLineage(v.passport, ctx, o);
    };
    if (v.expect) assert.throws(run, (e) => e.code === v.expect.code && e.reason === v.expect.reason);
    else run();
  });
}
