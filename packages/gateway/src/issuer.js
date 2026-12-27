// Issuing side: attestation, root passport, spawned passport, proof of possession.
// Keys are arguments and are never stored.

import { randomUUID } from 'node:crypto';
import { jwsSign, jwsParse, seal, jkt, kid } from '@pascaal/hallmark';
import {
  PASSPORT_TYP, ATTESTATION_TYP, SPAWN_TYP, POP_TYP, APPROVAL_TYP,
  assertPassport, assertAttestation, checkStructure, checkNarrowing, checkParentLink,
} from './lineage.js';

const nowSec = () => Math.floor(Date.now() / 1000);
const algOf = (jwk) => (jwk.crv === 'P-256' ? 'ES256' : 'EdDSA');
const sign = (key, typ, claims) => jwsSign(algOf(key), key, { typ, kid: kid(key) }, claims).jws;

/** Human authorization. `idpKey` belongs to the identity provider, not to an agent. */
export function issueAttestation(o) {
  const now = o.now ?? nowSec();
  const claims = {
    iss: o.issuer, sub: o.human, aud: o.audience, iat: now, nbf: now, exp: now + (o.ttl ?? 3600),
    jti: o.id ?? `at_${randomUUID()}`, amr: o.amr, cnf: { jkt: jkt(o.agentKey) },
    hlm: { v: 1, tid: o.tenant, agent: { spid: o.spid, name: o.name ?? o.spid, caps: [...o.caps].sort() }, pol: o.policy, budget: o.budget },
  };
  assertAttestation(claims);
  return sign(o.idpKey, ATTESTATION_TYP, claims);
}

function passport(o, base) {
  const now = o.now ?? nowSec();
  const id = o.id ?? `ses_${randomUUID()}`;
  const claims = {
    sub: id, jti: id, iat: now, nbf: now, exp: now + (o.ttl ?? 60), sqn: o.sqn ?? 0,
    amr: ['agent_delegation'], ...base,
    aud: o.audience ?? base.aud,
    hlm: {
      v: 1, ...base.hlm, spid: o.spid ?? base.hlm.spid, name: o.name ?? o.spid ?? base.hlm.name,
      prof: o.profile, caps: [...(o.caps ?? base.hlm.caps)].sort(), budget: o.budget,
      depth: base.hlm.ln.length,
    },
  };
  if (o.bindKey) claims.cnf = { jkt: jkt(o.bindKey) };
  assertPassport(claims);
  checkStructure(claims);
  return claims;
}

export function issueRootPassport(o) {
  const parsed = jwsParse(o.attestation);
  const at = parsed.payload;
  const h = seal(parsed.signingInput);
  const claims = passport(o, {
    iss: `urn:hallmark:idp:${at.hlm.tid}`, aud: at.aud, azp: at.sub,
    hlm: {
      tid: at.hlm.tid, spid: at.hlm.agent.spid, name: at.hlm.agent.name, caps: at.hlm.agent.caps, pol: at.hlm.pol,
      ln: [{ sid: at.jti, h }], root: { at: at.jti, h, iss: at.iss, sub: at.sub },
    },
  });
  checkNarrowing(claims, at, at.hlm.agent.caps);
  return sign(o.agentKey, PASSPORT_TYP, claims);
}

/**
 * Delegate to a child. Returns the child's passport and the parent's signed
 * consent; holding a copied parent passport is not enough to spawn.
 */
export function spawnPassport(o) {
  const parsed = jwsParse(o.parent);
  const p = parsed.payload;
  const parentSeal = seal(parsed.signingInput);
  const claims = passport(o, {
    iss: p.sub, aud: p.aud, azp: p.azp,
    hlm: {
      tid: p.hlm.tid, spid: p.hlm.spid, name: p.hlm.name, caps: p.hlm.caps, pol: p.hlm.pol, root: p.hlm.root,
      ln: [...p.hlm.ln, { sid: p.sub, h: parentSeal }],
    },
  });
  checkParentLink(claims, p, parentSeal);
  const jws = sign(o.agentKey, PASSPORT_TYP, claims);
  const authorization = sign(o.parentKey, SPAWN_TYP, {
    iss: p.sub, sub: claims.sub, iat: claims.iat, ph: parentSeal,
    ch: seal(jwsParse(jws).signingInput), jkt: jkt(o.agentKey),
  });
  return { passport: jws, authorization };
}

/** The root agent approves one request by an agent below it. Send as X-Hallmark-Root-Approval. */
export function approveRequest({ rootKey, passport: jws, method, path, now = nowSec() }) {
  const { payload: c, signingInput } = jwsParse(jws);
  if (!(c.hlm?.ln?.length > 1)) throw new TypeError('only delegated agents need root approval');
  return sign(rootKey, APPROVAL_TYP, {
    iss: c.hlm.ln[1].sid, sub: c.sub, ph: seal(signingInput), htm: method.toUpperCase(), htp: path, iat: now,
  });
}

/** Bind a passport to one method and path. Send as X-Hallmark-PoP. */
export function provePossession({ key, passport: jws, method, path, now = nowSec() }) {
  return sign(key, POP_TYP, {
    jkt: jkt(key), ph: seal(jwsParse(jws).signingInput), htm: method.toUpperCase(), htp: path, iat: now,
  });
}
