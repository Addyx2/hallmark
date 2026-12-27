// Offline provenance verification (spec §8.6 Level 2). Trusts only the pinned
// identity-provider keys and, for receipts, the pinned audit keys.

import { jwsVerify, seal, jkt, kid, HallmarkError } from '@pascaal/hallmark';
import {
  PASSPORT_TYP, ATTESTATION_TYP, SPAWN_TYP, list,
  assertAttestation, assertPassport, checkStructure, checkNarrowing, checkParentLink, checkAttestationLink, checkRootApproval,
} from './lineage.js';
import { entryHash, verifyCheckpoint, verifyMerkleProof } from './audit.js';

const fail = HallmarkError.fail;

export function verifyAttestation(jws, idpKeys) {
  const keys = new Map(idpKeys.map((k) => [kid(k), k]));
  const v = jwsVerify(jws, ATTESTATION_TYP, (k) => keys.get(k));
  assertAttestation(v.payload);
  return { jws, claims: v.payload, seal: seal(v.signingInput) };
}

/** Check a parent's signed consent for one exact child passport. */
export function verifySpawnAuthorization(jws, parent, child) {
  const v = jwsVerify(jws, SPAWN_TYP, (k) => (k === kid(parent.jwk) ? parent.jwk : undefined));
  const a = v.payload;
  if (a.iss !== parent.claims.sub || a.sub !== child.claims.sub || a.ph !== parent.seal
      || a.ch !== child.seal || a.jkt !== child.keyThumbprint
      || !Number.isSafeInteger(a.iat) || a.iat < parent.claims.nbf || a.iat >= parent.claims.exp) {
    fail('HLM_4005', 'lineage_issuer_mismatch', 'parent did not authorize this child');
  }
}

/**
 * Re-derive the whole chain from the human down.
 * @returns level '2' with the human, every agent, and the verified receipts.
 */
export function verifyProvenance(bundle, trust) {
  if (!bundle || bundle.v !== 1 || !Array.isArray(bundle.chain) || !bundle.chain.length) {
    fail('HLM_1005', 'malformed', 'not a provenance bundle');
  }
  const at = verifyAttestation(bundle.attestation, trust.idpKeys);
  if (trust.tenant !== undefined && at.claims.hlm.tid !== trust.tenant) fail('HLM_3002', 'tenant_mismatch', 'bundle');
  let parent;
  const agents = bundle.chain.map((link, i) => {
    // The embedded key earns trust below: from the human for the root, from the parent otherwise.
    const v = jwsVerify(link.passport, PASSPORT_TYP, (k) => (link.key && k === kid(link.key) ? link.key : undefined));
    const cur = { claims: v.payload, seal: seal(v.signingInput), jwk: v.jwk, keyThumbprint: jkt(v.jwk) };
    assertPassport(cur.claims);
    checkStructure(cur.claims);
    if (cur.claims.hlm.depth !== i + 1) fail('HLM_4001', 'lineage_depth_invalid', `chain position ${i}`);
    if (i === 0) {
      checkAttestationLink(cur.claims, at, cur.keyThumbprint);
      checkNarrowing(cur.claims, at.claims, at.claims.hlm.agent.caps);
    } else {
      checkAttestationLink(cur.claims, at);
      checkParentLink(cur.claims, parent.claims, parent.seal);
      verifySpawnAuthorization(link.authorization, parent, cur);
    }
    parent = cur;
    const { sub, hlm, nbf, exp } = cur.claims;
    return { session: sub, spid: hlm.spid, name: hlm.name, key: cur.keyThumbprint, caps: hlm.caps, budget: hlm.budget, nbf, exp };
  });

  let receipts = [];
  let checkpoint;
  if (bundle.receipts?.length) {
    if (!trust.auditKeys?.length) fail('HLM_1001', 'unknown_kid', 'auditKeys are required to verify receipts');
    checkpoint = verifyCheckpoint(bundle.checkpoint, trust.auditKeys);
    if (checkpoint.tid !== undefined && checkpoint.tid !== at.claims.hlm.tid) fail('HLM_3002', 'tenant_mismatch', 'checkpoint');
    receipts = bundle.receipts.map(({ entry, proof }) => {
      if (entry.hash !== entryHash(entry) || entry.session !== parent.claims.sub
          || !verifyMerkleProof(entry.hash, entry.seq, checkpoint.size, proof, checkpoint.root)) {
        fail('HLM_1005', 'malformed', 'receipt is not in the signed audit log for this session');
      }
      if (entry.approval) {
        const { key } = bundle.chain[0];
        checkRootApproval(entry.approval, (k) => (k === kid(key) ? key : undefined), at, parent.claims, parent.seal, entry);
      }
      return entry;
    });
  }
  return {
    ok: true,
    level: '2',
    human: { sub: at.claims.sub, idpIssuer: at.claims.iss, attestation: at.claims.jti, amr: at.claims.amr },
    tenant: at.claims.hlm.tid,
    audience: list(at.claims.aud),
    depth: agents.length,
    agents,
    receipts,
    ...(checkpoint ? { checkpoint } : {}),
  };
}
