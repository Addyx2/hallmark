// Signed revocation manifests (spec §7.5, §10.3).

import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { jcs, b64u, b64uDecode, HallmarkError, RevocationSet } from '@pascaal/hallmark';

const fail = HallmarkError.fail;
const LISTS = ['keys', 'sessions', 'attestations', 'tenants'];
const bytes = ({ signature, ...body }) => Buffer.from(jcs(body), 'utf8');

export function signRevocation(privateJwk, body) {
  const manifest = { keys: [], sessions: [], attestations: [], tenants: [], ...body };
  const key = createPrivateKey({ key: privateJwk, format: 'jwk' });
  return { ...manifest, signature: b64u(sign('sha256', bytes(manifest), { key, dsaEncoding: 'ieee-p1363' })) };
}

/** Holds the newest valid manifest. Until one is applied, strict policies deny. */
export class RevocationStore {
  constructor(caKeys, minVersion = 0) {
    if (!caKeys?.length || caKeys.some((k) => k.crv !== 'P-256' || 'd' in k)) {
      throw new TypeError('RevocationStore needs public ES256 (P-256) keys');
    }
    this.keys = caKeys.map((key) => createPublicKey({ key, format: 'jwk' }));
    this.version = minVersion;
    this.current = new RevocationSet({ v: minVersion, iat: 0, exp: 0 });
  }

  apply(manifest, now = Math.floor(Date.now() / 1000)) {
    if (!manifest || typeof manifest !== 'object' || typeof manifest.signature !== 'string'
        || ![manifest.v, manifest.iat, manifest.exp].every((n) => Number.isSafeInteger(n) && n >= 0)
        || LISTS.some((l) => !Array.isArray(manifest[l]) || !manifest[l].every((x) => typeof x === 'string'))) {
      fail('HLM_1005', 'malformed', 'revocation manifest is malformed');
    }
    const data = bytes(manifest);
    const sig = b64uDecode(manifest.signature);
    if (!this.keys.some((key) => verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig))) {
      fail('HLM_1003', 'bad_signature', 'revocation manifest');
    }
    if (manifest.v <= this.version) fail('HLM_6004', 'revocation_set_stale', `v${manifest.v} is not newer than v${this.version}`);
    if (manifest.iat > now + 30 || manifest.exp <= now) fail('HLM_6004', 'revocation_set_stale', 'manifest is outside its window');
    this.version = manifest.v;
    this.current = new RevocationSet(manifest);
  }
}
