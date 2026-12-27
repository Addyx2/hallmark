// Append-only, hash-chained audit log with signed Merkle checkpoints (spec §14).

import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { jcs, b64u, b64uDecode, sha256, jwsSign, jwsVerify, kid, HallmarkError } from '@pascaal/hallmark';

export const CHECKPOINT_TYP = 'hallmark+audit-checkpoint';
const GENESIS = b64u(sha256(Buffer.from('hallmark.audit.v1\0genesis')));
const bad = (detail) => HallmarkError.fail('HLM_1005', 'malformed', `audit: ${detail}`);

export function entryHash({ hash, ...entry }) {
  return b64u(sha256(Buffer.from(`hallmark.audit.v1\0${jcs(entry)}`, 'utf8')));
}

const leaf = (h) => sha256(Buffer.concat([Buffer.from([0]), b64uDecode(h)]));
const node = (l, r) => sha256(Buffer.concat([Buffer.from([1]), l, r]));

function levels(hashes) {
  const out = [hashes.map(leaf)];
  while (out.at(-1).length > 1) {
    const row = out.at(-1);
    const next = [];
    for (let i = 0; i < row.length; i += 2) next.push(i + 1 < row.length ? node(row[i], row[i + 1]) : row[i]);
    out.push(next);
  }
  return out;
}

export const merkleRoot = (hashes) => (hashes.length ? b64u(levels(hashes).at(-1)[0]) : GENESIS);

export function merkleProof(hashes, index) {
  const path = [];
  for (const row of levels(hashes).slice(0, -1)) {
    const sibling = index ^ 1;
    if (sibling < row.length) path.push(b64u(row[sibling]));
    index >>= 1;
  }
  return path;
}

export function verifyMerkleProof(hash, index, size, path, root) {
  if (!Number.isSafeInteger(index) || index < 0 || index >= size || !Array.isArray(path)) return false;
  let acc = leaf(hash);
  let used = 0;
  for (let width = size; width > 1; width = Math.ceil(width / 2)) {
    const sibling = index % 2 ? index - 1 : index + 1;
    if (sibling < width) {
      if (used >= path.length) return false;
      const s = b64uDecode(path[used++]);
      acc = index % 2 ? node(s, acc) : node(acc, s);
    }
    index = Math.floor(index / 2);
  }
  return used === path.length && b64u(acc) === root;
}

/** Verify order, links and content of a complete log. */
export function verifyEntries(entries) {
  let prev = GENESIS;
  entries.forEach((e, i) => {
    if (e.seq !== i || e.prev !== prev || e.hash !== entryHash(e)) bad(`entry ${i} was altered, moved or removed`);
    prev = e.hash;
  });
  return { entries: entries.length, head: prev };
}

/** Verify a signed checkpoint and, when given, that a full log still contains it. */
export function verifyCheckpoint(jws, publicKeys, entries) {
  const keys = new Map(publicKeys.map((k) => [kid(k), k]));
  const cp = jwsVerify(jws, CHECKPOINT_TYP, (k) => keys.get(k)).payload;
  if (!Number.isSafeInteger(cp.size) || cp.size < 0 || typeof cp.root !== 'string') bad('checkpoint is malformed');
  if (entries) {
    verifyEntries(entries);
    if (entries.length < cp.size || merkleRoot(entries.slice(0, cp.size).map((e) => e.hash)) !== cp.root) {
      bad('log does not match its signed checkpoint');
    }
  }
  return cp;
}

export class AuditLog {
  /**
   * Keep the log in a `file`, or in a `store` with `load()` and `append(entry)`. One process per log.
   * @param {{file?: string, store?: {load(): object[], append(entry: object): void}, signingKey?: object, tenant?: string}} o
   */
  constructor({ file, store, signingKey, tenant } = {}) {
    if (file && store) throw new TypeError('AuditLog takes a file or a store, not both');
    this.file = file;
    this.store = store;
    this.signingKey = signingKey;
    this.tenant = tenant;
    this.entries = [];
    if (file && existsSync(file)) {
      try {
        this.entries = readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
      } catch { bad('log file is not valid JSON lines'); }
      verifyEntries(this.entries);
    }
    if (store) {
      this.entries = store.load();
      verifyEntries(this.entries);
    }
  }

  append(event) {
    const entry = JSON.parse(JSON.stringify({ ...event, seq: this.entries.length, prev: this.entries.at(-1)?.hash ?? GENESIS }));
    entry.hash = entryHash(entry);
    // Write first: a request is never allowed on the strength of an unrecorded decision.
    if (this.file) appendFileSync(this.file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    this.store?.append(entry);
    this.entries.push(entry);
    return entry;
  }

  checkpoint(now = Math.floor(Date.now() / 1000)) {
    if (!this.signingKey) bad('no checkpoint signing key configured');
    const hashes = this.entries.map((e) => e.hash);
    const body = { iat: now, size: hashes.length, root: merkleRoot(hashes), head: hashes.at(-1) ?? GENESIS };
    if (this.tenant) body.tid = this.tenant;
    const alg = this.signingKey.crv === 'P-256' ? 'ES256' : 'EdDSA';
    return jwsSign(alg, this.signingKey, { typ: CHECKPOINT_TYP, kid: kid(this.signingKey) }, body).jws;
  }
}
