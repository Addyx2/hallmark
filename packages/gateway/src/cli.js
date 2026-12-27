#!/usr/bin/env node
// hallmark-provenance: check exported evidence without contacting the gateway.

import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { HallmarkError } from '@pascaal/hallmark';
import { verifyProvenance, verifyCheckpoint, verifyEntries } from './index.js';

const usage = `Usage:
  hallmark-provenance verify <bundle.json> --idp-key <jwk.json> [--audit-key <jwk.json>] [--tenant <id>]
  hallmark-provenance audit <log.jsonl> [--checkpoint <file> --audit-key <jwk.json>]
`;
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const keys = (f) => { const k = json(f); return Array.isArray(k) ? k : k.keys ?? [k]; };

try {
  const { values: v, positionals: [cmd, file] } = parseArgs({
    allowPositionals: true,
    options: { 'idp-key': { type: 'string' }, 'audit-key': { type: 'string' }, tenant: { type: 'string' }, checkpoint: { type: 'string' } },
  });
  let out;
  if (cmd === 'verify' && file && v['idp-key']) {
    out = verifyProvenance(json(file), {
      idpKeys: keys(v['idp-key']), auditKeys: v['audit-key'] ? keys(v['audit-key']) : undefined, tenant: v.tenant,
    });
  } else if (cmd === 'audit' && file && !v.checkpoint === !v['audit-key']) {
    const entries = readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
    out = { ok: true, ...verifyEntries(entries) };
    if (v.checkpoint) out.checkpoint = verifyCheckpoint(readFileSync(v.checkpoint, 'utf8').trim(), keys(v['audit-key']), entries);
  } else {
    process.stderr.write(usage);
    process.exit(2);
  }
  process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
} catch (e) {
  const body = e instanceof HallmarkError ? { code: e.code, reason: e.reason, detail: e.detail } : { reason: e.message };
  process.stdout.write(`${JSON.stringify({ ok: false, ...body }, null, 2)}\n`);
  process.exitCode = 1;
}
