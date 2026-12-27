// Seals: a signed mark left on a file an agent made. It names the agent, every
// agent above it and the responsible person, and it is locked to the file's
// contents. A seal shows where a file came from. It can be removed, and it
// cannot stop anyone copying the file.

import { createHash, randomUUID } from 'node:crypto';
import { jwsSign, jwsVerify, jkt, kid, HallmarkError } from '@pascaal/hallmark';
import { verifyProvenance } from '@pascaal/gateway';

export const SEAL_TYP = 'hallmark+work';
export const fileHash = (bytes) => createHash('sha256').update(bytes).digest('base64url');
const JWS = '[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+';
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MARK = Buffer.from('hallmark:', 'latin1');
const bad = (detail) => HallmarkError.fail('HLM_1005', 'malformed', detail);

// ---- the file formats that can carry a seal ----

const CRC = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = (b) => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const ITXT = Buffer.from('hallmark\0\0\0\0\0', 'latin1'); // keyword, not compressed, no language, no translation

function pngChunks(b) {
  const out = [];
  for (let at = 8; at < b.length;) {
    if (at + 12 > b.length) bad('png is cut short');
    const end = at + 12 + b.readUInt32BE(at);
    if (end > b.length) bad('png is cut short');
    const type = b.toString('latin1', at + 4, at + 8);
    out.push({ type, at, end, data: b.subarray(at + 8, end - 4) });
    if (type === 'IEND') return out;
    at = end;
  }
  return bad('png has no end');
}
const png = {
  find: (b) => pngChunks(b).filter((c) => c.type === 'iTXt' && c.data.subarray(0, ITXT.length).equals(ITXT))
    .map((c) => ({ at: c.at, end: c.end, jws: c.data.toString('latin1', ITXT.length) })),
  add(b, jws) {
    const body = Buffer.concat([Buffer.from('iTXt'), ITXT, Buffer.from(jws, 'latin1')]);
    const [size, sum] = [Buffer.alloc(4), Buffer.alloc(4)];
    size.writeUInt32BE(body.length - 4);
    sum.writeUInt32BE(crc(body));
    return [pngChunks(b).at(-1).at, Buffer.concat([size, body, sum])];
  },
};

/** Segments between the start of a JPEG and its picture data. */
function jpegSegments(b) {
  const out = [];
  let at = 2;
  while (at + 4 <= b.length) {
    if (b[at] !== 0xff) bad('jpeg segment');
    const type = b[at + 1];
    if (type === 0xda || type === 0xd9) return { out, at };
    const end = at + 2 + b.readUInt16BE(at + 2);
    if (end > b.length || end < at + 4) bad('jpeg is cut short');
    out.push({ type, at, end, data: b.subarray(at + 4, end) });
    at = end;
  }
  return bad('jpeg has no picture data');
}
const jpeg = {
  find: (b) => jpegSegments(b).out.filter((s) => s.type === 0xfe && s.data.subarray(0, MARK.length).equals(MARK))
    .map((s) => ({ at: s.at, end: s.end, jws: s.data.toString('latin1', MARK.length) })),
  add(b, jws) {
    const { out, at } = jpegSegments(b);
    const data = Buffer.concat([MARK, Buffer.from(jws, 'latin1')]);
    if (data.length > 65533) return undefined;
    const head = Buffer.from([0xff, 0xfe, 0, 0]);
    head.writeUInt16BE(data.length + 2, 2);
    // Application segments such as JFIF have to stay first.
    return [out.find((s) => s.type < 0xe0 || s.type > 0xef)?.at ?? at, Buffer.concat([head, data])];
  },
};

/** Text files carry the seal as their last line. */
const text = (open, close) => ({
  find(b) {
    const s = b.toString('latin1');
    return [...s.matchAll(new RegExp(`\\n${open.replace(/[?]/g, '\\$&')}hallmark(?::| )(${JWS})${close.replace(/[?]/g, '\\$&')}\\s*$`, 'g'))]
      .map((m) => ({ at: m.index, end: s.length, jws: m[1] }));
  },
  add: (b, jws) => [b.length, Buffer.from(`\n${open}hallmark ${jws}${close}\n`, 'latin1')],
});
const html = text('<!-- ', ' -->');
const svg = text('<?', '?>');

/** A PDF comment just before the last startxref, so readers still find the end of the file. */
const pdf = {
  find(b) {
    const s = b.toString('latin1');
    const x = s.lastIndexOf('startxref');
    const m = x < 0 ? null : new RegExp(`\\n%hallmark (${JWS})\\n$`).exec(s.slice(0, x));
    return m ? [{ at: m.index, end: x, jws: m[1] }] : [];
  },
  add(b, jws) {
    const x = b.lastIndexOf('startxref');
    // Changing a PDF that someone already signed would break their signature.
    if (x < 0 || b.includes('/ByteRange')) return undefined;
    return [x, Buffer.from(`\n%hallmark ${jws}\n`, 'latin1')];
  },
};

function formatOf(bytes, name = '') {
  if (bytes.subarray(0, 8).equals(PNG)) return ['image', png];
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return ['image', jpeg];
  if (bytes.subarray(0, 5).toString('latin1') === '%PDF-') return ['document', pdf];
  const ext = /\.([a-z0-9]+)$/i.exec(name)?.[1].toLowerCase();
  if (ext === 'svg') return ['image', svg];
  if (['html', 'htm', 'md', 'markdown'].includes(ext)) return ['document', html];
  const kinds = { image: 'gif webp avif tif tiff bmp', audio: 'mp3 wav ogg m4a flac', video: 'mp4 mov webm mkv', document: 'txt doc docx odt rtf', data: 'csv json xml xls xlsx parquet', code: 'js ts mjs py go rs java c cpp cs rb php sh sql css' };
  return [Object.keys(kinds).find((k) => kinds[k].split(' ').includes(ext)) ?? 'other', undefined];
}

/** Split a file into its contents and the seal inside it, if there is one. */
export function openFile(bytes, name) {
  const format = formatOf(bytes, name)[1];
  let found = [];
  try { found = (format ? [format] : [html, svg]).flatMap((f) => f.find(bytes)); } catch (e) { if (!(e instanceof HallmarkError)) throw e; }
  if (found.length > 1) bad('more than one seal');
  if (!found.length) return { content: bytes };
  const [{ at, end, jws }] = found;
  return { content: Buffer.concat([bytes.subarray(0, at), bytes.subarray(end)]), seal: jws };
}

/**
 * Seal a file. `provenance` is an unexpired chain bundle whose last agent holds `key`.
 * Returns the sealed file, or a separate seal for formats that cannot carry one.
 */
export function sealFile({ bytes, name, key, provenance, idpKeys, now = Math.floor(Date.now() / 1000) }) {
  if (openFile(bytes, name).seal) HallmarkError.fail('HLM_2004', 'replayed', 'this file already has a seal');
  const [kind, format] = formatOf(bytes, name);
  const chain = verifyProvenance(provenance, { idpKeys });
  const signer = chain.agents.at(-1);
  const { d, ...pub } = key;
  if (signer.key !== jkt(pub)) bad('the key does not belong to the last agent');
  const id = `wrk_${randomUUID()}`;
  const { attestation, chain: links } = provenance;
  const claims = {
    iss: signer.session, sub: signer.session, wid: id, jti: id, iat: now, nbf: now,
    hlm: { schema: 1, content: { kind, hash: fileHash(bytes), bytes: bytes.length }, owner: chain.human.sub, provenance: { v: 1, attestation, chain: links } },
  };
  const { jws } = jwsSign('EdDSA', key, { typ: SEAL_TYP, kid: kid(pub) }, claims);
  let put;
  try { put = format?.add(bytes, jws); } catch (e) { if (!(e instanceof HallmarkError)) throw e; }
  const file = put && Buffer.concat([bytes.subarray(0, put[0]), put[1], bytes.subarray(put[0])]);
  return { id, kind, hash: claims.hlm.content.hash, seal: jws, ...(file ? { file } : {}) };
}

/**
 * Check a file. Needs only the pinned identity-provider keys, so it works offline.
 * Status is genuine, changed (real seal, different contents), forged or none.
 */
export function checkSeal({ bytes, name, seal, idpKeys, tenant }) {
  let opened;
  try { opened = openFile(bytes, name); } catch { return { status: 'forged' }; }
  // With a separate seal file, the contents are the whole file.
  const [content, jws] = seal ? [bytes, seal] : [opened.content, opened.seal];
  const hash = fileHash(content);
  if (!jws) return { status: 'none', hash };
  try {
    const claimed = JSON.parse(Buffer.from(jws.split('.')[1], 'base64url').toString('utf8')).hlm.provenance;
    const chain = verifyProvenance(claimed, { idpKeys, ...(tenant === undefined ? {} : { tenant }) });
    const signer = chain.agents.at(-1);
    const { key } = claimed.chain.at(-1);
    const { payload: c } = jwsVerify(jws, SEAL_TYP, (k) => (k === kid(key) ? key : undefined));
    // The key in the bundle was checked against the chain, so this ties the seal to that agent.
    if (c.iss !== signer.session || !(c.iat >= signer.nbf && c.iat < signer.exp) || !c.hlm.content.hash || typeof c.wid !== 'string') bad('seal');
    // L14: the owner is the responsible person.
    if (c.hlm.owner !== chain.human.sub) bad('owner');
    return {
      status: c.hlm.content.hash === hash && c.hlm.content.bytes === content.length ? 'genuine' : 'changed',
      id: c.wid, hash, sealedAt: c.iat, kind: c.hlm.content.kind, owner: chain.human.sub, imprint: chain.human.attestation, agents: chain.agents.map((a) => a.name),
    };
  } catch { return { status: 'forged', hash }; }
}
