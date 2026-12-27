// Web Bot Auth: HTTP message signatures (RFC 9421) that say which provider sent
// a request. Follows draft-ietf-webbotauth-httpsig-protocol-01, Ed25519 only.
//
// A valid signature proves who signed. It is not permission, and it says
// nothing about intent, so it sits in front of a pass and never replaces one.

import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { jkt } from '@pascaal/hallmark';

export const DIRECTORY_PATH = '/.well-known/http-message-signatures-directory';
export const TAG = 'web-bot-auth';
const DERIVED = new Set(['@method', '@authority', '@path', '@query', '@target-uri']);

export class SignatureProblem extends Error {
  constructor(code, detail) { super(detail ? `${code}: ${detail}` : code); this.name = 'SignatureProblem'; this.code = code; }
}
const fail = (code, detail) => { throw new SignatureProblem(code, detail); };

// ---- structured fields (RFC 9651), only the parts signatures use ----

function reader(src) {
  let i = 0;
  const bad = () => fail('malformed', 'signature headers');
  const take = (re) => { re.lastIndex = i; const m = re.exec(src); if (m) i = re.lastIndex; return m; };
  const spaces = (re = / */y) => take(re);
  const bare = () => {
    let m;
    if ((m = take(/"((?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\["\\])*)"/y))) return { t: 'string', v: m[1].replace(/\\(.)/g, '$1') };
    if ((m = take(/:([A-Za-z0-9+/]*={0,2}):/y))) return { t: 'bytes', v: Buffer.from(m[1], 'base64') };
    if ((m = take(/-?\d{1,15}(?![\d.])/y))) return { t: 'int', v: Number(m[0]) };
    if ((m = take(/\?([01])/y))) return { t: 'bool', v: m[1] === '1' };
    if ((m = take(/[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*/y))) return { t: 'token', v: m[0] };
    return bad();
  };
  const params = () => {
    const out = new Map();
    while (take(/;/y)) {
      spaces();
      const k = (take(/[a-z*][a-z0-9_\-.*]*/y) ?? bad())[0];
      if (out.has(k)) bad();
      out.set(k, take(/=/y) ? bare() : { t: 'bool', v: true });
    }
    return out;
  };
  const member = () => {
    if (!take(/\(/y)) { const v = bare(); return { ...v, params: params() }; }
    const items = [];
    for (;;) {
      spaces();
      if (take(/\)/y)) break;
      const v = bare();
      items.push({ ...v, params: params() });
      if (src[i] !== ' ' && src[i] !== ')') bad();
    }
    return { t: 'list', v: items, params: params() };
  };
  const done = () => { spaces(); if (i !== src.length) bad(); };
  return {
    item() { spaces(); const m = member(); done(); return m; },
    dictionary() {
      const out = new Map();
      spaces();
      while (i < src.length) {
        const k = (take(/[a-z*][a-z0-9_\-.*]*/y) ?? bad())[0];
        if (out.has(k)) bad();
        out.set(k, take(/=/y) ? member() : { t: 'bool', v: true, params: params() });
        spaces(/[ \t]*/y);
        if (i === src.length) break;
        if (!take(/,/y)) bad();
        spaces(/[ \t]*/y);
        if (i === src.length) bad();
      }
      return out;
    },
  };
}

const writeBare = ({ t, v }) => {
  if (t === 'string') return `"${v.replace(/["\\]/g, '\\$&')}"`;
  if (t === 'bytes') return `:${v.toString('base64')}:`;
  if (t === 'bool') return v ? '?1' : '?0';
  return String(v);
};
const writeParams = (p) => [...p].map(([k, v]) => (v.t === 'bool' && v.v ? `;${k}` : `;${k}=${writeBare(v)}`)).join('');
const write = (m) => (m.t === 'list' ? `(${m.v.map(write).join(' ')})` : writeBare(m)) + writeParams(m.params);
const str = (v, params = new Map()) => ({ t: 'string', v, params });
const int = (v) => ({ t: 'int', v });

// ---- the signed text ----

const header = (request, name) => {
  const v = request.headers[name];
  if (v === undefined) fail('missing_component', name);
  return Array.isArray(v) ? v.map((x) => x.trim()).join(', ') : String(v).trim();
};
const authorityOf = (a) => a.toLowerCase().replace(/:443$/, '');

function component(request, item) {
  const { v: name, params } = item;
  if (name.startsWith('@')) {
    if (!DERIVED.has(name) || params.size) fail('unsupported_component', name);
    const [path, query] = [request.path || '/', request.query ? `?${request.query}` : '?'];
    if (name === '@method') return request.method.toUpperCase();
    if (name === '@authority') return authorityOf(request.authority);
    if (name === '@path') return path;
    if (name === '@query') return query;
    return `https://${authorityOf(request.authority)}${path}${request.query ? query : ''}`;
  }
  if (name !== name.toLowerCase() || [...params.keys()].some((k) => k !== 'key')) fail('unsupported_component', name);
  const raw = header(request, name);
  if (!params.has('key')) return raw;
  const m = reader(raw).dictionary().get(params.get('key').v);
  return m ? write(m) : fail('missing_component', name);
}

function signatureBase(request, input) {
  const seen = new Set();
  const lines = input.v.map((item) => {
    if (item.t !== 'string') fail('malformed', 'component');
    const id = write(item);
    if (seen.has(id)) fail('malformed', 'repeated component');
    seen.add(id);
    const value = component(request, item);
    if (/[\r\n]/.test(value)) fail('malformed', 'line break in a component');
    return `${id}: ${value}`;
  });
  return Buffer.from([...lines, `"@signature-params": ${write(input)}`].join('\n'), 'utf8');
}

export const contentDigest = (body) => `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;

/**
 * Sign a request. Returns the headers to add.
 * `cover` lists extra headers to bind, such as the pass and the content digest.
 */
export function signRequest({ key, agent, method, authority, path, query = '', headers = {}, cover = [], ttl = 60, now = Math.floor(Date.now() / 1000), label = 'sig1' }) {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  const all = { ...lower, 'signature-agent': `${label}=${writeBare(str(agent))}` };
  const { d, ...pub } = key;
  const input = {
    t: 'list',
    v: [...['@method', '@authority', '@path', ...(query ? ['@query'] : [])].map((n) => str(n)), str('signature-agent', new Map([['key', str(label)]])), ...cover.map((n) => str(n))],
    params: new Map(Object.entries({
      created: int(now), expires: int(now + ttl), keyid: str(jkt(pub)), alg: str('ed25519'), nonce: str(randomBytes(32).toString('base64')), tag: str(TAG),
    })),
  };
  const base = signatureBase({ method, authority, path, query, headers: all }, input);
  const signature = sign(null, base, createPrivateKey({ key, format: 'jwk' }));
  return { 'signature-agent': all['signature-agent'], 'signature-input': `${label}=${write(input)}`, signature: `${label}=${writeBare({ t: 'bytes', v: signature })}` };
}

const originOf = (value) => {
  try {
    const u = new URL(value);
    if (u.protocol === 'https:' && !u.username && !u.password && u.pathname === '/' && !u.search && !u.hash) return u.origin;
  } catch { /* fall through */ }
  return fail('untrusted_provider', 'not a plain https address');
};

/**
 * Verify a request. `authority` must be the vendor's own public host name from
 * configuration, never the Host header. `keysFor(origin)` returns that
 * provider's public keys, or undefined when the vendor does not trust it.
 * `require` names components that must be covered as well as the minimum.
 */
export async function verifyRequest(request, { keysFor, require = [], maxAge = 300, skew = 30, now = Math.floor(Date.now() / 1000) }) {
  if (!request.headers.signature || !request.headers['signature-input']) fail('unsigned');
  const inputs = reader(header(request, 'signature-input')).dictionary();
  const signatures = reader(header(request, 'signature')).dictionary();
  const ours = [...inputs].filter(([, m]) => m.t === 'list' && m.params.get('tag')?.v === TAG);
  if (!ours.length) fail('unsigned');
  if (ours.length > 1) fail('malformed', 'more than one agent signature');
  const [[label, input]] = ours;
  const p = (name, t) => { const v = input.params.get(name); return v?.t === t ? v.v : fail('malformed', name); };
  const [created, expires, keyid] = [p('created', 'int'), p('expires', 'int'), p('keyid', 'string')];
  if (input.params.has('alg') && input.params.get('alg').v !== 'ed25519') fail('unsupported_alg');
  if (created > now + skew || expires <= now || expires <= created) fail('expired');
  if (now - created > maxAge) fail('expired', 'signed too long ago');

  const has = (n) => input.v.some((x) => x.v === n && !x.params.size);
  if (!has('@authority') && !has('@target-uri')) fail('missing_component', '@authority');
  for (const n of require) if (!has(n) && !(has('@target-uri') && ['@authority', '@path', '@query'].includes(n))) fail('missing_component', n);

  const named = input.v.find((x) => x.v === 'signature-agent') ?? fail('missing_component', 'signature-agent');
  const raw = header(request, 'signature-agent');
  // The bare string is the older form, still sent by some providers.
  const who = named.params.has('key') ? reader(raw).dictionary().get(named.params.get('key').v) : reader(raw).item();
  if (who?.t !== 'string') fail('malformed', 'signature-agent');
  const provider = originOf(who.v);

  const signature = signatures.get(label);
  if (signature?.t !== 'bytes' || signature.v.length !== 64) fail('malformed', 'signature');
  const base = signatureBase(request, input);
  const keys = await keysFor(provider);
  if (!keys) fail('untrusted_provider', provider);
  // Keys are looked up per provider, so one provider cannot sign as another.
  // The draft wants a thumbprint, but some providers still publish short names.
  const key = keys.find((k) => k.kty === 'OKP' && k.crv === 'Ed25519' && (jkt(k) === keyid || k.kid === keyid)
    && !(k.nbf > now) && !(k.exp <= now)) ?? fail('unknown_key');
  if (!verify(null, base, createPublicKey({ key: { kty: key.kty, crv: key.crv, x: key.x }, format: 'jwk' }), signature.v)) fail('bad_signature');
  return { provider, key, keyid, created, expires, nonce: input.params.get('nonce')?.v, covered: input.v.map((x) => x.v) };
}

/**
 * Read published keys, only from providers the vendor listed. An address in a
 * request is never fetched unless it is on that list, and redirects are refused.
 */
export function createDirectory({ providers, fetch: get = fetch, ttl = 3600, retry = 60, timeout = 4000, clock = () => Date.now() / 1000 }) {
  const allowed = new Set([...providers].map(originOf));
  const cache = new Map();
  async function read(origin) {
    const res = await get(origin + DIRECTORY_PATH, { redirect: 'error', signal: AbortSignal.timeout(timeout), headers: { accept: 'application/http-message-signatures-directory+json' } });
    if (res.status !== 200 || Number(res.headers.get('content-length') ?? 0) > 65536) fail('directory_unavailable', origin);
    const parts = [];
    let size = 0;
    for await (const c of res.body) { size += c.length; if (size > 65536) fail('directory_unavailable', origin); parts.push(c); }
    const { keys } = JSON.parse(Buffer.concat(parts).toString('utf8'));
    if (!Array.isArray(keys)) fail('directory_unavailable', origin);
    return keys.filter((k) => k && typeof k === 'object').slice(0, 50);
  }
  return function keysFor(origin) {
    if (!allowed.has(origin)) return undefined;
    const hit = cache.get(origin);
    if (hit && hit.until > clock()) return hit.keys;
    const entry = { until: clock() + ttl };
    entry.keys = read(origin).catch(() => { entry.until = clock() + retry; return fail('directory_unavailable', origin); });
    cache.set(origin, entry);
    return entry.keys;
  };
}
