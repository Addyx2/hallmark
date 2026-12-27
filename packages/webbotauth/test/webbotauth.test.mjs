import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { signRequest, verifyRequest, createDirectory, contentDigest } from '../src/index.js';

const pair = () => { const k = generateKeyPairSync('ed25519'); return { priv: k.privateKey.export({ format: 'jwk' }), pub: k.publicKey.export({ format: 'jwk' }) }; };
const code = (c) => (e) => { assert.equal(e.code, c, e.message); return true; };
const AGENT = 'https://agents.example';
const NOW = 1_800_000_000;

// draft-ietf-webbotauth-httpsig-protocol-01, E.2.1 and E.2.2. The key is RFC 9421 B.1.4.
const KEY = { kty: 'OKP', crv: 'Ed25519', x: 'JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs' };
const vector = (agent, comp, expires, nonce, sig) => ({
  method: 'GET', authority: 'example.com', path: '/',
  headers: {
    'signature-agent': agent, signature: `sig2=:${sig}:`,
    'signature-input': `sig2=("@authority" ${comp});created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=${expires};nonce="${nonce}";tag="web-bot-auth"`,
  },
});

test('the published draft examples verify', async () => {
  const keysFor = (o) => (o === 'https://signature-agent.test' ? [KEY] : undefined);
  const now = 1735689700;
  const a = vector('sig2="https://signature-agent.test"', '"signature-agent";key="sig2"', 4889289600, 'n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==', 'CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==');
  const b = vector('"https://signature-agent.test"', '"signature-agent"', 1735693200, 'e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==', 'jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==');
  for (const v of [a, b]) assert.equal((await verifyRequest(v, { keysFor, now })).provider, 'https://signature-agent.test');
  a.authority = 'evil.example';
  await assert.rejects(verifyRequest(a, { keysFor, now }), code('bad_signature'));
});

test('changing anything that was signed breaks it', async () => {
  const k = pair();
  const body = '{"amount":1}';
  const base = { method: 'POST', authority: 'service.example', path: '/pay', query: 'a=1' };
  const headers = { authorization: 'Hallmark abc', 'content-digest': contentDigest(body) };
  const signed = { ...headers, ...signRequest({ key: k.priv, agent: AGENT, ...base, headers, cover: ['authorization', 'content-digest'], now: NOW }) };
  const opts = { keysFor: (o) => (o === AGENT ? [k.pub] : undefined), now: NOW, require: ['@method', '@path', 'authorization', 'content-digest'] };
  assert.equal((await verifyRequest({ ...base, headers: signed }, opts)).provider, AGENT);
  for (const change of [{ method: 'GET' }, { path: '/other' }, { query: 'a=2' }, { authority: 'other.example' },
    { headers: { ...signed, authorization: 'Hallmark xyz' } }, { headers: { ...signed, 'content-digest': contentDigest('{}') } }]) {
    await assert.rejects(verifyRequest({ ...base, headers: signed, ...change }, opts), code('bad_signature'), JSON.stringify(change));
  }
  const at = (now, extra) => verifyRequest({ ...base, headers: signed }, { ...opts, now, ...extra });
  await assert.rejects(at(NOW + 60), code('expired'));
  await assert.rejects(at(NOW - 31), code('expired'));
  await assert.rejects(at(NOW, { require: ['x-extra'] }), code('missing_component'));
  await assert.rejects(at(NOW, { keysFor: () => undefined }), code('untrusted_provider'));
  await assert.rejects(at(NOW, { keysFor: () => [pair().pub] }), code('unknown_key'));
  await assert.rejects(at(NOW, { keysFor: () => [{ ...k.pub, exp: NOW }] }), code('unknown_key'));
  await assert.rejects(verifyRequest({ ...base, headers }, opts), code('unsigned'));
  for (const bad of ['sig1=(', 'sig1=("@authority");created=x', 'sig1=("@method" "@method");created=1', '']) {
    await assert.rejects(verifyRequest({ ...base, headers: { ...signed, 'signature-input': bad } }, opts), (e) => typeof e.code === 'string' && e.name === 'SignatureProblem');
  }
});

test('only listed providers are ever fetched, without redirects', async () => {
  const k = pair();
  const asked = [];
  let status = 200;
  const get = async (url, o) => { asked.push([url, o.redirect]); return new Response(JSON.stringify({ keys: [k.pub] }), { status }); };
  let now = 0;
  const keysFor = createDirectory({ providers: [AGENT], fetch: get, clock: () => now });
  assert.equal(keysFor('https://169.254.169.254'), undefined);
  assert.deepEqual(asked, []);
  await keysFor(AGENT); await keysFor(AGENT);
  assert.deepEqual(asked, [[`${AGENT}/.well-known/http-message-signatures-directory`, 'error']]);
  now = 3601; status = 500;
  await assert.rejects(keysFor(AGENT), code('directory_unavailable'));
  assert.throws(() => createDirectory({ providers: ['http://plain.example'] }), code('untrusted_provider'));
});
