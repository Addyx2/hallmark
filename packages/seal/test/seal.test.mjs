import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { generateKeyPairSync } from 'node:crypto';
import { issueAttestation, issueRootPassport, spawnPassport } from '@pascaal/gateway';
import { jwsParse, jwsSign, kid } from '@pascaal/hallmark';
import { sealFile, checkSeal, openFile, SEAL_TYP } from '../src/index.js';

const pair = (t = 'ed25519', o) => { const k = generateKeyPairSync(t, o); return { priv: k.privateKey.export({ format: 'jwk' }), pub: k.publicKey.export({ format: 'jwk' }) }; };
const idp = pair('ec', { namedCurve: 'P-256' });
const budget = (depth) => ({ req: 1, tin: 0, tout: 0, cost: 0, conc: 1, depth, wid: 1 });

function chain() {
  const [root, child] = [pair(), pair()];
  const base = { idpKey: idp.priv, issuer: 'https://id.example/', human: 'person_1', audience: 'https://a.example/', tenant: 't1', policy: { id: 'p', v: 1 }, amr: ['user_presence'] };
  const attestation = issueAttestation({ ...base, agentKey: root.pub, spid: 'spid://t1/root', name: 'Root', caps: ['write'], budget: budget(3) });
  const parent = issueRootPassport({ attestation, agentKey: root.priv, profile: 'default', budget: budget(2), ttl: 60 });
  const s = spawnPassport({ parent, parentKey: root.priv, agentKey: child.priv, spid: 'spid://t1/child', name: 'Writer', profile: 'default', caps: ['write'], budget: budget(1), ttl: 30 });
  return { key: child.priv, root, provenance: { v: 1, attestation, chain: [{ passport: parent, key: root.pub }, { ...s, key: child.pub }] } };
}
const chunk = (type, data) => { const b = Buffer.alloc(12 + data.length); b.writeUInt32BE(data.length); b.write(type, 4, 'latin1'); data.copy(b, 8); return b; };
const PNG = Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), chunk('IHDR', Buffer.from('00000001000000010802000000', 'hex')), chunk('IDAT', deflateSync(Buffer.alloc(4))), chunk('IEND', Buffer.alloc(0))]);
const JPEG = Buffer.from('ffd8ffe000104a46494600010100000100010000ffdb0004aabbffda0004aabb1122ffd9', 'hex');
const PDF = Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\nxref\n0 1\ntrailer\n<<>>\nstartxref\n30\n%%EOF\n');
const FILES = { 'a.png': PNG, 'a.jpg': JPEG, 'a.pdf': PDF, 'a.html': Buffer.from('<p>Hé</p>'), 'a.svg': Buffer.from('<svg/>\n'), 'a.md': Buffer.from('# Hi\n') };
const trust = { idpKeys: [idp.pub], tenant: 't1' };

test('a seal travels inside each supported file and restores the exact contents', () => {
  const c = chain();
  for (const [name, bytes] of Object.entries(FILES)) {
    const s = sealFile({ bytes, name, ...c, idpKeys: [idp.pub] });
    assert.ok(s.file, name);
    assert.ok(openFile(s.file, name).content.equals(bytes), name);
    const v = checkSeal({ bytes: s.file, name, ...trust });
    assert.deepEqual([v.status, v.owner, v.agents], ['genuine', 'person_1', ['Root', 'Writer']], name);
    assert.throws(() => sealFile({ bytes: s.file, name, ...c, idpKeys: [idp.pub] }), /already has a seal/);
    const i = name === 'a.jpg' ? s.file.length - 3 : name === 'a.png' ? 20 : 2 + s.file.indexOf(name === 'a.pdf' ? '1 0 obj' : name === 'a.svg' ? 'sv' : name === 'a.md' ? 'H' : 'p>');
    const edited = Buffer.from(s.file); edited[i] ^= 1;
    assert.equal(checkSeal({ bytes: edited, name, ...trust }).status, 'changed', name);
    assert.equal(checkSeal({ bytes, name, ...trust }).status, 'none', name);
  }
});

test('other files get a separate seal', () => {
  const bytes = Buffer.from([1, 2, 3]);
  const s = sealFile({ bytes, name: 'a.mp3', ...chain(), idpKeys: [idp.pub] });
  assert.equal(s.file, undefined);
  assert.equal(checkSeal({ bytes, seal: s.seal, ...trust }).status, 'genuine');
  assert.equal(checkSeal({ bytes: Buffer.from([1, 2]), seal: s.seal, ...trust }).status, 'changed');
  const signed = Buffer.from(PDF.toString().replace('<<>>', '<</ByteRange[0]>>'));
  assert.equal(sealFile({ bytes: signed, name: 'a.pdf', ...chain(), idpKeys: [idp.pub] }).file, undefined, 'a signed PDF is left alone');
});

test('forged seals are caught', () => {
  const c = chain();
  const bytes = FILES['a.md'];
  const { seal } = sealFile({ bytes, name: 'a.md', ...c, idpKeys: [idp.pub] });
  const forge = (change, key = c.key) => {
    const p = structuredClone(jwsParse(seal).payload);
    change(p);
    const { d, ...pub } = key;
    return checkSeal({ bytes, seal: jwsSign('EdDSA', key, { typ: SEAL_TYP, kid: kid(pub) }, p).jws, ...trust }).status;
  };
  assert.equal(forge(() => {}), 'genuine');
  assert.equal(forge((p) => { p.hlm.owner = 'person_2'; }), 'forged');
  assert.equal(forge((p) => { p.iat += 3600; }), 'forged');
  assert.equal(forge(() => {}, pair().priv), 'forged');
  assert.equal(forge(() => {}, c.root.priv), 'forged', 'the root cannot sign as its sub-agent');
  const thief = pair();
  assert.equal(forge((p) => { p.hlm.provenance.chain[1].key = thief.pub; }, thief.priv), 'forged');
  assert.equal(checkSeal({ bytes, seal, idpKeys: [pair('ec', { namedCurve: 'P-256' }).pub] }).status, 'forged');
  assert.equal(checkSeal({ bytes, seal, idpKeys: [idp.pub], tenant: 'other' }).status, 'forged');
  assert.equal(checkSeal({ bytes, seal: 'x.y.z', ...trust }).status, 'forged');
  assert.throws(() => sealFile({ bytes, name: 'a.md', ...c, key: pair().priv, idpKeys: [idp.pub] }), /does not belong/);
});
