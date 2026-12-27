// Everything Hallmark keeps, in one SQLite file.
//
// Agent keys, workspace keys and approvals are encrypted with a master key that
// lives outside the database, so a copied file is not enough to act as an agent.
// Names, requests and the log are readable by anyone who has the file.

import Database from 'better-sqlite3';
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('vendor', 'agentuser')), UNIQUE (email, kind)) STRICT;
CREATE TABLE IF NOT EXISTS identities (provider TEXT NOT NULL, subject TEXT NOT NULL, account TEXT NOT NULL REFERENCES accounts(id), PRIMARY KEY (provider, subject, account)) STRICT;
CREATE TABLE IF NOT EXISTS codes (id TEXT PRIMARY KEY, email TEXT NOT NULL, hash TEXT NOT NULL, tries INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, kind TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, account TEXT NOT NULL REFERENCES accounts(id), device TEXT NOT NULL, created_at INTEGER NOT NULL, seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS workspaces (id TEXT PRIMARY KEY, account TEXT NOT NULL UNIQUE REFERENCES accounts(id), name TEXT NOT NULL, created_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS agent_keys (hash TEXT PRIMARY KEY, workspace TEXT NOT NULL REFERENCES workspaces(id)) STRICT;
CREATE TABLE IF NOT EXISTS records (n INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL REFERENCES workspaces(id), kind TEXT NOT NULL, id TEXT NOT NULL, body BLOB NOT NULL, UNIQUE (workspace, kind, id)) STRICT;
CREATE TABLE IF NOT EXISTS log (workspace TEXT NOT NULL REFERENCES workspaces(id), seq INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (workspace, seq)) STRICT;
CREATE TRIGGER IF NOT EXISTS log_no_change BEFORE UPDATE ON log BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS log_no_delete BEFORE DELETE ON log BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
`;

/** Files made before accounts had a type. Everyone in them ran agents, so that is what they become. */
function addAccountTypes(db) {
  const columns = db.pragma('table_info(accounts)');
  if (!columns.length || columns.some((c) => c.name === 'kind')) return;
  const table = (name) => SCHEMA.split('\n').find((l) => l.startsWith(`CREATE TABLE IF NOT EXISTS ${name} `));
  db.pragma('foreign_keys = OFF');
  db.transaction(() => {
    db.exec('DROP TABLE codes');
    for (const [name, extra] of [['accounts', ", 'agentuser'"], ['identities', '']]) {
      db.exec(`${table(name).replace(` ${name} `, ` ${name}_new `)} INSERT INTO ${name}_new SELECT *${extra} FROM ${name}; DROP TABLE ${name}; ALTER TABLE ${name}_new RENAME TO ${name};`);
    }
    if (db.pragma('foreign_key_check').length) throw new Error('The saved accounts could not be updated.');
  })();
}
const SECRET = new Set(['meta', 'agent']);

function masterKey(dir, given) {
  const read = (text) => {
    const key = Buffer.from(text.trim(), 'base64');
    if (key.length !== 32) throw new Error('The Hallmark master key must be 32 bytes, in base64.');
    return key;
  };
  if (given) return read(given);
  const file = join(dir, 'master.key');
  if (!existsSync(file)) {
    if (existsSync(join(dir, 'hallmark.db'))) throw new Error(`${file} is missing. Without it the saved keys cannot be read.`);
    writeFileSync(file, `${randomBytes(32).toString('base64')}\n`, { mode: 0o600, flag: 'wx' });
  }
  return read(readFileSync(file, 'utf8'));
}

/** `preview` data is made without proving email addresses, so it never opens as the real thing. */
export function openStorage({ dir, secret, preview }) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const master = masterKey(dir, secret);
  const derive = (use) => Buffer.from(hkdfSync('sha256', master, 'hallmark-control-v1', use, 32));
  const boxKey = derive('records');
  const macKey = derive('codes');
  const file = join(dir, 'hallmark.db');
  const db = new Database(file);
  chmodSync(file, 0o600);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = FULL');
  addAccountTypes(db);
  db.pragma('foreign_keys = ON');
  db.exec(SCHEMA);
  const mac = (text) => createHmac('sha256', macKey).update(text).digest('base64url');

  const setting = (name, value) => {
    db.prepare('INSERT OR IGNORE INTO settings VALUES (?, ?)').run(name, value);
    return db.prepare('SELECT value FROM settings WHERE name = ?').get(name).value;
  };
  const mode = preview ? 'preview' : 'live';
  try {
    if (setting('master', mac('master')) !== mac('master')) throw new Error('This master key does not match the saved data.');
    if (setting('mode', mode) !== mode) throw new Error(`This data was made in ${preview ? 'live' : 'preview'} mode. Use another folder for ${mode} mode.`);
  } catch (e) { db.close(); throw e; }

  // The place a secret belongs is part of what is authenticated, so rows cannot be swapped.
  const box = (label, body) => {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', boxKey, iv).setAAD(Buffer.from(label));
    return Buffer.concat([iv, c.update(body, 'utf8'), c.final(), c.getAuthTag()]);
  };
  const unbox = (label, b) => {
    const d = createDecipheriv('aes-256-gcm', boxKey, b.subarray(0, 12)).setAAD(Buffer.from(label)).setAuthTag(b.subarray(-16));
    return Buffer.concat([d.update(b.subarray(12, -16)), d.final()]).toString('utf8');
  };

  const q = {
    rows: db.prepare('SELECT kind, id, body FROM records WHERE workspace = ? ORDER BY n'),
    put: db.prepare('INSERT INTO records (workspace, kind, id, body) VALUES (?, ?, ?, ?) ON CONFLICT (workspace, kind, id) DO UPDATE SET body = excluded.body'),
    drop: db.prepare('DELETE FROM records WHERE workspace = ? AND kind = ? AND id = ?'),
    log: db.prepare('SELECT body FROM log WHERE workspace = ? ORDER BY seq'),
    append: db.prepare('INSERT INTO log VALUES (?, ?, ?)'),
    noKeys: db.prepare('DELETE FROM agent_keys WHERE workspace = ?'),
    addKey: db.prepare('INSERT INTO agent_keys VALUES (?, ?)'),
    findKey: db.prepare('SELECT workspace FROM agent_keys WHERE hash = ?'),
  };

  /** What one workspace may touch. Every statement is tied to its ID. */
  function workspaceStore(ws) {
    const last = new Map(); // what is already on disk, so only changes are written
    const label = (kind, id) => `${ws}|${kind}|${id}`;
    const write = (kind, id, text) => q.put.run(ws, kind, id, SECRET.has(kind) ? box(label(kind, id), text) : Buffer.from(text));
    const put = (kind, id, value) => write(kind, id, JSON.stringify(value));
    const saveAll = db.transaction((items, keys) => {
      for (const [kind, id, text] of items) write(kind, id, text);
      if (keys) { q.noKeys.run(ws); for (const k of keys) q.addKey.run(k, ws); }
    });
    return {
      load() {
        const out = { agent: [], place: [], request: [], seal: [], outside: [], usage: [] };
        for (const { kind, id, body } of q.rows.all(ws)) {
          const text = SECRET.has(kind) ? unbox(label(kind, id), body) : body.toString('utf8');
          if (kind === 'meta') out.meta = JSON.parse(text); else out[kind].push(JSON.parse(text));
          if (['meta', 'agent', 'place'].includes(kind)) last.set(label(kind, id), text);
        }
        return out;
      },
      put,
      drop: (kind, id) => q.drop.run(ws, kind, id),
      save({ meta, agents, places, keys }) {
        const all = [['meta', 'meta', meta], ...agents.map((a) => ['agent', a.id, a]), ...places.map((p) => ['place', p.id, p])]
          .map(([kind, id, v]) => [kind, id, JSON.stringify(v)]);
        const changed = all.filter(([kind, id, text]) => last.get(label(kind, id)) !== text);
        const joined = keys.join();
        const keysChanged = last.get('keys') !== joined;
        if (!changed.length && !keysChanged) return;
        saveAll(changed, keysChanged && keys);
        for (const [kind, id, text] of changed) last.set(label(kind, id), text);
        last.set('keys', joined);
      },
      log: { load: () => q.log.all(ws).map((r) => JSON.parse(r.body)), append: (e) => q.append.run(ws, e.seq, JSON.stringify(e)) },
    };
  }

  return { db, mac, workspaceStore, workspaceForKey: (hash) => q.findKey.get(hash)?.workspace, close: () => db.close() };
}
