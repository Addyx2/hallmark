import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from '../server.mjs';

/** A running server in its own folder. `again()` restarts it on the same data. */
export async function hallmark(t, options = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'hallmark-'));
  let server;
  const h = { dir };
  const start = async (more = {}) => {
    server = createServer({ port: 0, dir, preview: true, ...options, ...more });
    h.port = await server.start();
    h.base = `http://127.0.0.1:${h.port}`;
    h.server = server;
  };
  h.stop = async () => { await server?.close(); server = undefined; };
  h.again = async (more) => { await h.stop(); await start(more); };
  t.after(async () => { await h.stop(); rmSync(dir, { recursive: true }); });
  await start();

  const send = async (path, init) => {
    const r = await fetch(h.base + path, init);
    const text = await r.text();
    return { status: r.status, cookie: r.headers.get('set-cookie')?.split(';')[0], ...(text ? JSON.parse(text) : {}) };
  };
  h.post = (path, body = {}, headers = {}) => send(path, { method: 'POST', headers: { 'content-type': 'application/json', 'x-hallmark': '1', ...headers }, body: JSON.stringify(body) });
  h.get = (path, headers = {}) => send(path, { headers });
  h.withCookie = async (cookie) => {
    const get = (path, headers = {}) => h.get(path, { cookie, ...headers });
    const { cookie: _, ...me } = await get('/api/session');
    return { get, post: (path, body, headers = {}) => h.post(path, body, { cookie, ...headers }), cookie, me, get home() { return `${h.base}/w/${me.workspace.id}`; } };
  };
  h.signIn = async (email = 'ada@example.com', name = 'Ada Operator') => {
    const { challenge, code } = await h.post('/api/session/code', { email });
    const { cookie } = await h.post('/api/session', { challenge, code });
    const me = await h.withCookie(cookie);
    if (name) await me.post('/api/account', { name, workspace: 'Test' });
    return me;
  };
  return h;
}
