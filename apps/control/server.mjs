// Hallmark control: sign-in, one private workspace per account, and the pages.
//
//   node server.mjs --preview    codes appear on screen, for trying it out
//   node server.mjs              needs HALLMARK_URL and a real way to sign in
//
// It listens on localhost. Set HOST=0.0.0.0 in a container, with HTTPS in front.

import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DIRECTORY_PATH } from '@pascaal/webbotauth';
import { openStorage } from './storage.mjs';
import { createAccounts, resend, KINDS } from './accounts.mjs';
import { createWorkspace, Problem, need, json, fail, readBody, keyHash, bearer } from './workspace.mjs';

const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', svg: 'image/svg+xml' };
// Under /app/, because the pages share an address with the Hallmark site.
const FILES = ['app.js', 'agents.js', 'vendor.js', 'shared.js', 'usage.js', 'icons.js', 'styles.css', 'start.css', 'icon.svg'];
// A vendor and an agent user each reach their own side of the API and nothing of the other.
const SIDE = { vendor: '/api/vendor', agentuser: '/api/operator' };
const CSP = "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const VISITS = 600; // requests a minute to one workspace's service

export function createServer({ port = 4330, host = '127.0.0.1', dir, secret, preview = false, publicUrl, sendMail, providers, fetch: http_ } = {}) {
  if (!preview && !(publicUrl && (sendMail || providers?.google || providers?.github))) {
    throw new Error('Set HALLMARK_URL and a way to sign in (RESEND_API_KEY with HALLMARK_EMAIL_FROM, Google or GitHub), or start with --preview.');
  }
  const url = publicUrl && new URL(publicUrl);
  if (url && url.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname)) throw new Error('HALLMARK_URL must use https.');
  const secure = url?.protocol === 'https:';
  const storage = openStorage({ dir, secret, preview });
  const accounts = createAccounts({ ...storage, preview, sendMail, providers, publicUrl: url?.origin, fetch: http_ });
  const open = new Map();
  let base;

  const server = http.createServer((req, res) => { answer(req, res).catch((e) => fail(res, e)); });

  /** Workspaces open when first needed, and stay open. */
  function workspace(id) {
    if (!open.has(id)) {
      const owner = accounts.workspace(id);
      need(owner, 'Not found.', 404);
      // A vendor runs no agents. The sample ones that visit it belong to a made-up person.
      const person = owner.kind === 'vendor' ? { id: 'person_sample', name: 'Sample owner' } : { id: owner.id, name: owner.name || owner.email };
      try { open.set(id, { person, visits: { at: 0, n: 0 }, ...createWorkspace({ base: `${base}/w/${id}`, person, store: storage.workspaceStore(id) }) }); } catch (e) {
        process.stderr.write(`workspace ${id}: ${e.stack}\n`);
        throw new Problem(500, 'This workspace’s records were changed outside Hallmark, so it was not opened.');
      }
    }
    return open.get(id);
  }

  const cookie = (req, name) => (req.headers.cookie ?? '').split(/;\s*/).find((c) => c.startsWith(`${name}=`))?.slice(name.length + 1);
  const setCookie = (res, name, value, age) => res.appendHeader('Set-Cookie', `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${secure ? '; Secure' : ''}`);
  /** Only our own page may use a signed-in browser. */
  const originOk = (req) => req.headers.origin === undefined || preview || req.headers.origin === url.origin;
  const agentOriginOk = (req) => req.headers.origin === undefined || [base, base.replace('127.0.0.1', 'localhost'), url?.origin].includes(req.headers.origin);

  // An embedded preview may not get cookies, so there the page may hold the session itself.
  // Each type of account has its own cookie, so one browser can hold both.
  function signedIn(req) {
    const area = req.headers['x-hallmark-area'];
    const kinds = area === undefined ? KINDS : KINDS.filter((k) => k === area);
    const held = preview && req.headers['x-hallmark-session'];
    for (const kind of kinds) {
      const s = accounts.session(held || cookie(req, `hallmark_${kind}`));
      if (s?.account.kind === kind) return s;
    }
    return undefined;
  }
  const view = (s) => ({ preview, ways: accounts.ways, ...(s ? { account: { id: s.account.id, name: s.account.name, email: s.account.email, kind: s.account.kind }, workspace: s.account.workspace } : {}) });
  function welcome(res, token) {
    setCookie(res, `hallmark_${accounts.session(token).account.kind}`, token, 30 * 86400);
    return preview ? { token } : {};
  }

  async function api(req, res, path) {
    if (req.method === 'POST') {
      need(req.headers['x-hallmark'] === '1' && originOk(req), 'This page is not allowed to do that.', 403);
      if (path === '/api/session/code') return json(res, 200, await accounts.sendCode(await readBody(req)));
      if (path === '/api/session') return json(res, 200, welcome(res, accounts.signIn(await readBody(req), req.headers['user-agent'])));
    }
    const s = signedIn(req);
    if (path === '/api/session' && req.method === 'GET') return json(res, 200, view(s));
    need(s, 'Sign in to continue.', 401);
    if (path === '/api/account' && req.method === 'GET') return json(res, 200, { sessions: accounts.sessions(s) });
    if (req.method === 'POST' && path.startsWith('/api/account')) {
      const body = await readBody(req);
      if (path === '/api/account') {
        const account = accounts.rename(s, body);
        if (account.kind === 'agentuser') workspace(account.workspace.id).person.name = account.name;
        return json(res, 200, view({ account }));
      }
      if (path === '/api/account/sign-out') { accounts.signOut(s); setCookie(res, `hallmark_${s.account.kind}`, '', 0); return json(res, 200, { ok: true }); }
      if (path === '/api/account/sessions/end-others') return json(res, 200, { ended: accounts.endOthers(s) });
      const one = /^\/api\/account\/sessions\/(\w+)\/end$/.exec(path);
      if (one) { accounts.endSession(s, one[1]); return json(res, 200, { ok: true }); }
      return json(res, 404, { error: 'Not found.' });
    }
    const other = KINDS.find((k) => k !== s.account.kind);
    need(path !== SIDE[other] && !path.startsWith(`${SIDE[other]}/`), `That needs ${other === 'vendor' ? 'a vendor' : 'an agent user'} account.`, 403);
    return workspace(s.account.workspace.id).handle(req, res);
  }

  /** The browser comes back here from Google or GitHub. */
  async function provider(req, res, path) {
    const [, name, callback] = /^\/auth\/(google|github)(\/callback)?$/.exec(path) ?? [];
    need(name && req.method === 'GET' && url, 'Not found.', 404);
    const go = (to) => { res.statusCode = 302; res.setHeader('Location', to); res.setHeader('Cache-Control', 'no-store'); res.end(); };
    if (!callback) {
      const kind = new URL(req.url, 'http://x').searchParams.get('as');
      const { url: to, state } = accounts.begin(name, kind);
      setCookie(res, 'hallmark_state', `${state}.${kind}`, 600);
      return go(to);
    }
    const [mine, asked] = (cookie(req, 'hallmark_state') ?? '').split('.');
    const home = `/${KINDS.includes(asked) ? asked : 'agentuser'}`; // only where to go back to
    const q = new URL(req.url, 'http://x').searchParams;
    setCookie(res, 'hallmark_state', '', 0);
    try { welcome(res, await accounts.finish(name, { code: q.get('code'), state: q.get('state'), cookie: mine }, req.headers['user-agent'])); } catch (e) {
      if (!(e instanceof Problem)) throw e;
      return go(e.status === 403 ? `${home}#no-verified-email` : `${home}#sign-in-failed`);
    }
    return go(home);
  }

  async function answer(req, res) {
    const path = req.url.split('?')[0];
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (path.startsWith('/api/')) return api(req, res, path);
    if (path.startsWith('/auth/')) return provider(req, res, path);
    if (path === '/mcp' || path.startsWith('/v1/')) {
      // Refusing foreign web pages stops one from using a server on the same computer.
      if (!agentOriginOk(req)) return json(res, 403, { error: 'This origin is not allowed.' });
      const key = bearer(req);
      const id = key && storage.workspaceForKey(keyHash(key));
      if (!id) throw Object.assign(new Problem(401, 'This connection key is not valid.'), { challenge: true });
      return workspace(id).handle(req, res);
    }
    const visit = /^\/w\/(\w+)(\/.*)$/.exec(req.url);
    if (visit) {
      need(visit[2].startsWith('/service/') || visit[2] === DIRECTORY_PATH, 'Not found.', 404);
      const ws = workspace(visit[1]);
      const minute = Math.floor(Date.now() / 60000);
      if (ws.visits.at !== minute) ws.visits = { at: minute, n: 0 };
      need(++ws.visits.n <= VISITS, 'Too many visits. Try again in a minute.', 429);
      req.url = visit[2];
      return ws.handle(req, res);
    }
    if (path === '/healthz') return json(res, 200, { ok: true });
    const area = KINDS.find((k) => path === `/${k}` || path === `/${k}/`);
    const file = path === '/' ? 'start.html' : area ? 'index.html' : path.replace(/^\/app\//, '');
    need(['GET', 'HEAD'].includes(req.method) && (path === '/' || area || (path.startsWith('/app/') && FILES.includes(file))), 'Not found.', 404);
    let body = await readFile(new URL(`public/${file}`, import.meta.url));
    if (area) body = body.toString('utf8').replace('name="hallmark-area" content=""', `name="hallmark-area" content="${area}"`);
    res.setHeader('Content-Type', TYPES[file.split('.')[1]]);
    res.setHeader('Content-Security-Policy', CSP);
    res.setHeader('Cache-Control', 'no-cache');
    return res.end(body);
  }

  return {
    async start() {
      await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
      base = `http://127.0.0.1:${server.address().port}`;
      return server.address().port;
    },
    close: () => new Promise((r) => { server.close(() => { storage.close(); r(); }); server.closeAllConnections?.(); }),
    storage,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const preview = process.argv.includes('--preview');
  const pick = (name) => (env[`${name}_CLIENT_ID`] && env[`${name}_CLIENT_SECRET`] ? { id: env[`${name}_CLIENT_ID`], secret: env[`${name}_CLIENT_SECRET`] } : undefined);
  try {
    const port = await createServer({
      port: Number(env.PORT ?? 4330), host: env.HOST, preview, publicUrl: env.HALLMARK_URL, secret: env.HALLMARK_SECRET,
      dir: env.HALLMARK_DATA ?? fileURLToPath(new URL(preview ? 'data/preview' : 'data/live', import.meta.url)),
      sendMail: env.RESEND_API_KEY && env.HALLMARK_EMAIL_FROM ? resend({ key: env.RESEND_API_KEY, from: env.HALLMARK_EMAIL_FROM }) : undefined,
      providers: { google: pick('GOOGLE'), github: pick('GITHUB') },
    }).start();
    process.stdout.write(`Hallmark: http://127.0.0.1:${port}/\n${preview ? 'Preview mode: sign-in codes can appear on screen, so an email address proves nothing here.\n' : ''}`);
  } catch (e) { process.stderr.write(`${e.message}\n`); process.exitCode = 1; }
}
