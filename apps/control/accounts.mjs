// Who is signed in: emailed codes, Google and GitHub, and sessions.
//
// Codes and session tokens are stored only as hashes. An email address is
// trusted once its owner used a code sent to it, or a provider says it is verified.

import { createHash, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';
import { Problem, need } from './workspace.mjs';

const CODE = { seconds: 600, tries: 5, perEmail: 5, overall: 300, window: 900 };
/** A vendor receives agents. An agent user runs them. One email address may have one account of each. */
export const KINDS = ['vendor', 'agentuser'];
const kindOf = (v) => { need(KINDS.includes(v), 'Choose a vendor or agent user account.'); return v; };
const SESSION_SEC = 30 * 86400;
const now = () => Math.floor(Date.now() / 1000);
const hash = (v) => createHash('sha256').update(v).digest('base64url');
const token = () => randomBytes(32).toString('base64url');
const newId = (p) => `${p}_${randomUUID().replaceAll('-', '').slice(0, 16)}`;
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const cleanEmail = (v) => {
  const email = typeof v === 'string' ? v.trim().toLowerCase() : '';
  need(email.length <= 254 && /^[^\s@<>",;:]+@[^\s@<>",;:]+\.[^\s@<>",;:]+$/.test(email), 'Enter a valid email address.');
  return email;
};
const cleanName = (v, what) => {
  need(typeof v === 'string' && v.trim() && v.trim().length <= 60 && !/[\0-\x1f]/.test(v), `${what} must be 1 to 60 characters.`);
  return v.trim();
};
/** Enough to recognise a device in a list, and nothing that identifies it further. */
function deviceName(ua = '') {
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Unknown browser';
  const system = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  return system ? `${browser} on ${system}` : browser;
}

const PROVIDERS = {
  google: {
    authorize: 'https://accounts.google.com/o/oauth2/v2/auth', token: 'https://oauth2.googleapis.com/token', scope: 'openid email profile',
    async who(ask) {
      const u = await ask('https://openidconnect.googleapis.com/v1/userinfo');
      return { subject: u.sub, email: u.email_verified === true ? u.email : undefined, name: u.name };
    },
  },
  github: {
    authorize: 'https://github.com/login/oauth/authorize', token: 'https://github.com/login/oauth/access_token', scope: 'read:user user:email',
    async who(ask) {
      const [u, emails] = [await ask('https://api.github.com/user'), await ask('https://api.github.com/user/emails')];
      return { subject: u.id, email: Array.isArray(emails) ? emails.find((e) => e.primary && e.verified)?.email : undefined, name: u.name || u.login };
    },
  },
};

/** Sends sign-in codes through Resend. */
export const resend = ({ key, from }) => async ({ to, code }) => {
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST', signal: AbortSignal.timeout(10000), headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from, to: [to], subject: `${code} is your Hallmark code`, text: `Your Hallmark sign-in code is ${code}.\n\nIt works once, for 10 minutes. If you did not ask for it, ignore this email.` }),
  });
  if (!res.ok) throw new Error(`Resend answered ${res.status}`);
};

/**
 * `sendMail({to, code})` delivers a code. Without it, `preview` hands the code back
 * to whoever asked, which proves nothing about the address.
 */
export function createAccounts({ db, mac, preview, sendMail, providers = {}, publicUrl, fetch: http = fetch }) {
  const get = (sql, ...a) => db.prepare(sql).get(...a);
  const run = (sql, ...a) => db.prepare(sql).run(...a);
  const waiting = new Map(); // provider sign-ins on their way back, by hashed state

  const accountOf = (id) => ({ ...get('SELECT id, email, name, kind FROM accounts WHERE id = ?', id), workspace: get('SELECT id, name FROM workspaces WHERE account = ?', id) });

  function createAccount(email, kind, name = '') {
    const id = newId('person');
    run('INSERT INTO accounts VALUES (?, ?, ?, ?, ?)', id, email, name.replace(/[\0-\x1f]/g, '').trim().slice(0, 60), now(), kind);
    run('INSERT INTO workspaces VALUES (?, ?, ?, ?)', newId('ws'), id, kind === 'vendor' ? 'My service' : 'My agents', now());
    return id;
  }
  const byEmail = (email, kind) => get('SELECT id FROM accounts WHERE email = ? AND kind = ?', email, kind)?.id;

  function startSession(account, ua) {
    const secret = token();
    run('DELETE FROM sessions WHERE expires_at <= ?', now());
    run('INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)', newId('ses'), hash(secret), account, deviceName(ua), now(), now(), now() + SESSION_SEC);
    return secret;
  }

  async function sendCode({ email: given, kind }) {
    kindOf(kind);
    need(sendMail || preview, 'Email sign-in is not set up here.', 503);
    const email = cleanEmail(given);
    const since = now() - CODE.window;
    run('DELETE FROM codes WHERE created_at <= ?', since);
    need(get('SELECT count(*) n FROM codes WHERE email = ?', email).n < CODE.perEmail && get('SELECT count(*) n FROM codes').n < CODE.overall, 'Too many codes were asked for. Try again in 15 minutes.', 429);
    const id = newId('code');
    const code = String(randomInt(1_000_000)).padStart(6, '0');
    // Tied to this one sign-in, so a code cannot be used from somewhere else.
    run('INSERT INTO codes VALUES (?, ?, ?, 0, ?, ?, ?)', id, email, mac(`${id}|${code}`), now(), now() + CODE.seconds, kind);
    if (!sendMail) return { challenge: id, code };
    try { await sendMail({ to: email, code }); } catch (e) {
      process.stderr.write(`email: ${e.message}\n`);
      run('UPDATE codes SET expires_at = 0 WHERE id = ?', id);
      throw new Problem(502, 'The email could not be sent. Try again shortly.');
    }
    return { challenge: id };
  }

  const useCode = db.transaction((challenge, code) => {
    const c = typeof challenge === 'string' && get('SELECT * FROM codes WHERE id = ? AND expires_at > ? AND tries < ?', challenge, now(), CODE.tries);
    if (!c) return undefined;
    if (typeof code !== 'string' || !/^\d{6}$/.test(code) || !same(mac(`${challenge}|${code}`), c.hash)) { run('UPDATE codes SET tries = tries + 1 WHERE id = ?', challenge); return undefined; }
    run('UPDATE codes SET expires_at = 0 WHERE id = ?', challenge); // kept until the window ends, so limits still count it
    return byEmail(c.email, c.kind) ?? createAccount(c.email, c.kind);
  });
  function signIn({ challenge, code }, ua) {
    const account = useCode(challenge, code);
    need(account, 'That code is wrong or has expired. Ask for a new one if you need it.', 401);
    return startSession(account, ua);
  }

  // ---- Google and GitHub ----

  const back = (name) => `${publicUrl}/auth/${name}/callback`;
  function begin(name, kind) {
    kindOf(kind);
    const p = PROVIDERS[name];
    need(p && providers[name], 'That way to sign in is not set up here.', 404);
    const state = token();
    const verifier = token();
    for (const [k, w] of waiting) if (w.until <= now()) waiting.delete(k);
    need(waiting.size < 5000, 'Too many sign-ins at once. Try again shortly.', 429);
    waiting.set(hash(state), { name, kind, verifier, until: now() + 600 });
    const url = new URL(p.authorize);
    url.search = new URLSearchParams({
      client_id: providers[name].id, redirect_uri: back(name), response_type: 'code', scope: p.scope, state,
      code_challenge: hash(verifier), code_challenge_method: 'S256', ...(name === 'google' ? { prompt: 'select_account' } : {}),
    });
    return { url: url.href, state };
  }
  /** `cookie` is the state this browser was given, so a link from someone else cannot sign it in. */
  async function finish(name, { code, state, cookie }, ua) {
    const no = () => need(false, 'That sign-in did not finish. Try again.', 401);
    const w = state && cookie && same(state, cookie) && waiting.get(hash(state));
    if (!w || w.name !== name || w.until <= now() || !code) no();
    waiting.delete(hash(state));
    const p = PROVIDERS[name];
    const read = async (url, options) => {
      const res = await http(url, { ...options, signal: AbortSignal.timeout(10000) });
      if (!res.ok) throw new Error(`${name} answered ${res.status}`);
      return res.json();
    };
    let who;
    try {
      const t = await read(p.token, {
        method: 'POST', headers: { accept: 'application/json' },
        body: new URLSearchParams({ client_id: providers[name].id, client_secret: providers[name].secret, code, redirect_uri: back(name), grant_type: 'authorization_code', code_verifier: w.verifier }),
      });
      if (!t.access_token) throw new Error(`${name} gave no access token`);
      who = await p.who((url) => read(url, { headers: { authorization: `Bearer ${t.access_token}`, accept: 'application/json', 'user-agent': 'hallmark' } }));
    } catch (e) { process.stderr.write(`sign-in: ${e.message}\n`); no(); }
    if (!who.subject) no();
    need(who.email, 'That account has no verified email address, so it cannot be used to sign in.', 403);
    const email = cleanEmail(who.email);
    const account = db.transaction(() => {
      const known = get('SELECT account FROM identities JOIN accounts ON accounts.id = account WHERE provider = ? AND subject = ? AND kind = ?', name, String(who.subject), w.kind)?.account;
      if (known) return known;
      const id = byEmail(email, w.kind) ?? createAccount(email, w.kind, String(who.name ?? ''));
      run('INSERT INTO identities VALUES (?, ?, ?)', name, String(who.subject), id);
      return id;
    })();
    return startSession(account, ua);
  }

  // ---- sessions and settings ----

  function session(secret) {
    if (typeof secret !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(secret)) return undefined;
    const s = get('SELECT id, account, seen_at FROM sessions WHERE hash = ? AND expires_at > ?', hash(secret), now());
    if (!s) return undefined;
    if (now() - s.seen_at > 60) run('UPDATE sessions SET seen_at = ? WHERE id = ?', now(), s.id);
    return { id: s.id, account: accountOf(s.account) };
  }
  return {
    sendCode, signIn, begin, finish, session,
    ways: { email: !!(sendMail || preview), google: !!providers.google, github: !!providers.github },
    workspace: (id) => { const w = get('SELECT account FROM workspaces WHERE id = ?', id); return w && accountOf(w.account); },
    signOut: (s) => run('DELETE FROM sessions WHERE id = ?', s.id),
    sessions: (s) => db.prepare('SELECT id, device, created_at AS createdAt, seen_at AS seenAt FROM sessions WHERE account = ? AND expires_at > ? ORDER BY seen_at DESC').all(s.account.id, now()).map((x) => ({ ...x, current: x.id === s.id })),
    endSession: (s, id) => need(run('DELETE FROM sessions WHERE id = ? AND account = ?', id, s.account.id).changes, 'That session has already ended.', 404),
    endOthers: (s) => run('DELETE FROM sessions WHERE account = ? AND id <> ?', s.account.id, s.id).changes,
    rename(s, { name, workspace }) {
      const [person, place] = [cleanName(name, 'Your name'), cleanName(workspace, 'The workspace name')];
      db.transaction(() => {
        run('UPDATE accounts SET name = ? WHERE id = ?', person, s.account.id);
        run('UPDATE workspaces SET name = ? WHERE account = ?', place, s.account.id);
      })();
      return accountOf(s.account.id);
    },
  };
}
