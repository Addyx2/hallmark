// Sign-in, the side menu and settings. The two sides live in agents.js and vendor.js.

import { $, dialog, esc, time, day, count, call, toast, head, button, useSession, download } from './shared.js';
import { icon, logo } from './icons.js';
import agents from './agents.js';
import vendor from './vendor.js';

const app = $('#app');
const api = $('meta[name="hallmark-api"]').content;
const brand = '<span class="brand"><span class="mark" aria-hidden="true">P</span><span class="wide">Pascaal<i aria-hidden="true">/</i><strong>Hallmark</strong></span></span>';
let me; // { account, workspace, ways, preview }
let stop = () => {}; // takes the current screen's listeners down

const settings = {
  source: '/api/account', sections: { settings: 'Settings' },
  views: {
    settings(d) {
      return `${head('Settings', 'Your account, and where you are signed in.')}
        <section class="card"><header><h2>Account</h2></header><form id="account" novalidate>
          <label class="field"><span>Your name</span><input name="name" maxlength="60" autocomplete="name" value="${esc(me.account.name)}"></label>
          <p class="small muted">Shown to you as the person responsible for your agents. Vendors and files carry your ID instead: <span class="mono">${esc(me.account.id)}</span></p>
          <label class="field"><span>Workspace name</span><input name="workspace" maxlength="60" autocomplete="off" value="${esc(me.workspace.name)}"></label>
          <dl class="facts stack"><dt>Email</dt><dd>${esc(me.account.email)}</dd></dl>
          <p class="error" role="alert"></p><div class="foot"><button class="btn main">Save</button></div></form></section>
        <section class="card"><header><h2>Where you are signed in</h2>${d.sessions.length > 1 ? button('Sign out everywhere else', 'others') : ''}</header>
          <ul class="list">${d.sessions.map((s) => `<li class="item"><div><p class="what">${esc(s.device)}</p><p class="small muted">Signed in ${day(s.createdAt)}, last used ${time(s.seenAt)}</p></div><div class="side">${s.current ? '<span class="tag good">This one</span>' : button('Sign out', 'end', `data-id="${s.id}" aria-label="Sign out ${esc(s.device)}"`)}</div></li>`).join('')}</ul></section>`;
    },
  },
  actions: ({ refresh }) => ({
    end: async ({ id }) => { await call(`/api/account/sessions/${id}/end`, {}); await refresh(); toast('Signed out there.'); },
    others: async () => { const { ended } = await call('/api/account/sessions/end-others', {}); await refresh(); toast(`Signed out of ${count(ended, 'other session')}.`); },
  }),
};

// ---- signing in ----

const NOTES = { '#sign-in-failed': 'That sign-in did not finish. Try again.', '#no-verified-email': 'That account has no verified email address, so it cannot be used here.' };

function signIn() {
  stop();
  document.title = 'Sign in to Hallmark';
  let sent; // { email, challenge, code? }
  const provider = (id, text) => (me.ways[id] ? `<a class="btn wide" href="${api}/auth/${id}">${logo[id]}Continue with ${text}</a>`
    : me.preview ? `<button type="button" class="btn wide" disabled title="Needs keys from ${text}">${logo[id]}Continue with ${text}</button>` : '');
  function draw(error = NOTES[location.hash] ?? '') {
    const providers = provider('google', 'Google') + provider('github', 'GitHub');
    app.innerHTML = `<div class="login"><main class="sign">
      ${brand}
      ${sent ? `<h1>Check your email</h1><p class="muted">Enter the six digits sent to ${esc(sent.email)}. They work for 10 minutes.</p>
        <form novalidate>${sent.code ? `<p class="note">No email was sent, because this preview has no email service yet. Your code is <strong class="mono">${esc(sent.code)}</strong></p>` : ''}
          <label class="field"><span>Code</span><input class="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" value="${esc(sent.code ?? '')}"></label>
          <p class="error" role="alert">${esc(error)}</p><button class="btn blue wide">Sign in</button>
          <button type="button" class="btn link" data-back>Use another email</button></form>`
    : `<h1>Know whose agent it is</h1><p class="muted">Sign in or create an account to get started.</p>
        ${providers ? `<div class="providers">${providers}</div>${me.preview && !(me.ways.google && me.ways.github) ? '<p class="small muted">Google and GitHub sign-in switch on once their keys are added.</p>' : ''}` : ''}
        ${providers && me.ways.email ? '<p class="or"><span>or</span></p>' : ''}
        <form novalidate>${me.ways.email ? `<label class="field"><span class="hide">Email address</span><input name="email" type="email" autocomplete="email" placeholder="Email address"></label>` : ''}
          <p class="error" role="alert">${esc(error)}</p>${me.ways.email ? `<button class="btn blue wide">${icon('mail')}Log in with email</button>` : ''}</form>`}
      ${me.preview ? '<p class="small muted foot-note">This is a preview. It does not prove email addresses, so do not keep anything private in it.</p>' : ''}
    </main>
    <aside class="picture" aria-label="An example of what Hallmark records"><div class="sample">
      <p class="small muted">Example</p><p class="what">Pay a supplier, £42.00</p>
      <ol class="path"><li>Ada Moore<span>Responsible person</span></li><li>Operations lead<span>Root agent, holds the Imprint</span></li><li>Payments agent<span>Sub-agent, signed the request</span></li><li>Admitted at the barricade<span>Every link checked</span></li></ol></div>
      <ul class="pills"><li>Imprints for agents</li><li>Seals for files</li></ul></aside></div>`;
    $('form', app).onsubmit = submit;
    $('[data-back]', app)?.addEventListener('click', () => { sent = undefined; draw(); });
    $('input', app)?.focus({ preventScroll: true });
  }
  async function submit(e) {
    e.preventDefault();
    const b = $('form .blue', app);
    const f = new FormData(e.target);
    b.disabled = true;
    try {
      if (!sent) {
        const email = f.get('email').trim();
        sent = { email, ...await call('/api/session/code', { email }) };
        if (location.hash) history.replaceState(null, '', location.pathname);
        return draw('');
      }
      const { token } = await call('/api/session', { challenge: sent.challenge, code: f.get('code').trim() });
      useSession({ token: token ?? '' });
      await begin();
    } catch (err) { $('.error', app).textContent = err.message; b.disabled = false; }
  }
  stop = () => {};
  draw();
}

/** Asked once, because the Imprint of every agent names this person. */
function welcome() {
  stop();
  document.title = 'Welcome to Hallmark';
  app.innerHTML = `<div class="login one"><main class="sign">${brand}<h1>Who answers for your agents?</h1><p class="muted">Every agent you connect carries an Imprint that points back to you.</p>
    <form novalidate><label class="field"><span>Your name</span><input name="name" maxlength="60" autocomplete="name"></label>
    <fieldset class="field"><legend>What brings you here?</legend>
      <label class="choice"><input type="radio" name="side" value="overview" checked><span><strong>${agents.name}</strong>${agents.about}</span></label>
      <label class="choice"><input type="radio" name="side" value="gate"><span><strong>${vendor.name}</strong>${vendor.about}</span></label></fieldset>
    <p class="small muted">You can switch between them at any time.</p>
    <p class="error" role="alert"></p><button class="btn blue wide">Continue</button></form></main></div>`;
  const form = $('form', app);
  form.onsubmit = async (e) => {
    e.preventDefault();
    const f = new FormData(form);
    try {
      me = await call('/api/account', { name: f.get('name'), workspace: me.workspace.name });
      history.replaceState(null, '', `#${f.get('side')}`);
      showConsole();
    } catch (err) { $('.error', form).textContent = err.message; }
  };
  $('input', form).focus({ preventScroll: true });
}

// ---- the console ----

function showConsole() {
  stop();
  const off = new AbortController();
  const on = (target, type, fn) => target.addEventListener(type, fn, { signal: off.signal });
  const areas = [agents, vendor];
  const state = new Map([...areas, settings].map((a) => [a, { data: undefined, drawn: '' }]));
  let side = agents; // which of the two the side menu shows; Settings keeps it

  app.innerHTML = `<a class="skip" href="#main-content" data-skip>Skip to content</a><div class="console">
    <header class="phone-bar"><button type="button" class="icon-btn" data-menu aria-label="Menu" aria-expanded="false" aria-controls="side">${icon('menu')}</button>${brand}</header>
    <aside id="side" class="side-menu"><div class="side-top">${brand}<button type="button" class="icon-btn" data-rail aria-label="Collapse the menu" title="Collapse the menu (Ctrl or ⌘ B)">${icon('rail')}</button></div>
      <details class="switch"><summary></summary><ul>${areas.map((a) => `<li><a href="#${Object.keys(a.sections)[0]}"><strong>${a.name}</strong><span>${a.about}</span></a></li>`).join('')}</ul></details>
      <nav id="nav" aria-label="Sections"></nav>
      <div class="side-foot"><a href="#settings" data-settings title="Settings">${icon('settings')}<span class="wide">Settings</span></a>
        <button type="button" data-out title="Sign out">${icon('out')}<span class="wide">Sign out<small>${esc(me.account.email)}</small></span></button></div></aside>
    <div class="shade" data-menu-close></div>
    <main id="main" tabindex="-1"></main></div>`;
  const root = $('.console', app);
  const main = $('#main');
  const nav = $('#nav');
  const chooser = $('.switch', app);

  const here = () => {
    const id = location.hash.slice(1);
    const area = [...areas, settings].find((a) => Object.hasOwn(a.sections, id));
    return area ? { area, id } : { area: agents, id: 'overview' };
  };
  function menu(open) {
    root.classList.toggle('open', open);
    $('[data-menu]', app).setAttribute('aria-expanded', open);
    if (open) $('a', nav)?.focus();
  }
  function draw() {
    const { area, id } = here();
    const s = state.get(area);
    if (area !== settings) side = area;
    const sideData = state.get(side).data;
    $('summary', chooser).innerHTML = `<span class="wide"><small>${esc(me.workspace.name)}</small>${side.name}</span>${icon('switch')}`;
    $('[data-settings]', app).toggleAttribute('data-on', area === settings);
    const navHtml = Object.entries(side.sections).map(([key, text]) => {
      const n = sideData && side.badge ? side.badge(key, sideData) : 0;
      return `<a href="#${key}" title="${text}" ${id === key ? 'aria-current="page"' : ''}>${icon(key === 'gate' ? 'overview' : key)}<span class="wide">${text}</span>${n ? `<b aria-label="${n} waiting">${n}</b>` : ''}</a>`;
    }).join('');
    const html = s.data ? area.views[id](s.data) : '<p class="muted">Loading…</p>';
    document.title = `${area.sections[id]} · Hallmark`;
    const now = `${id}\n${navHtml}\n${html}`;
    if (root.dataset.drawn === 'yes' && s.drawn === now && main.dataset.section === id) return;
    s.drawn = now;
    root.dataset.drawn = 'yes';
    // Redrawing must not steal focus from someone using a keyboard, or lose their place in a list.
    const el = document.activeElement;
    const inside = el && (main.contains(el) || nav.contains(el));
    const key = inside && (el.getAttribute('href') ? `#app [href="${CSS.escape(el.getAttribute('href'))}"]`
      : ['do', 'id'].filter((k) => el.dataset[k]).map((k) => `[data-${k}="${CSS.escape(el.dataset[k])}"]`).join(''));
    const scrolled = main.dataset.section === id ? [...main.querySelectorAll('[data-scroll]')].map((x) => x.scrollLeft) : [];
    main.dataset.section = id;
    nav.innerHTML = navHtml;
    main.innerHTML = html;
    main.querySelectorAll('[data-scroll]').forEach((x, i) => { x.scrollLeft = scrolled[i] ?? (x.dataset.scroll === 'start' ? 0 : x.scrollWidth); });
    if (key) document.querySelector(key)?.focus({ preventScroll: true });
    if (area === settings && s.data) $('#account', main).onsubmit = saveAccount;
  }
  async function refresh(area = here().area) {
    const s = state.get(area);
    try {
      s.data = await call(area.source);
      if (!off.signal.aborted) draw();
    } catch (e) {
      if (off.signal.aborted) return;
      if (!s.data) main.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; else toast(e.message);
    }
  }
  /** Ask what changed first: a busy workspace is a large download. */
  async function poll() {
    const { area } = here();
    const s = state.get(area);
    if (document.hidden || dialog.open || area === settings || !s.data) return;
    try { if ((await call('/api/version')).version !== s.data.version) await refresh(area); else draw(); } catch { /* the next click will say so */ }
  }
  async function saveAccount(e) {
    e.preventDefault();
    const f = new FormData(e.target);
    try { me = await call('/api/account', { name: f.get('name'), workspace: f.get('workspace') }); draw(); toast('Saved.'); } catch (err) { $('.error', e.target).textContent = err.message; }
  }

  const doing = new Map([...areas, settings].map((area) => [area, {
    close: () => dialog.close(), evidence: ({ id }) => download(id),
    ...area.actions({ data: () => state.get(area).data, draw, refresh: () => refresh(area) }),
  }]));
  on(document, 'click', async (e) => {
    if (e.target === dialog) return dialog.close();
    if (!e.target.closest('.switch') || e.target.closest('.switch a')) chooser.open = false;
    if (e.target.closest('[data-skip]')) { e.preventDefault(); return main.focus(); }
    if (e.target.closest('[data-menu]')) return menu(!root.classList.contains('open'));
    if (e.target.closest('[data-menu-close]')) return menu(false);
    if (e.target.closest('[data-rail]')) return rail();
    if (e.target.closest('[data-out]')) { try { await call('/api/account/sign-out', {}); } catch { /* already ended */ } return ended(); }
    const b = e.target.closest('[data-do]');
    const { area } = here();
    const act = b && doing.get(area)[b.dataset.do];
    if (!act) return;
    b.disabled = true;
    try { await act(b.dataset); } catch (err) { toast(err.message); await refresh(area); } finally { b.disabled = false; }
  });
  const rail = () => { const small = root.classList.toggle('rail'); const b = $('[data-rail]', app); b.setAttribute('aria-label', small ? 'Open the menu' : 'Collapse the menu'); };
  on(document, 'keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'b' && !e.target.closest?.('input, textarea')) { e.preventDefault(); rail(); }
    if (e.key === 'Escape' && !dialog.open) { chooser.open = false; if (root.classList.contains('open')) { menu(false); $('[data-menu]', app).focus(); } }
  });
  on(document, 'change', (e) => Promise.resolve(here().area.onChange?.(e, draw)).catch((err) => toast(err.message)));
  on(window, 'hashchange', () => { menu(false); draw(); refresh(); scrollTo(0, 0); });
  const timer = setInterval(poll, 5000);
  stop = () => { off.abort(); clearInterval(timer); if (dialog.open) dialog.close(); };
  draw();
  refresh();
}

function ended() {
  useSession({ token: '' });
  history.replaceState(null, '', location.pathname);
  begin();
}
async function begin() {
  try { me = await call('/api/session'); } catch (e) { stop(); app.innerHTML = `<p class="loading">${esc(e.message)}</p>`; return; }
  if (!me.account) signIn(); else if (!me.account.name) welcome(); else showConsole();
}
useSession({ ended });
begin();
