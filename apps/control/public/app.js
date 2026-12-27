// Sign-in, the page around the work, and settings. One page is for vendors and one for
// agent users: what is on them lives in vendor.js and agents.js.

import { $, dialog, esc, time, day, count, call, toast, head, button, useSession, download, api, area as kind, pageOf } from './shared.js';
import { logo } from './icons.js';
import agents from './agents.js';
import vendor from './vendor.js';

const app = $('#app');
const work = kind === 'vendor' ? vendor : agents;
const brand = '<span class="brand"><span class="mark" aria-hidden="true"></span>Hallmark</span>';
document.body.className = kind;
let me; // { account, workspace, ways, preview }
let stop = () => {}; // takes the current screen's listeners down

const settings = {
  source: '/api/account', sections: { settings: 'Settings' },
  views: {
    settings(d) {
      return `${head('Settings', 'Your account, and where you are signed in.')}
        <section class="card"><header><h2>Account</h2></header><form id="account" novalidate>
          <label class="field"><span>Your name</span><input name="name" maxlength="60" autocomplete="name" value="${esc(me.account.name)}"></label>
          ${kind === 'vendor' ? '' : `<p class="small muted">Shown to you as the person responsible for your agents. Vendors and files carry your ID instead: <span class="mono">${esc(me.account.id)}</span></p>`}
          <label class="field"><span>${kind === 'vendor' ? 'Service name' : 'Workspace name'}</span><input name="workspace" maxlength="60" autocomplete="off" value="${esc(me.workspace.name)}"></label>
          <dl class="facts stack"><dt>Email</dt><dd>${esc(me.account.email)}</dd><dt>Account</dt><dd>${kind === 'vendor' ? 'Vendor' : 'Agent user'}</dd></dl>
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

const PAGE = {
  vendor: { title: 'Vendor sign-in', about: 'Decide which agents reach your service, and what they have to show first.', ask: 'What is your service called?', say: 'It names your workspace. You can change it in Settings.', other: ['agentuser', 'Do you run agents?', 'Agent user sign-in'] },
  agentuser: { title: 'Agent user sign-in', about: 'Connect your agents, set what they may do, and see where they have been.', ask: 'Who answers for your agents?', say: 'Every agent you connect carries an Imprint that points back to you.', other: ['vendor', 'Do agents come to you?', 'Vendor sign-in'] },
}[kind];
/** A barricade for vendors, a route for agent users. Decoration, so it is hidden from screen readers. */
const board = (y, id) => `<g><rect x="70" y="${y}" width="460" height="62" fill="#fff"/><g clip-path="url(#${id})">${Array.from({ length: 9 }, (_, i) => `<path d="M${40 + i * 62} ${y + 62}l62-62h31l-62 62z"/>`).join('')}</g><rect x="70" y="${y}" width="460" height="62" fill="none" stroke="#111110" stroke-width="5"/></g>`;
const SCENE = {
  vendor: `<svg viewBox="0 0 600 420" fill="#111110"><clipPath id="a"><path d="M70 90h460v62H70z"/></clipPath><clipPath id="b"><path d="M70 200h460v62H70z"/></clipPath>
    <path d="M128 60h20v300h-20zM452 60h20v300h-20zM84 356h108v16H84zM408 356h108v16H408z"/>${board(90, 'a')}${board(200, 'b')}<path d="M0 372h600v4H0z"/></svg>`,
  agentuser: `<svg viewBox="0 0 600 420" fill="none"><path d="M60 -20V96q0 34 34 34h214q34 0 34 34v52q0 34 34 34h72q34 0 34 34v156" stroke="#fff" stroke-width="7"/>
    <g fill="#0562ef" stroke="#fff" stroke-width="6"><circle cx="60" cy="52" r="13"/><circle cx="186" cy="130" r="13"/><circle cx="342" cy="190" r="13"/></g><path d="M467 315h30v30h-30z" fill="#fff"/>
    <g fill="#fff" font-size="21" font-family="Geist, sans-serif"><text x="90" y="59">Public pages</text><text x="186" y="102" text-anchor="middle">Documentation</text><text x="372" y="197">Search</text><text x="448" y="337" text-anchor="end">Customer records</text></g></svg>`,
}[kind];

function signIn() {
  stop();
  document.title = `${PAGE.title} · Hallmark`;
  let sent; // { email, challenge, code? }
  const provider = (id, text) => (me.ways[id] ? `<a class="btn wide" href="${api}/auth/${id}?as=${kind}">${logo[id]}Continue with ${text}</a>`
    : me.preview ? `<button type="button" class="btn wide" disabled title="Needs keys from ${text}">${logo[id]}Continue with ${text}</button>` : '');
  function draw(error = NOTES[location.hash] ?? '') {
    const providers = provider('google', 'Google') + provider('github', 'GitHub');
    app.innerHTML = `<div class="login"><header>${brand}</header><main class="sign">
      ${sent ? `<h1>Check your email</h1><p class="muted">Enter the six digits sent to ${esc(sent.email)}. They work for 10 minutes.</p>
        <form novalidate>${sent.code ? `<p class="note">No email was sent, because this preview has no email service yet. Your code is <strong class="mono">${esc(sent.code)}</strong></p>` : ''}
          <label class="field"><span>Code</span><input class="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" value="${esc(sent.code ?? '')}"></label>
          <p class="error" role="alert">${esc(error)}</p><button class="btn main wide">Sign in</button>
          <button type="button" class="btn link" data-back>Use another email</button></form>`
    : `<h1>${PAGE.title}</h1><p class="muted">${PAGE.about}</p>
        <form novalidate>${me.ways.email ? '<label class="field"><span>Email address</span><input name="email" type="email" autocomplete="email"></label>' : ''}
          <p class="error" role="alert">${esc(error)}</p>${me.ways.email ? '<button class="btn main wide">Email me a code</button>' : ''}</form>
        ${providers ? `<div class="providers">${providers}</div>${me.preview && !(me.ways.google && me.ways.github) ? '<p class="small muted">Google and GitHub sign-in switch on once their keys are added.</p>' : ''}` : ''}
        <p class="small muted">New here? The same steps make your account.</p>`}
      <p class="other">${PAGE.other[1]} <a href="${pageOf(PAGE.other[0])}">${PAGE.other[2]}</a></p>
      ${me.preview ? '<p class="small muted">This is a preview. It does not prove email addresses, so do not keep anything private in it.</p>' : ''}
    </main><div class="scene" aria-hidden="true">${SCENE}</div></div>`;
    $('form', app).onsubmit = submit;
    $('[data-back]', app)?.addEventListener('click', () => { sent = undefined; draw(); });
    $('input', app)?.focus({ preventScroll: true });
  }
  async function submit(e) {
    e.preventDefault();
    const b = $('form .main', app);
    const f = new FormData(e.target);
    b.disabled = true;
    try {
      if (!sent) {
        const email = f.get('email').trim();
        sent = { email, ...await call('/api/session/code', { email, kind }) };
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

/** Asked once: an Imprint has to name a person, and a vendor's workspace its service. */
function welcome() {
  stop();
  document.title = 'Welcome · Hallmark';
  const service = kind === 'vendor' ? '<label class="field"><span>Service name</span><input name="workspace" maxlength="60" autocomplete="organization"></label>' : '';
  app.innerHTML = `<div class="login"><header>${brand}</header><main class="sign"><h1>${PAGE.ask}</h1><p class="muted">${PAGE.say}</p>
    <form novalidate>${service}<label class="field"><span>Your name</span><input name="name" maxlength="60" autocomplete="name"></label>
    <p class="error" role="alert"></p><button class="btn main wide">Continue</button></form></main><div class="scene" aria-hidden="true">${SCENE}</div></div>`;
  const form = $('form', app);
  form.onsubmit = async (e) => {
    e.preventDefault();
    const f = new FormData(form);
    try {
      me = await call('/api/account', { name: f.get('name'), workspace: f.get('workspace') ?? me.workspace.name });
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
  const areas = [work, settings];
  const state = new Map(areas.map((a) => [a, { data: undefined, drawn: '' }]));

  app.innerHTML = `<a class="skip" href="#main-content" data-skip>Skip to content</a><div class="console">
    <header class="top">${brand}<span class="whose" id="whose"></span>
      <div class="me"><a href="#settings" data-settings>Settings</a><button type="button" data-out title="${esc(me.account.email)}">Sign out</button></div></header>
    <nav id="nav" aria-label="Sections"></nav>
    <main id="main" tabindex="-1"></main></div>`;
  const root = $('.console', app);
  const main = $('#main');
  const nav = $('#nav');

  const here = () => {
    const id = location.hash.slice(1);
    const area = areas.find((a) => Object.hasOwn(a.sections, id));
    return area ? { area, id } : { area: work, id: Object.keys(work.sections)[0] };
  };
  function draw() {
    const { area, id } = here();
    const s = state.get(area);
    const workData = state.get(work).data;
    $('#whose', app).textContent = me.workspace.name;
    $('[data-settings]', app).toggleAttribute('data-on', area === settings);
    const navHtml = Object.entries(work.sections).map(([key, text]) => {
      const n = workData && work.badge ? work.badge(key, workData) : 0;
      return `<a href="#${key}" ${id === key ? 'aria-current="page"' : ''}>${text}${n ? `<b aria-label="${n} waiting">${n}</b>` : ''}</a>`;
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
    const along = nav.scrollLeft;
    nav.innerHTML = navHtml;
    nav.scrollLeft = along;
    const tab = $('[aria-current]', nav);
    if (tab && nav.scrollWidth > nav.clientWidth) nav.scrollLeft = Math.min(Math.max(nav.scrollLeft, tab.offsetLeft + tab.offsetWidth - nav.clientWidth + 24), tab.offsetLeft - 24);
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

  const doing = new Map(areas.map((area) => [area, {
    close: () => dialog.close(), evidence: ({ id }) => download(id),
    ...area.actions({ data: () => state.get(area).data, draw, refresh: () => refresh(area) }),
  }]));
  on(document, 'click', async (e) => {
    if (e.target === dialog) return dialog.close();
    if (e.target.closest('[data-skip]')) { e.preventDefault(); return main.focus(); }
    if (e.target.closest('[data-out]')) { try { await call('/api/account/sign-out', {}); } catch { /* already ended */ } return ended(); }
    const b = e.target.closest('[data-do]');
    const { area } = here();
    const act = b && doing.get(area)[b.dataset.do];
    if (!act) return;
    b.disabled = true;
    try { await act(b.dataset); } catch (err) { toast(err.message); await refresh(area); } finally { b.disabled = false; }
  });
  on(document, 'change', (e) => Promise.resolve(here().area.onChange?.(e, draw)).catch((err) => toast(err.message)));
  on(window, 'hashchange', () => { draw(); refresh(); scrollTo(0, 0); });
  const timer = setInterval(poll, 5000);
  stop = () => { off.abort(); clearInterval(timer); if (dialog.open) dialog.close(); };
  draw();
  refresh();
  if (here().area === settings) refresh(work); // the tabs count what is waiting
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
