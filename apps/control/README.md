# Hallmark control

Two kinds of account, each with its own sign-in, page and look. One email address can have
one of each. They are separate accounts, and neither can use the other's part of the API.

**Vendor**, at `/vendor`, for services that agents visit:

| Page | Use |
| --- | --- |
| Overview | Every place, whether it is open, barricaded or closed, and the latest visits. |
| Freeroam | Open places. Nobody is refused, and visitors that sign their requests are named. Shows visits by place and time of day, visits a day, the busiest agent users, and how many agents went on to a barricade, over 7 or 30 days. |
| Barricades | Guarded places. A visitor needs a responsible person, permission and root approval. Payments and deletions always need a request signed by the agent itself. |
| Agent security | A square for each agent, grouped by agent user and coloured by security level. Block one agent, or everyone an agent user sends. |
| Proof | The log, evidence and seal checks, and dishonest-visitor tests. |

**Agent user**, at `/agentuser`, for people who run agents of any kind:

| Page | Use |
| --- | --- |
| Overview | First steps, what is waiting, and where each agent has been. |
| Agents | Connect a root agent over MCP or the API, and add, pause or remove agents. Its Imprint names the responsible person and covers every sub-agent. |
| Leash | Approvals and guardrails: what needs a person first, requests an hour, how many sub-agents. |
| Grants | What each agent may do. Limits only ever narrow on the way down. |
| Trackline | Everywhere an agent has been, matched to the vendor's log. |
| Seals | Mark files agents made, and check a file's seal. |
| API keys | One key for each root agent: create, replace, revoke, and see when it was last used. |

```bash
npm install && npm run start:control   # http://127.0.0.1:4330/
```

That starts a **preview**. Without an email service, sign-in codes appear on screen, so an
email address proves nothing: do not keep anything private in it.

## Security levels

A level is a rule applied to the vendor's own records from the last 30 days, not a score or a
prediction. The rules are in [security.mjs](security.mjs).

| Level | Meaning |
| --- | --- |
| High risk | Its pass, approval or signature failed a check, or it tried a barricade with no proof. |
| Check | A real agent refused for asking beyond its permission or limit, or one that visited many places in a minute. Also visitors that show nothing. |
| Basic | Only roamed, or is signed for by an outside provider. |
| Good | Passed a barricade with a full pass. |
| Strong | Passed a barricade that also needs a signed request. |
| Stopped | Blocked, paused or removed. |

A bad pass sent from outside is never held against the agent it names, because anyone could
put another agent's name on it. Agents blocked by a vendor can still roam.

## Run it for real

`node apps/control/server.mjs` (Node 20 or later) refuses to start without `HALLMARK_URL`
and at least one way to sign in.

| Setting | Use |
| --- | --- |
| `HALLMARK_URL` | The public `https://` address. |
| `RESEND_API_KEY`, `HALLMARK_EMAIL_FROM` | Sends the six-digit codes. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Google sign-in. Return address `/auth/google/callback`. |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub sign-in. Return address `/auth/github/callback`. |
| `HALLMARK_SECRET` | Encrypts stored private keys. If unset, a `master.key` file is made in the data folder. |
| `HALLMARK_DATA` | Where data is kept. Default `apps/control/data/live`. |
| `PORT`, `HOST` | Default 4330 on `127.0.0.1`. Use `HOST=0.0.0.0` on a hosted server. |

`/healthz` answers when the server is up. [DEPLOY.md](../../DEPLOY.md) covers `hallmark.pascaal.com`.

Back up the data folder and the secret together: one is useless without the other.

## Connect an agent

Choose **Connect an agent** to get a key, shown once. Send it as
`Authorization: Bearer hmk_...`.

- **MCP:** `/mcp`, Streamable HTTP, revision 2026-07-28 and earlier `initialize` clients.
- **API:** `GET /v1/me`, `GET` and `POST /v1/agents`, `POST /v1/requests`, `GET /v1/trackline`
  and others. They do the same things as the MCP tools.

A connected root agent can add sub-agents, send requests, answer its sub-agents'
requests, read its Trackline and seal files. It cannot change its Leash or answer a
request that waits for a person.

## What is stored

One SQLite file. Agent and workspace private keys are encrypted; connection keys, sessions
and codes are kept only as hashes. The log can only be added to, and is checked for edits
and missing entries each time a workspace opens. A request cut off by a restart is marked
interrupted and still counts as spent, because the vendor may have received it.

Freeroam's analytics use hourly counts, kept for 90 days. They leave out the vendor's own tests.
The list of outside visitors keeps the latest 200, but the counts include them all.

## Limits

- Not independently security reviewed. Draft v1, not ratified.
- MCP connects an agent; it does not prove which model or company is behind it.
  Anyone holding the key can act as that agent. The key stands in for the OAuth
  sign-in MCP describes, which is not built.
- The server can use agent private keys. Whoever runs it has to be trusted.
- Google and GitHub sign-in have been tested only against stand-ins.
- An agent user's agents cannot visit another account's vendor yet. They visit a sample
  service, and a vendor sees sample agents and outside visitors.
- One person per workspace. No team members or account deletion yet. One process only.
- Sub-agents created outside Hallmark are invisible to it.
- Places and the identity provider are samples. Place kinds are labels.
