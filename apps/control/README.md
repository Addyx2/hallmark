# Hallmark control preview

Separate pages for the two sides, on one working system.

**`agents.html`**, for people who run agents of any kind:

| Page | Use |
| --- | --- |
| Agents | Connect a root agent over MCP or the API, and add, pause or remove agents. Its Imprint names the responsible person and covers every sub-agent. |
| Leash | Approvals and guardrails: what needs a person first, requests an hour, how many sub-agents. |
| Grants | What each agent may do. Limits only ever narrow on the way down. |
| Trackline | Everywhere an agent has been, matched to the vendor's log. |
| Seals | Mark files agents made, and check a file's seal. |

**`vendor.html`**, for services that receive agents:

| Page | Use |
| --- | --- |
| Freeroam | Open places. Nobody is refused, and visitors that sign their requests are named. |
| Barricades | Guarded places. A visitor needs a responsible person, permission and root approval. Payments and deletions always need a request signed by the agent itself. |
| Known agents | Who has visited, and blocking. |
| Proof | The log, evidence and seal checks, and dishonest-visitor tests. |

```bash
npm install && npm run start:control   # http://127.0.0.1:4330/
```

## Connect an agent

Choose **Connect an agent** to get a key, shown once. Send it as
`Authorization: Bearer hmk_...`.

- **MCP:** `/mcp`, Streamable HTTP, revision 2026-07-28 and earlier `initialize` clients.
- **API:** `GET /v1` lists the same tools; call one with `POST /v1/<tool>`.

A connected root agent can add sub-agents, send requests, answer its sub-agents'
requests, read its Trackline and seal files. It cannot change its Leash or answer a
request that waits for a person.

## Limits

- MCP connects an agent; it does not prove which model or company is behind it.
  Anyone holding the key can act as that agent. The key stands in for the OAuth
  sign-in MCP describes, which is not built.
- Sub-agents created outside Hallmark are invisible to it.
- People, places and the identity provider are samples. Place kinds are labels.
- There is no sign-in, agent private keys are held in the server's memory, and
  everything is lost on restart. Do not expose it to a network: anyone who can reach
  it can use both sides.
