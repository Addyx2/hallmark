# Hallmark control preview

Two pages on one working system:

- **`vendor.html`**, for sites that receive agents. Freeroam shows who visits open
  places and never refuses. A barricade needs a responsible person, a permission and
  the root agent's approval. Orders and refunds always keep one.
- **`agents.html`**, for people who run agents. Trackline shows everywhere each agent
  has been, matched to the vendor's log. Agents are approved, sent and stopped here.

```bash
npm install && npm run start:control   # http://127.0.0.1:4330/
```

Requests are really signed and sent over HTTP. `@pascaal/freeroam` watches open
places; a signed `@pascaal/barricade` policy sends the rest to `@pascaal/gateway`. The
people, shop and identity provider are samples. There is no sign-in, private keys
are held in the server's memory, and everything is lost on restart. Do not expose
it to a network: anyone who can reach it can use both sides.
