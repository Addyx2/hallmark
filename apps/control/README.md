# Hallmark control preview

Two interfaces on one working gateway:

- **Receive agents**, for vendors: see who is responsible for each visitor, block
  agents, choose what agents may do, and check evidence.
- **Run agents**, for operators: approve a root agent, add agents below it, approve
  their requests, and stop them.

```bash
npm install && npm run start:control   # http://127.0.0.1:4330/
```

Requests are really signed and sent over HTTP through `@pascaal/gateway`. The
people, shop and identity provider are samples. There is no sign-in, private keys
are held in the server's memory, and everything is lost on restart. Do not expose
it to a network: anyone who can reach it can use both sides.
