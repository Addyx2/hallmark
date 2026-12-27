# @pascaal/gateway

Traces an agent's request to the human who authorized it, and produces evidence a
third party can check offline.

**Draft v1: not ratified, not independently reviewed, no production deployment.**

## Use

```js
import { Gateway, RevocationStore, AuditLog } from '@pascaal/gateway';

const gateway = new Gateway({
  tenant: 'acme',
  audience: 'https://api.acme.example/',
  idpKeys: [idpPublicJwk],
  policies: [policy],
  revocation: new RevocationStore([revocationPublicJwk]),
  audit: new AuditLog({ file: 'audit.jsonl', signingKey: auditPrivateJwk, tenant: 'acme' }),
});

gateway.applyRevocation(signedManifest);      // strict policies deny until this is fresh
gateway.registerAttestation(attestation);     // signed by the identity provider
gateway.registerRoot(rootPassport, rootPublicJwk);
gateway.registerSpawn({ parent: rootPassport, passport, authorization, key: childPublicJwk });

app.use('/api', gateway.middleware());        // req.hallmark.human.sub is the human
```

`issueAttestation`, `issueRootPassport`, `spawnPassport`, `approveRequest`, `provePossession` and
`signRevocation` create the signed inputs. Private keys are passed in, never stored.

## Check evidence offline

`gateway.exportProvenance(session)` returns a bundle. It contains the human's
subject id, so treat it as personal data.

```bash
hallmark-provenance verify bundle.json --idp-key idp.json --audit-key audit.json
hallmark-provenance audit audit.jsonl --checkpoint checkpoint.jws --audit-key audit.json
```

## Additions to the draft spec

- The parent signs a `hallmark+spawn-authorization` for the exact child passport.
- The root agent signs every request made by an agent below it
  (`hallmark+root-approval`, sent as `X-Hallmark-Root-Approval`). On by default;
  set `rootApproval: false` to turn it off.
- The registry stores the child's Seal, so an agent cannot re-sign its session with wider claims.
- Revoking an agent's session or key also stops its descendants.
- Proof of possession covers the method, path, passport and time. A client
  certificate thumbprint is accepted instead; the caller must obtain it from verified TLS.
- All seven budget fields are required, and root passports are slices of the attested budget.

## Limits

- Registries, replay cache and budgets live in one process and are lost on restart.
  Only the audit file persists. Do not run several instances behind a load balancer.
- `jti` equals the session id and is single-use, as in the draft spec, so each
  passport authorizes one request even when its budget allows more.
- Replacing the log with an older one that has its own valid checkpoint is only
  detectable if you store checkpoints elsewhere.
- Concurrency is limited when slices are allocated, not measured during requests.
