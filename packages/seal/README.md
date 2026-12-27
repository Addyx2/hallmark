# @pascaal/seal

A seal is a signed mark left on a file an AI agent made. It names the agent, every
agent above it and the responsible person, and it is locked to the file's contents.
Draft, unpublished, not independently reviewed.

```js
import { sealFile, checkSeal } from '@pascaal/seal';

// `provenance` is the agent's signed chain, from @pascaal/gateway.
const sealed = sealFile({ bytes, name: 'report.pdf', key: agentPrivateKey, provenance, idpKeys });
const result = checkSeal({ bytes: received, name: 'report.pdf', idpKeys });
```

The seal sits inside PNG, JPEG, PDF, HTML, SVG and Markdown files. Other files, and
PDFs that already carry a digital signature, get a separate `.seal` file; pass its
contents to `checkSeal` as `seal`. Checking works offline and returns one of:

| Result | Meaning |
| --- | --- |
| `genuine` | The seal is real and the contents have not changed since. |
| `changed` | The seal is real, but the contents were changed afterwards. |
| `forged` | The seal does not trace back to a trusted identity provider. |
| `none` | No seal was found. This says nothing about who made the file. |

## Limits

- A seal can be removed, and it cannot stop anyone copying the file.
- It shows which agent signed the file, not that the contents are true or original.
- It contains the responsible person's ID, so anyone with the file can read it.
- Saving through an editor or image host usually counts as a change, or drops the seal.
- The sealing time is the signer's own claim, not an independent timestamp.
- It is not C2PA Content Credentials, so other tools will not recognise it.
