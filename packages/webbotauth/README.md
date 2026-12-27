# @pascaal/webbotauth

Lets an agent sign each web request, and a vendor check who signed it. It follows the
Web Bot Auth [Internet-Draft](https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01),
which builds on HTTP Message Signatures. Ed25519 only, no outside dependencies.
Draft, unpublished, not independently reviewed.

| Export | Use |
| --- | --- |
| `signRequest` | Signature headers for one request, optionally covering its body. |
| `verifyRequest` | Checks those headers, given a way to look up the signer's keys. |
| `createDirectory` | Fetches and caches the keys of the providers you list. |
| `contentDigest` | The body digest a signature should cover. |
| `DIRECTORY_PATH` | Where a signer publishes its keys. |

Failures throw `SignatureProblem` with a `code`.

## Limits

- A valid signature shows who signed, not what they may do or what they intend. Use a
  Hallmark pass for permission.
- Keys are fetched only from providers you list, never from an address a visitor names.
- The specification is still a draft and may change.
