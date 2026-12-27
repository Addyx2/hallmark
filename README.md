# Pascaal

**AI components for safety and adoption.**

Pascaal builds the pieces that let agents do real work without losing the human
who is responsible for it. Three products, one thesis: agents should be
**identifiable, employable, and defensible**.

- **Company:** [pascaal.com](https://pascaal.com)
- **Hallmark:** [hallmark.pascaal.com](https://hallmark.pascaal.com) — product and protocol home

| Product | What it is | Status |
| --- | --- | --- |
| **Hallmark** | Agent identity and accountability: short-lived passports, grants that name the action and budgets that cannot be shared. | Spec draft v1.0, open/executable, §21 open, not ratified, no production deployment |
| **Plots** | Autonomous work management: agents plan, execute and report real work, with the plan, spend and hand-offs legible to the owner. | In design |
| **Waterguard** | Agent security models: threat models, policy and containment for agents acting on real systems. | Research |

Every action carrying a valid Hallmark passport resolves to one responsible
human. Non-cooperating traffic stays unattributed; Hallmark is not a bot
detector. Passport keys are pinned locally, with no URL or remote discovery. Signed
requests from outside agents are checked against providers the vendor lists.

Hallmark is the foundation: Ed25519 with ES256 fallback, RFC 8785 JCS,
short-lived passes, disjoint budget slices. Plots and Waterguard are designed to
inherit the same lineage rather than invent a second identity system.

> Pascaal is the company; Hallmark is the product and protocol name. See
> [`PASCAAL_BRAND_NOTE.md`](PASCAAL_BRAND_NOTE.md) for the public naming decision
> and site status.

## Layout

| Path | What it is |
| --- | --- |
| [`spec/`](spec/) | Hallmark normative spec + executable reference implementation + conformance suite |
| [`spec/design/`](spec/design/) | Non-normative design notes (Seal v2, product family) |
| [`landing/`](landing/) | Site source, published at [hallmark.pascaal.com](https://hallmark.pascaal.com) |
| [`landing/llms.txt`](landing/llms.txt) / [`landing/llms-full.txt`](landing/llms-full.txt) | Agent-readable summaries for answer engines |
| [`landing/agent/`](landing/agent/) | Plain HTML agent view of the same facts |
| [`packages/hallmark-core/`](packages/hallmark-core/) | Workspace package for v1 primitives (`@pascaal/hallmark`, draft, unpublished) |
| [`packages/freeroam/`](packages/freeroam/) | Observe-only attribution middleware (`@pascaal/freeroam`) |
| [`packages/barricade/`](packages/barricade/) | Provider-side enforcement middleware (`@pascaal/barricade`) |
| [`packages/gateway/`](packages/gateway/) | Lineage gateway: provenance, signed revocation, audit log (`@pascaal/gateway`, draft, unpublished) |
| [`packages/webbotauth/`](packages/webbotauth/) | Signed web requests, following the Web Bot Auth draft (`@pascaal/webbotauth`, draft, unpublished) |
| [`packages/seal/`](packages/seal/) | Seals: signed marks on files agents made (`@pascaal/seal`, draft, unpublished) |
| [`examples/provider-demo/`](examples/provider-demo/) | Runnable Freeroam → Barricade demo with a local control-room dashboard |
| [`apps/control/`](apps/control/) | Working console with sign-in and saved data, for vendors (Freeroam, Barricades) and agent operators (Agents, Leash, Grants, Trackline, Seals, API keys), with MCP and API connections |
| [`apps/console/`](apps/console/) | A developer console with organizations, roles, projects, scoped keys, agents, grants, traffic, receipts, usage and agent-readable docs — UI preview with mocked data |
| [`docs/product-architecture.md`](docs/product-architecture.md) | Target architecture for the hosted Pascaal Console |
| [`docs/quickstart.md`](docs/quickstart.md) | Provider setup, framework snippets and verification scope |
| [`PRODUCT.md`](PRODUCT.md) | Buyer, wedge, MVP definition, non-goals and success metric |
| [`ROADMAP.md`](ROADMAP.md) | Phases from core package → provider wedge → managed service → leash |
| [`DEPLOY.md`](DEPLOY.md) | GitHub → Vercel → custom-domain publishing steps and local checks |
| [`CONFORMANCE.md`](CONFORMANCE.md) / [`SECURITY.md`](SECURITY.md) / [`CHANGELOG.md`](CHANGELOG.md) | Conformance levels, vulnerability reporting and version history |
| [`LICENSE`](LICENSE) | Apache-2.0, including a patent grant |
| [`PASCAAL_BRAND_NOTE.md`](PASCAAL_BRAND_NOTE.md) | Naming decision, product map and launch checklist |

## Verify Hallmark

```bash
cd spec
npm test        # 38 vectors + 4 properties + 4 enforcement points + spec/code crosscheck
npm run bench   # performance numbers behind spec §17
```

Full detail: [`spec/README.md`](spec/README.md).

## Build the product

The protocol is the foundation; the product is the path from spec to a provider
integration. [`PRODUCT.md`](PRODUCT.md) defines the buyer and the 15-minute MVP;
[`ROADMAP.md`](ROADMAP.md) tracks the artifacts still to build.

```bash
npm install               # at the repo root; links the workspace packages
npm run test:all
npm run start --workspace @pascaal/provider-demo
npm run start:control     # Hallmark control, in preview mode, at http://127.0.0.1:4330/
npm run start:console     # console UI preview at http://127.0.0.1:4320/
```

`npm run test:all` runs the workspace suites for packages, demo/dashboard, console UI, landing site and control interfaces; core smoke (6) runs separately via its workspace. The spec suite stays separate with 38 vectors.

`packages/hallmark-core/src/index.js` is a semantic copy of
`spec/test-vectors/hallmark-ref.mjs`; only the header changed. Full conformance
still runs from `spec/`. The npm packages are staged but not published until the
`@pascaal` scope is claimed.

The provider wedge is a **draft harness**, not L2 conformance: Freeroam observes
without denying; Barricade enforces only on a signed surface; the demo proves
the loop and exposes it in a local dashboard. See
[`docs/quickstart.md`](docs/quickstart.md) for the exact boundary.

The console in `apps/console/` is a **clickable product specification**, not a
hosted app. It previews signup/login, organizations and roles, projects and
scoped API keys, agents and grants, Freeroam traffic intelligence, Trackline
receipts, usage/billing and agent-readable docs. It uses mocked data: no real
auth, database, keys, billing or registry. Freeroam observes and flags anomalies
but never denies; enforcement belongs to Barricade on a signed responsible-action
surface. See [`docs/product-architecture.md`](docs/product-architecture.md).

## Publish the site

`landing/` is a static site deployed by Vercel from GitHub `main`, with the
Vercel project Root Directory set to `landing`. Live at
[hallmark.pascaal.com](https://hallmark.pascaal.com); the company site at
[pascaal.com](https://pascaal.com) is WordPress and lives outside this repo.
See [`DEPLOY.md`](DEPLOY.md) for setup, routine deploys and the agent/AEO
surfaces (`llms.txt`, `llms-full.txt`, `/agent/`, JSON-LD, OG card).

## Status

Hallmark: draft v1.0, open/executable, §21 open, not ratified, no production
deployment; core SDK 0.1.0 local/unpublished.
Plots: in design. Waterguard: research direction only.
