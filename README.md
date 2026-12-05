# Witan

**Witan Protocol: the governed company brain.**

An open protocol, shipped as an MCP extension, and a self-hostable reference server, for one shared company brain that AI agents read and write under the company's own access rules.

> **Status: design phase.** The spec is a v0.1 draft, open for review and not stable. There is no server, quickstart, SDK or runnable test suite yet. Nothing here is ready for production.

## Why

Teams now use several AI tools at once: Claude, ChatGPT, Copilot and agents they build themselves. Each tool keeps its own memory, and none of them knows who in the company may see what. People repeat themselves, and any shared memory that ignores access rules becomes a leak.

Witan gives those tools one shared brain that you host, with one overriding rule: **no one ever sees an item, or any part of an item, they are not allowed to see.** Any access check that fails, errors or is uncertain denies.

Witan is not another memory store and not a search engine over your files. It holds only knowledge that people and agents write and approve.

## How it works

1. **Write.** A person asks their AI tool to remember something. The item is private to that person, who can use it at once.
2. **Approve.** A steward of the target team confirms it on a small approval page that no agent can drive. Agents can propose; they can never approve.
3. **Find.** Everyone in that team can now find the item from whichever AI tool they use, with its provenance: who wrote it, through which agent, who approved it, and which sources it cites.
4. **Everyone else finds nothing.** To someone outside the team, the item does not exist: no error that hints at it, no count that includes it, no title in someone else's citations.

Every request is checked for two principals: what the person may see, and what that agent has been granted. Results are filtered before anything reaches the model.

The design targets:

- **Stock MCP clients** such as Claude and ChatGPT, through a plain set of MCP tools over remote MCP with OAuth, with no client changes. This is a design goal; the demo against real clients is not built yet.
- **Custom agents** that negotiate the Witan extension for richer history and metadata.
- **Small businesses:** one `docker compose up`, built-in users and groups.
- **Enterprises:** sign-in with Entra ID through OIDC, scopes mapped to Entra groups, group membership checked live so removals take effect within about 15 minutes. Okta is in the spec but not tested in v0.1.

## What is in this repository

| Path | What it holds |
|---|---|
| [`spec/`](spec/README.md) | The v0.1 draft specification: item model, scopes, write and approval flow, the MCP tools, retrieval rules, provenance, erasure, and open issues. Start with [`spec/README.md`](spec/README.md). |
| [`spec/security/`](spec/security/) | The principal and permission model, threat model with known limits, leakage, poisoning and sign-in test cases, and in [`spec/security/crypto/`](spec/security/crypto/) the encryption, key management and operator access design. |
| [`schemas/`](schemas/README.md) | JSON Schema 2020-12 definitions for items, provenance, errors and every tool, with examples checked against them. |
| [`docs/scope.md`](docs/scope.md) | What v0.1 is and is not. |
| [`docs/licensing.md`](docs/licensing.md) | Which license covers which path. |
| [`docs/operators.md`](docs/operators.md) | Sign-in throttling, proxies, passkeys, recovery and restore, for operators. |

Known limits in v0.1, stated up front: timing and ranking side channels may hint at hidden items, and Witan does not detect prompt injection inside content. See [`spec/security/threat-model.md`](spec/security/threat-model.md).

## Built on existing standards

MCP 2026-07-28 and its authorization (OAuth 2.1), OpenID AuthZEN 1.0, OpenID Connect, W3C PROV and JSON Schema 2020-12, with SCIM 2.0, RFC 8693 token exchange and OpenTelemetry where the spec needs them. Witan adds only what no existing standard covers: the governed item model, approval outside the agent, retrieval that fails closed, and erasure rules.

## What comes next

The reference server, in TypeScript, built against the test cases section by section. A Python SDK follows the TypeScript one. Every leakage and poisoning test must pass before anything ships.

## Contributing

Feedback on the draft spec is the most useful contribution right now. Please open an issue before anything larger than a typo.

Every commit needs a Developer Certificate of Origin sign-off (`git commit -s`). There is no contributor license agreement. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

- The specification (including its prose, examples and conformance cases), schemas and code: [Apache License 2.0](LICENSE).
- Other documentation, such as this README and `docs/`: [Creative Commons Attribution 4.0](LICENSE-CC-BY-4.0).

The exact path map is in [`docs/licensing.md`](docs/licensing.md). The open-source parts will never be relicensed.

## The name

A witan was the council of wise people who advised Anglo-Saxon kings. Witan gives your AI tools counsel only from knowledge your company has approved.
