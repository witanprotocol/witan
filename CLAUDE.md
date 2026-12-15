# Witan

An open protocol, shipped as an MCP extension, plus a self-hostable reference server, for a governed company brain that AI agents read and write under layered access control (user, group, org, agent). Open source first; a hosted service with a free tier may follow.

## Status

Design phase. No code yet. Research, decisions and the board live in `.agent-work/` (git-ignored, never commit it). Start with `.agent-work/board.md`, `.agent-work/decisions.md` and the research synthesis `.agent-work/tickets/BP-1/coordinator.md`.

## Settled direction

- Name: Witan (spec: Witan Protocol, "the governed company brain"), formerly BrainProtocol. Identifiers use the domain `witanprotocol.dev` (extension id `dev.witanprotocol/witan`). The repo folder keeps its old name.
- Reference server and first SDK in TypeScript (Node); shipped as containers, cloud independent.
- Wedge: governed, cross-vendor access to shared company knowledge. Not another memory store. Storage and authorisation engines are pluggable.
- Audience: small businesses (single `docker compose`, built-in users and groups) and enterprises (Entra ID or Okta via OIDC and SCIM). One protocol for both.
- Build on existing standards: MCP 2026-07-28 and its auth, RFC 8693, AuthZEN 1.0, SCIM 2.0, W3C PROV, OKF, OpenTelemetry.
- Dependencies: always the latest stable release of every library, SDK, action and image, pinned exactly (actions by commit SHA); Dependabot keeps them current and CI fails on known vulnerabilities.
- Licensing: spec (including its prose), schemas, SDKs, reference server and conformance suite under Apache-2.0; other docs (README, docs/, brand copy) CC-BY-4.0. Copyright "The Witan Authors". DCO for contributions: outside contributors sign off every commit (DCO app, members: false, installed at the first outside PR); the owner certifies agent and maintainer work on the squash commit. Enterprise extras and the hosted service proprietary. Never relicense.

## Team

The standard agent team (see the `agent-workspace` skill) plus five project agents in `.claude/agents/`:
- **Ada** (`spec-author`): writes the spec and schemas.
- **Kai** (`authz-architect`): principal and permission model, threat model, conformance tests; reviews every spec section touching access, identity, provenance or erasure.
- **Cass** (`crypto-architect`): encryption at rest, key management, crypto-shredding for erasure, operator-access design for hosting; reviews sections touching storage, erasure or hosting.
- **Mira** (`brand-strategist`): positioning, naming, README and landing copy, quickstart and demo path, launch plan. Never publishes.
- **Otto** (`oss-compliance`): LICENSE, NOTICE, CONTRIBUTING, the DCO process and its checks, SPDX headers, dependency license compliance, the open-core boundary. Not a lawyer; flags what needs legal review.

## Writing rules

- Never use em dashes.
- Normative text uses RFC 2119 keywords and stable requirement IDs (for example `REQ-RET-003`). Test cases use `TC-<AREA>-NNN`.
- Never name customers or design partners in any file in the repo; say "design partner".
