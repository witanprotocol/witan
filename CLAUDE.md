# BrainProtocol

An open protocol, shipped as an MCP extension, plus a self-hostable reference server, for a governed company brain that AI agents read and write under layered access control (user, group, org, agent). Open source first; a hosted service with a free tier may follow.

## Status

Design phase. No code yet. Research, decisions and the board live in `.agent-work/` (git-ignored, never commit it). Start with `.agent-work/board.md`, `.agent-work/decisions.md` and the research synthesis `.agent-work/tickets/BP-1/coordinator.md`.

## Settled direction

- Wedge: governed, cross-vendor access to shared company knowledge. Not another memory store. Storage and authorisation engines are pluggable.
- Audience: small businesses (single `docker compose`, built-in users and groups) and enterprises (Entra ID or Okta via OIDC and SCIM). One protocol for both.
- Build on existing standards: MCP 2026-07-28 and its auth, RFC 8693, AuthZEN 1.0, SCIM 2.0, W3C PROV, OKF, OpenTelemetry.
- Licensing: spec, schemas, SDKs, reference server and conformance suite under Apache-2.0 (spec prose CC-BY-4.0), DCO for contributions. Enterprise extras and the hosted service proprietary. Never relicense.

## Team

The standard agent team (see the `agent-workspace` skill) plus four project agents in `.claude/agents/`:
- **Ada** (`spec-author`): writes the spec and schemas.
- **Kai** (`authz-architect`): principal and permission model, threat model, conformance tests; reviews every spec section touching access, identity, provenance or erasure.
- **Cass** (`crypto-architect`): encryption at rest, key management, crypto-shredding for erasure, operator-access design for hosting; reviews sections touching storage, erasure or hosting.
- **Mira** (`brand-strategist`): positioning, naming, README and landing copy, quickstart and demo path, launch plan. Never publishes.

## Writing rules

- Never use em dashes.
- Normative text uses RFC 2119 keywords and stable requirement IDs (for example `BP-RET-003`).
