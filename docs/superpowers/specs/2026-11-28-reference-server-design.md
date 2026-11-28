# Witan reference server: milestone 1 design

Status: draft for approval, 2026-11-28.

## 1. Intent

The reference server is the first working implementation of the Witan Protocol v0.1 spec (`spec/`, `spec/security/`, `schemas/`). It exists to prove the spec with running code and to give people something to try. The spec and the server move in lockstep: where the code shows the spec is wrong or unclear, the spec changes through the normal review (Ada, Kai, Cass), never silently in code.

Milestone 1 is the small-business path: one organisation runs Witan on one machine with `docker compose up`, with built-in users and groups, and uses it from stock MCP clients.

## 2. Goals for milestone 1

1. `docker compose up` starts a working brain: the Witan server, Postgres with pgvector, and a local embedding model. No item text leaves the machine.
2. The 11 `brain_` tools over remote MCP (MCP 2026-07-28, Streamable HTTP), with the server's own OAuth authorization server (client ID metadata documents and pre-registration, dynamic client registration off, one fixed scope `witan`).
3. Built-in users and groups, with a first-run setup that creates the first admin.
4. The two-principal access check (user AND agent, AuthZEN-shaped, two evaluations, deny on first deny), with filtering before ranking and one `not_found` error for "not found" and "forbidden".
5. The approval page and a small admin page, server-rendered, outside any agent. Approval needs a fresh second factor within 10 minutes: a passkey (WebAuthn) or an authenticator app code (TOTP). Both are supported.
6. Encryption at rest as `spec/security/crypto/` defines it, with the local key-file provider.
7. Provenance, supersede, withdraw, delete, erasure with cascade to `withheld`, restore, and the source chain walk (REQ-SEC-059).
8. The conformance suite as its own package, running every TC-LEAK and TC-POIS case (and the TC-AUTH and TC-CRYPT cases that apply to this path) in CI. Passing all leakage and poisoning cases is the release gate.
9. The demo: Ben writes from Claude Desktop, Ana approves on the page, Dev finds it from a second MCP client, Chloe finds nothing.

## 3. Non-goals for milestone 1

Entra ID and Microsoft Graph checks, Okta, SCIM, token exchange, Vault, Azure Key Vault and other key providers, hosted or multi-tenant deployments, Purview labels, retention policies, SDKs beyond what the conformance suite needs, a separate frontend app. These follow on the same code; the interfaces for identity and key providers are shaped so they plug in without rework.

## 4. Anti-goals (override everything)

- No leakage. Any check that fails, errors or is uncertain denies. A failing leakage test blocks release, whatever else works.
- No path by which an agent can approve, promote or forge provenance.
- No item text sent to any service the admin did not configure.

## 5. Constraints

- TypeScript on Node (current Active LTS), built on the official MCP TypeScript SDK. Containers, cloud independent.
- Apache-2.0, SPDX headers, DCO sign-off on every commit. Dependencies must be licence-compatible (Otto checks).
- Normative behaviour comes from the spec's REQ IDs; tests reference TC IDs. No em dashes in docs.
- Never name the design partner in the repo.

## 6. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | **Thin working path first, then widen section by section; conformance suite as its own package from day one** | Proves the access check, filtering and out-of-agent approval early and gives a demo early. Costs some rework as later sections reshape early code. |
| B | Layer by layer: storage and crypto, then access engine, then tools, then pages | Cleaner layers, but nothing works end to end for weeks and the leakage tests run only at the end. |
| C | Conformance runner and fixtures first, server after | Closest to "the spec is the product", but the runner's assumptions go unchecked until a server exists. |

Chosen by the user on 2026-11-28 ("A").

## 7. Decided by the user

- Small-business path first (decision #53).
- Stewards approve with a passkey or an authenticator app code; both are built (decision #54).
- Approach A, with the conformance suite as a separate package.

## 8. Calls made by Cora (correct any of these)

- **Repository layout:** one repo, a pnpm workspace with `packages/server` and `packages/conformance`; `deploy/compose/` for the compose file. Spec and schemas stay where they are; the server validates tool input and output against `schemas/`.
- **Storage:** Postgres with pgvector, row-level security as a second line of defence behind the access check (scope ruling 9).
- **Web pages:** server-rendered from the same process, no client framework; works without JavaScript except the WebAuthn call.
- **Built-in sign-in:** users sign in with a password, and may add a passkey or TOTP; stewards and admins must enrol at least one second factor before they can approve.
- **Slices, in order:**
  1. Skeleton: compose stack, health check, OAuth server with built-in users, MCP endpoint, conformance runner wired into CI with the fixture loader.
  2. The thin path: `brain_remember` (private write), `brain_propose`, approval page with second factor, `brain_search` and `brain_get` with the two-principal check and filtering before ranking, encryption with the key file. Leakage cases for these tools pass.
  3. Agent grants, `brain_list_scopes`, `brain_list_pending`, approve and reject links.
  4. Supersede, withdraw, versions and provenance.
  5. Delete, erasure, cascade to withheld, restore, the source chain walk.
  6. Remaining TC cases, the demo script, hardening.
- **Release gate for milestone 1:** the spec's gate as written: every TC-LEAK and TC-POIS case plus TC-CRYPT-004, 005, 006, 011 and 012. So milestone 1 includes encryption in full for the local key-file provider: per-version data keys, org and person keys, rotation and epochs, sealing the org key to an offline recovery key at first-run setup (REQ-CRYPT-038), item-store and keyring backups with separate retention (30 days default) and erasure log replay (REQ-CRYPT-061, 062), the key lifecycle log, the read audit, and denying reads when the key provider is unreachable. A backup job is part of the compose stack. Vault and other providers stay out.
- **How the conformance runner drives the server:** every case that can go through real paths does (OAuth sign-in, the approval page with TOTP driven by the runner). What cannot (seeding the shared fixture with published items and provenance, controlling the clock, making the key provider unreachable, reading raw store, keyring, projection and backup dumps) goes through a test seam that exists only in a separate test image built with an explicit build flag. A CI check proves the release image contains no seam. Kai reviews the seam before it merges. For milestone 1 the runner targets our server only, but talks to it through one adapter interface so another implementation can plug in later. Test OAuth clients are pre-registered in the test image, so the CIMD fetch keeps refusing private and loopback targets.
- **Who writes the runnable tests:** for each slice, a builder other than the server builder turns Kai's TC cases into runnable tests in `packages/conformance` first; Kai reviews them against his cases; then the server builder makes them pass. Kai's role stays design and review.
- **When a slice finds a spec defect:** the builder reports it to Cora, who routes it to Ada, Kai or Cass. If the safe reading denies more, the slice carries on behind that reading, marked provisional in code and in the ticket. If the fix could widen access, the slice stops on that point until the spec is settled.
- **Process:** each slice is one ticket for a builder (Bo) in its own worktree and Herdr terminal; Kai's test cases for the slice are written into `packages/conformance` before the code; every slice gets Remy, Rex and Vera, and Sol for anything touching auth, crypto or migrations.

## 9. How MCP clients reach the brain (decided by the user: option C)

Claude Desktop, claude.ai and ChatGPT reach remote MCP servers from their vendors' clouds, not from the user's machine (to be confirmed in slice 1; Claude Code can reach localhost). The brain therefore needs a public HTTPS hostname, which also fixes the OAuth issuer and token audience, the WebAuthn relying-party ID and the approval link URLs.

- **Default, for real use:** the compose stack includes a reverse proxy with automatic HTTPS certificates (ACME). The business points a subdomain at a small server it controls. Setup asks for that hostname once.
- **Documented "just try it" route:** an optional tunnel service in the compose file (for example Cloudflare Tunnel), so the stack runs on a laptop with a public HTTPS name. Docs state plainly that the tunnel provider carries the traffic.
- **Local only:** with neither, the brain still works for clients on the same machine (Claude Code, the MCP Inspector), which is enough for development and the conformance suite.
- The demo uses Claude Desktop through the public hostname, and Claude Code as the second client. The server fetches client metadata documents over the internet; "no item text leaves the machine" still holds.

## 10. Left to the builder

The local embedding model and how it runs in compose (it must run offline and fit a small server), the web framework, the migration tool, the test runner, logging and OpenTelemetry wiring, and internal module boundaries, as long as identity and key providers stay behind interfaces.
