# Witan Reference Server Milestone 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A small business runs `docker compose up` and gets a Witan brain that stock MCP clients can sign in to, with the conformance suite running in CI. This plan details slice 1 (skeleton); slices 2 to 6 are outlined and get their own detailed plans when they start.

**Architecture:** One pnpm workspace. `packages/server` is a single Node process serving the OAuth authorization server, the MCP endpoint (Streamable HTTP) and the server-rendered pages, backed by Postgres with pgvector. `packages/conformance` drives any server through an adapter interface; the test-only seam lives in a separate test image.

**Tech Stack:** Node (current Active LTS), TypeScript strict, pnpm workspaces, Fastify 5, `@modelcontextprotocol/sdk`, `jose` (tokens), `@node-rs/argon2` (passwords), `pg` with `node-pg-migrate`, Vitest, Testcontainers, Docker Compose, Caddy (automatic HTTPS), GitHub Actions. These are plan-level choices; a builder who hits a licence or fit problem raises it with Cora before swapping.

**Spec:** `docs/superpowers/specs/2026-11-28-reference-server-design.md`, implementing `spec/`, `spec/security/` and `schemas/`.

## Global Constraints

- Licence Apache-2.0; every source file starts with `// SPDX-License-Identifier: Apache-2.0` and `// Copyright 2026 The Witan Authors`.
- Every commit is signed off (`git commit -s`) with the committer's own identity. Agents never sign off for the user.
- Access tokens live at most 15 minutes (REQ-SEC-008). The one OAuth scope value is `witan` (REQ-SEC-058, REQ-TOOL-010).
- PKCE S256 required; redirect URIs matched exactly; dynamic client registration off by default (REQ-SEC-004, 005).
- Passwords hashed with Argon2id (REQ-SEC-017).
- "Not found" and "forbidden" return the same `not_found` error (REQ-AUTHZ-030).
- Fail closed: any check that errors or is uncertain denies.
- No em dashes in docs or comments. Never name the design partner.
- Test-seam code is compiled only when the build flag `WITAN_TEST_SEAM=1` is set at image build time; the release image must not contain it.

## Review Focus

1. **Expired, foreign or wrong-audience tokens** on any endpoint: 401 with a `WWW-Authenticate` challenge, never data. Pinned in Task 6.
2. **A CIMD URL pointing at a private, loopback or link-local address**, or redirecting to one: refused, no request made beyond the guard. Pinned in Task 5.
3. **A refresh token used twice**: the whole session family is revoked, including access tokens already issued. Pinned in Task 5.
4. **Postgres down at startup or mid-request**: health check fails and requests get 503, never a partial answer or a token. Pinned in Task 2 and Task 6.
5. **Release image built without the flag but with seam code reachable**: the CI image check fails the build. Pinned in Task 7.

---

## Slice 1: skeleton

### Task 1: Workspace, licence headers and CI

**Files:**
- Create: `package.json`, `pnpm-workspace.yaml`, `tsconfig.base.json`, `.editorconfig`, `.nvmrc`
- Create: `packages/server/package.json`, `packages/server/tsconfig.json`, `packages/server/src/index.ts`
- Create: `packages/conformance/package.json`, `packages/conformance/tsconfig.json`, `packages/conformance/src/index.ts`
- Create: `scripts/check-spdx.mjs`
- Create: `.github/workflows/ci.yml`
- Test: `scripts/check-spdx.test.mjs`

**Interfaces:**
- Produces: root scripts `pnpm build`, `pnpm test`, `pnpm lint`, `pnpm typecheck`, `pnpm check:spdx`; CI job names `build`, `test`, `spdx`.

- [ ] **Step 1:** Write `check-spdx.test.mjs`: a temp dir with one `.ts` file lacking the header makes `checkSpdx(dir)` return that path; a file with both header lines returns `[]`.
- [ ] **Step 2:** Run `node --test scripts/check-spdx.test.mjs`. Expected: FAIL, `checkSpdx` not defined.
- [ ] **Step 3:** Implement `export function checkSpdx(root: string): string[]` in `scripts/check-spdx.mjs`, scanning `packages/**/src/**/*.ts`; the CLI exits 1 and prints the paths when the list is not empty.
- [ ] **Step 4:** Run the test. Expected: PASS. Run `pnpm check:spdx`. Expected: exit 0.
- [ ] **Step 5:** Add `ci.yml`: on pull request and push to `main`, install with pnpm, run `typecheck`, `lint`, `test`, `check:spdx`. Push the branch; expected: all jobs green.
- [ ] **Step 6:** Commit (`-s`): "Add workspace, SPDX check and CI".

### Task 2: Config, Postgres, health check and compose stack

**Files:**
- Create: `packages/server/src/config.ts`, `packages/server/src/db/pool.ts`, `packages/server/src/http/app.ts`, `packages/server/src/http/health.ts`
- Create: `packages/server/migrations/0001_init.sql` (enables `vector` and `pgcrypto`)
- Create: `packages/server/Dockerfile`, `deploy/compose/compose.yaml`, `deploy/compose/Caddyfile`, `deploy/compose/.env.example`
- Test: `packages/server/test/health.test.ts`

**Interfaces:**
- Produces: `loadConfig(env: NodeJS.ProcessEnv): Config` with fields `publicBaseUrl: URL` (the issuer and MCP canonical URI base), `databaseUrl: string`, `port: number`, `accessTokenTtlSeconds: number` (default 900, rejected above 900); `createPool(cfg: Config): Pool`; `buildApp(deps: { cfg: Config; pool: Pool }): FastifyInstance`.
- Routes: `GET /healthz` returns `200 {"status":"ok"}` when the DB answers `select 1` within 2 s, else `503 {"status":"unavailable"}`.

- [ ] **Step 1:** Write `health.test.ts` with Testcontainers Postgres (`pgvector/pgvector` image): `healthz returns 200 when db is up`; `healthz returns 503 when db is stopped` (stop the container, then call); `loadConfig rejects accessTokenTtlSeconds 901`.
- [ ] **Step 2:** Run `pnpm --filter server test health`. Expected: FAIL.
- [ ] **Step 3:** Implement `loadConfig`, `createPool`, `buildApp` and `health.ts`; migrations run at startup with `node-pg-migrate`, and startup exits non-zero if they fail.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Write `compose.yaml`: services `db` (pgvector image, named volume), `witan` (built from the Dockerfile, depends on healthy `db`), `caddy` (ports 80 and 443, `Caddyfile` reverse-proxies `{$WITAN_HOSTNAME}` to `witan:3000` with automatic HTTPS), plus a `tunnel` service under the compose profile `tunnel` (Cloudflare Tunnel image, token from `.env`). Add a CI job `compose-smoke` that runs `docker compose up -d db witan` and curls `/healthz` until 200 within 60 s.
- [ ] **Step 6:** Run `docker compose -f deploy/compose/compose.yaml up -d db witan` locally and curl `http://localhost:3000/healthz`. Expected: `{"status":"ok"}`.
- [ ] **Step 7:** Commit (`-s`): "Add config, Postgres, health check and compose stack".

### Task 3: Built-in directory and first-run setup

**Files:**
- Create: `packages/server/migrations/0002_directory.sql` (tables `persons` with random `person_handle`, `users` with `username`, `password_hash`, `status`, `groups`, `group_members`)
- Create: `packages/server/src/directory/builtin.ts`, `packages/server/src/directory/types.ts`, `packages/server/src/cli/setup.ts`
- Test: `packages/server/test/directory.test.ts`, `packages/server/test/setup.test.ts`

**Interfaces:**
- Produces: `interface Directory { authenticate(username: string, password: string): Promise<PersonHandle | null>; facts(handle: PersonHandle): Promise<DirectoryFacts> }` where `DirectoryFacts = { status: "active" | "disabled"; groupIds: string[] }`. `class BuiltinDirectory implements Directory`. CLI `witan setup --admin <username>` reads the password from stdin, creates the first admin, and refuses if any user exists.
- The `Directory` interface is the plug point for Entra later (REQ-PRIN-021); nothing outside `directory/` reads directory tables.

- [ ] **Step 1:** Write tests: `authenticate returns handle for right password`; `authenticate returns null for wrong password and for unknown user with equal timing class` (both call Argon2 verify; assert the unknown-user path calls verify against a dummy hash); `facts reads live membership` (remove from group, call again, groupIds no longer contains it: REQ-SEC-014); `disabled user facts status disabled`; `setup refuses when a user exists`; `person_handle is not derived from username or email` (REQ-PRIN-003).
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement with `@node-rs/argon2` Argon2id defaults; `person_handle` is 128 random bits, base32.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit (`-s`): "Add built-in directory and first-run setup".

### Task 4: Sign-in page and sessions

**Files:**
- Create: `packages/server/src/web/signin.ts`, `packages/server/src/web/layout.ts`, `packages/server/src/auth/sessions.ts`, `packages/server/migrations/0003_sessions.sql`
- Test: `packages/server/test/signin.test.ts`

**Interfaces:**
- Consumes: `Directory` (Task 3).
- Produces: `createPageSession(handle: PersonHandle, opts: { secondFactorAt?: Date }): Promise<PageSession>`; `getPageSession(cookie: string): Promise<PageSession | null>`; `revokeSessionsFor(handle: PersonHandle): Promise<void>`. Cookie `__Host-witan_session`, `Secure`, `HttpOnly`, `SameSite=Lax`. Pages render without JavaScript.

- [ ] **Step 1:** Write tests: `GET /signin renders a form with a CSRF token`; `POST /signin with right password sets cookie and redirects to return_to only if same-origin`; `wrong password shows one generic error`; `disabled user cannot sign in`; `sign-out deletes the session and revokeSessionsFor is called` (TC-AUTH-023 groundwork).
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. Session records store `createdAt` and enforce the absolute session lifetime of 24 hours (decision #22, REQ-SEC-015).
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit (`-s`): "Add sign-in page and page sessions".

### Task 5: OAuth authorization server

**Files:**
- Create: `packages/server/src/oauth/metadata.ts`, `oauth/authorize.ts`, `oauth/token.ts`, `oauth/clients.ts`, `oauth/cimd.ts`, `oauth/ssrf-guard.ts`, `oauth/tokens.ts`, `oauth/refresh.ts`
- Create: `packages/server/migrations/0004_oauth.sql` (clients, authorization codes, refresh token families, signing keys)
- Test: `packages/server/test/oauth-metadata.test.ts`, `oauth-flow.test.ts`, `cimd.test.ts`, `refresh.test.ts`

**Interfaces:**
- Consumes: page sessions (Task 4), `Directory.facts` (Task 3).
- Produces: `issueAccessToken(ctx: { handle: PersonHandle; clientId: string; sessionId: string; orgId: string }): Promise<string>` (JWT ES256 via `jose`, `aud` = MCP canonical URI, `scope` = `witan`, `exp` at most 900 s); `verifyAccessToken(token: string): Promise<TokenContext>` that throws `InvalidToken` on any failure; `resolveClient(clientId: string): Promise<Client>` covering pre-registered clients and CIMD; `fetchClientMetadata(url: URL): Promise<ClientMetadata>` guarded by `assertPublicHttpsTarget(url: URL): Promise<void>`.
- Endpoints: `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource` (with `"scopes_supported": ["witan"]`), `/authorize`, `/token`, `/revoke`. No registration endpoint.

- [ ] **Step 1:** Write metadata tests: AS metadata lists `code_challenge_methods_supported: ["S256"]`, `client_id_metadata_document_supported: true`, no `registration_endpoint`; protected resource metadata lists exactly `["witan"]` (TC-AUTH-015, 017, 025).
- [ ] **Step 2:** Write flow tests with a pre-registered test client: missing PKCE rejected; `plain` rejected; redirect URI mismatch by one character rejected; full code flow returns an access token whose claims are `iss`, `aud`, `sub` = person handle (not username, TC-AUTH-019), `client_id`, `org`, `sid`, `scope` = `witan` whatever scope was requested, `exp - iat <= 900` (TC-AUTH-004, 025); a code is single use.
- [ ] **Step 3:** Write CIMD tests (TC-AUTH-014): `client_id` must equal the document URL; HTTPS only; targets resolving to `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10` refused, including after a redirect and via DNS rebinding (resolve once, connect to the resolved address); response size capped at 64 KiB and timeout 5 s; the human-facing client name shows the document host (TC-AUTH-016 groundwork).
- [ ] **Step 4:** Write refresh tests (TC-AUTH-012): refresh rotates; reusing an old refresh token revokes the family and the next MCP call with any access token from that family is denied; refresh re-reads `Directory.facts` and a disabled user gets no token (TC-AUTH-010).
- [ ] **Step 5:** Run all four files. Expected: FAIL.
- [ ] **Step 6:** Implement. Access-token revocation is checked against the session family on every MCP request (REQ-SEC-016).
- [ ] **Step 7:** Run. Expected: PASS.
- [ ] **Step 8:** Commit (`-s`): "Add OAuth authorization server with CIMD and refresh rotation".

### Task 6: MCP endpoint behind the token check

**Files:**
- Create: `packages/server/src/mcp/endpoint.ts`, `packages/server/src/mcp/auth.ts`
- Test: `packages/server/test/mcp-auth.test.ts`

**Interfaces:**
- Consumes: `verifyAccessToken` (Task 5).
- Produces: `mountMcp(app: FastifyInstance, deps): void` at `/mcp` using the SDK's Streamable HTTP transport; `requestContext(req): TokenContext` available to tool handlers in later slices. Slice 1 registers no tools; `tools/list` returns an empty list.

- [ ] **Step 1:** Write tests: no token gives 401 with `WWW-Authenticate: Bearer resource_metadata="<base>/.well-known/oauth-protected-resource", scope="witan"` (TC-AUTH-001); token from another issuer, another audience, or expired gives 401 and an identical body (TC-AUTH-002, 003); revoked session gives 401; DB down gives 503 and no body content from any item store; a valid token completes `initialize` and `tools/list` returns `[]`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit (`-s`): "Add MCP endpoint behind token verification".

### Task 7: Conformance package, test seam and image check

**Files:**
- Create: `packages/conformance/src/adapter.ts`, `src/fixture.ts`, `src/assertions.ts`, `src/run.ts`, `src/cases/auth.ts`
- Create: `packages/server/src/test-seam/index.ts` (compiled only with `WITAN_TEST_SEAM=1`)
- Modify: `packages/server/Dockerfile` (build arg `WITAN_TEST_SEAM`, default `0`)
- Create: `.github/workflows/conformance.yml`, `scripts/check-release-image.sh`
- Test: `packages/conformance/test/assertions.test.ts`

**Interfaces:**
- Produces: `interface ServerAdapter { baseUrl: URL; seedDirectory(f: DirectoryFixture): Promise<void>; signIn(user: string, client: TestClient): Promise<Tokens>; setClock(at: Date): Promise<void>; inspect(itemId: string): Promise<InspectResult> }`. Slice 1 implements `seedDirectory`, `signIn` and `setClock`; `inspect` throws `NotYetImplemented` until slice 2.
- `fixture.ts` encodes section 1 of `spec/security/conformance-cases.md` as data (users alice to gina, groups, the five agents with registration type and level). Items come in slice 2.
- Assertions `nxEq`, `canary`, `count`, `fresh` per section 2 of that file; slice 1 needs `nxEq`.
- Test clients are pre-registered in the test image; the CIMD guard stays on.

- [ ] **Step 1:** Write `assertions.test.ts`: `nxEq` treats two responses differing only in request ID and `Date` as equal, and differing in one header as unequal.
- [ ] **Step 2:** Run. Expected: FAIL. Implement `assertions.ts`. Run. Expected: PASS.
- [ ] **Step 3:** Write runnable cases in `cases/auth.ts` for TC-AUTH-001, 002, 003, 004, 006, 010, 012, 014, 015, 017, 018, 019, 021, 023, 024 and 025, each test named by its TC ID and citing its REQ IDs. This step is done by a builder other than the one who wrote Tasks 3 to 6, and Kai reviews the cases against the spec before Step 4.
- [ ] **Step 4:** Implement the test seam: `POST /__test/seed-directory` and `POST /__test/clock`, registered only when compiled with the flag; the seam refuses to start unless `WITAN_ENV=test`.
- [ ] **Step 5:** Write `check-release-image.sh`: build the image without the flag, then assert `/__test` routes return 404 and the string `__test` does not appear in the image's JS output. Wire it and the conformance run (test image plus Postgres, runner against it) into `conformance.yml`.
- [ ] **Step 6:** Run `pnpm --filter conformance run:local`. Expected: all listed TC-AUTH cases PASS. Run `scripts/check-release-image.sh`. Expected: exit 0.
- [ ] **Step 7:** Commit (`-s`): "Add conformance runner, auth cases and test seam".

**Slice 1 done when:** CI is green on `build`, `test`, `spdx`, `compose-smoke`, `conformance` and the release image check; Claude Code connects to a local brain over `http://localhost` through the OAuth flow and lists zero tools.

---

## Slices 2 to 6 (outline; each gets a detailed plan when it starts)

**Slice 2: the thin path.** Items, versions and scopes tables; encryption with the local key-file provider (per-version data keys, org and person keys, AAD binding); `brain_remember`, `brain_propose`, `brain_search`, `brain_get`; the two-principal AuthZEN-shaped check with deny on first deny; filtering before ranking with pgvector and the local embedding model; approval page with fresh second factor (passkey via WebAuthn, TOTP); passkey and TOTP enrolment. Fixture items PA, PB, F1, SA1, ORG1, PF seeded through the seam; `inspect` implemented. Gate: the TC-LEAK cases for these tools pass.

**Slice 3: grants and pending.** Agent registry with levels and grants, new-agent defaults, admin page for grants, `brain_list_scopes`, `brain_list_pending`, `brain_approve` and `brain_reject` returning links. TC-AUTH-013, 016, 020 and related TC-LEAK and TC-POIS cases.

**Slice 4: versions.** `brain_supersede`, `brain_withdraw`, provenance per W3C PROV, version numbering (REQ-ITEM-022, REQ-AUTHZ-031). Related cases.

**Slice 5: removal.** `brain_delete`, erasure and crypto-shredding, cascade to `withheld`, restore on the admin page, the source chain and removed-source walk (REQ-SEC-059, REQ-PROV-011); org key rotation and epochs; recovery-key sealing at setup (REQ-CRYPT-038); item-store and keyring backups with separate retention and erasure log replay (REQ-CRYPT-061, 062); key lifecycle log; read audit. Gate: TC-CRYPT-004, 005, 006, 011, 012.

**Slice 6: release.** All remaining applicable cases, the demo script (Claude Desktop through the public hostname, Claude Code as second client), confirming how each client reaches the brain, hardening, docs for both hosting routes.

---

## Separate ticket: landing page

**Goal:** witanprotocol.dev serves the landing page from Mira's copy, deployed through Firebase Hosting (project `witanprotocol`, Spark plan).

**Files:** `site/index.html` (from the published preview, minus the "private draft" banner and the `pending` tags, links to `https://github.com/witanprotocol/witan`), `site/favicon.svg` (the council-seat mark), `site/404.html`, `firebase.json` (public dir `site`, `cleanUrls`, security headers: `Strict-Transport-Security`, `Content-Security-Policy` allowing only self and Google Fonts, `X-Content-Type-Options`, `Referrer-Policy`), `.firebaserc`, `.github/workflows/site.yml` (preview channel per pull request, live deploy on merge to `main`, only when `site/**` changes).

- [ ] Build the page; it renders fully without JavaScript, works at 400 px wide, passes in light and dark.
- [ ] Ivy and Uma review (visual and copy against `docs/brand/landing.md`).
- [ ] The user runs `firebase login` once; Cora sets up the deploy service account and GitHub secret.
- [ ] First deploy to the default `witanprotocol.web.app`; then Cora gives the user the GoDaddy DNS records (TXT and A at `@`, remove the parking record) and connects `witanprotocol.dev`.
