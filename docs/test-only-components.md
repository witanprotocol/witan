# Test-only components

<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->

REQ-SEC-068 makes every part of the test seam a test-only component: the signing hook, the SSRF exemption and trust anchor for the harness host, and every route that seeds or changes state, injects faults or inspects stores. They exist so the conformance suite can test behaviour a normal server must refuse, or set up and observe state a release server offers no way to set up or observe. They are compiled and switched on only in the test image, and the release image holds none of them. TC-AUTH-034 (`scripts/check-release-image.sh`) checks that on the real release image.

REQ-SEC-068 also sets three rules for every component reached over the network:

- It lives under the path prefix `/__test/`, so one name search of the release image covers components not yet listed here. Release code never names that prefix, not even in a guard that refuses it: a `startsWith('/__test')` check in the release router fails TC-AUTH-034 (a).
- It accepts requests only on a loopback interface or only with a per-run credential the harness holds. `docker compose` publishes ports on every interface by default, and the test image is also how people run the cross-user demo, so an unguarded route would let anyone on the same network seed items or inject faults.
- The test image refuses to start without its explicit test-mode setting, and shows on the admin page and on the sign-in page that it is a test build.

## How the test image is built and started

| | Test image | Release image |
|---|---|---|
| Build | `docker build --build-arg WITAN_TEST_SEAM=1 -f packages/server/Dockerfile .` (`pnpm --filter server build` with `WITAN_TEST_SEAM=1` also compiles `tsconfig.seam.json`) | the same command without the argument |
| Entry point | `node dist/test-seam/main.js` | `node dist/index.js` |
| Source | `packages/server/src/test-seam/` (compiled to `dist/test-seam/`) | not compiled, not copied; the output directory is cleaned before a release build |

`scripts/conformance-run.sh` builds and starts the test image, generates the per-run credentials below and removes them when it exits.

## Components in the test image today

1. **Signing hook** (`src/test-seam/sign-hook.ts`, route under `/__test/`). Signs a header and claims chosen by the caller with the brain's current signing key, so TC-AUTH-002 can mint tokens the server would never issue.
   - Enabled by: the test entry point, with `WITAN_TEST_HOOK_TOKEN` set. Without the token only loopback callers are accepted; with it, a caller must send it in the `x-witan-test-hook` header.
   - The hook calls the server's `Signer` in process; it never reads key material from SQL. Every use, allowed or refused, is one `signing_hook_use` entry in the key lifecycle log (`key_log` in the keyring database; key ID, time, `trigger` = `sign`, a fixed outcome code in `reason`, never the caller's address or the claims). `/__test/key-log` returns that log read-only and content-free (id, time, event, key ID, trigger, reason, count) behind the same guard. The seam writes and reads through its own owner connection to the keyring, since the app role cannot select from `key_log`. The release image has neither route nor connection.
   - Absent from the release image because the module is not compiled into it, the route prefix `/__test` does not exist there, and TC-AUTH-034 fails if any of these names appear in the image: `sign-hook`, `x-witan-test-hook`, `test_key_log`, `WITAN_TEST_HOOK`.
2. **SSRF exemption for the harness host** (`src/test-seam/harness-cimd.ts`). The CIMD fetch guard (REQ-SEC-005) exempts exactly one host name, matched as the client sent it and never by resolved address. Every other check (https only, size and time limits, no redirects) still applies.
   - Enabled by: the test entry point, with `WITAN_TEST_HARNESS_HOST` and `WITAN_TEST_HARNESS_CA` both set (one without the other enables nothing).
   - Absent from the release image because `bootstrap.ts` accepts the CIMD dependencies only from the entry point that passes them, and the release entry point passes none. TC-AUTH-034 starts the release image with the harness variables set and checks that a `client_id` on the harness host is refused without a request reaching it.
3. **Harness trust anchor** (same file). One certificate authority, generated per run by `scripts/harness-ca.sh`, trusted for the CIMD fetch to the harness host only. It is never added to the system trust roots, and no other connection (identity provider, key provider, webhook) trusts it (TC-AUTH-036).
   - Enabled by: `WITAN_TEST_HARNESS_CA` (PEM) in the test image.
   - Absent from the release image for the same reason as the exemption, and TC-AUTH-034 fails if the name `WITAN_TEST_HARNESS` appears in the image.

4. **Directory and clock routes** (`src/test-seam/index.ts`, routes under `/__test/`): `seed-directory` (replaces the built-in directory with the fixture accounts and flat groups), `users` (create, delete, disable, revoke sessions), `groups/:group/members` (add, remove) and `clock` (moves the server clock). They change state a release server changes only through sign-in, the setup CLI or the admin page.
   - Enabled by: the test entry point, with `WITAN_ENV=test`; the seam refuses to start otherwise.
   - Absent from the release image because the module is not compiled into it and the route prefix `/__test` does not exist there.
5. **Tamper route** (`src/test-seam/tamper.ts`, `POST /__test/tamper`). Changes stored rows the way a database writer (CA4) could, so TC-CRYPT-006 and 007 can show that the server's read path refuses what it should: item columns (`scopeId`, `status`, `writerHandle`, `targetScopeId`), a swap of two versions' sealed bodies or data key IDs, and the keyring's wrap columns (`wrapKind`, `scopeId`, `writerHandle`, `status`, `targetScopeId`, `layout`).
   - Answers 204 only when exactly one row changed and every named field maps to a stored column; otherwise 400 naming the field (`unchanged` when the values were already there).
   - The item update lifts the table's cross-column CHECK constraints for that one update and puts them back `NOT VALID` in the same transaction; single-column domains stay. The keyring update runs on the seam's own owner connection to the keyring database; the keyring store has no method for it.
   - Behind the same guard as every `/__test/` route (loopback or the per-run credential, checked for the whole prefix).
   - Absent from the release image because the module is not compiled into it; the release image check expects 404 for it.

## Components slice 2a adds (planned)

Rulings #125 and #130 put these in the test seam for slice 2a. Each follows REQ-SEC-068 items 1, 2, 4, 5 and 6, and the same entry point and guard as the components above. This list is updated with their real module and route names when they are built.

5. **Scope, steward, agent and grant seeding**: creates group scopes with their group mappings and stewards, removes a mapping, and sets an agent's status and grants. A release server does these only on the admin page (REQ-AUTHZ-011).
6. **Item seeding**: creates items in any status, including `published` with an `approve` event, through the same write path as `brain_remember` (REQ-SEC-068 item 5). A release server publishes only through the approval page (REQ-SEC-023).
7. **Fault injection**: makes the decision point, the directory, the key provider, the stores or the read log fail or answer wrongly (TC-LEAK-039, 060 to 062, 078).
8. **Inspection hook**: read-only and content-free (REQ-SEC-068 item 6); reports, per item or version ID, status, source snapshot and which stores hold a row, key or entry for it.
9. **Observation window setting**: sets the window W to a short test value.

## Names the release image must not contain

TC-AUTH-034 (a) searches the release image (outside `node_modules`) for every name below and fails on any match:

- `/__test` (the prefix of every seam route)
- `test-seam` (the seam's source and output directory)
- `WITAN_TEST_` (the prefix of every test-build setting, including `WITAN_TEST_HARNESS_HOST`, `WITAN_TEST_HARNESS_CA` and `WITAN_TEST_HOOK_TOKEN`)
- `sign-hook`, `harness-cimd`, `x-witan-test-hook`, `test_key_log`
- the module, route and table name of every component added later; each is added here when it is built.

The test-mode setting `WITAN_ENV=test` does not start with `WITAN_TEST_`, so this search does not catch it. TC-AUTH-034 (b) covers it: it starts the release image with that setting and checks that no seam route answers.

## What is not yet met

- `scripts/check-release-image.sh` searches for a narrower pattern (`WITAN_TEST_(HARNESS|HOOK)`, `test_key_log`, `x-witan-test-hook`, `harness-cimd`, `sign-hook`) and tries only the signing hook among the routes. Widening it to the list above, and probing every seam route, is part of the slice 2a build.
- REQ-SEC-068 now requires the loopback-or-credential guard on every network-reachable component, not only on the signing hook, and the test-build notice on the sign-in page as well as the admin page. Whether the directory and clock routes (component 4) and the pages meet this today is to be checked, and any gap closed, in the slice 2a build.
- REQ-SEC-068 item 4 (the signing hook's uses appear in the key lifecycle log, REQ-CRYPT-072) is met on the server side: the hook writes `signing_hook_use` entries to `key_log` and `/__test/key-log` reads them (ruling #132; the test-only table `test_key_log` is gone). The conformance case `REQ-SEC-068 key lifecycle log` is still declared with `notBuilt` and listed in `expected-failures.txt` until the conformance branch replaces it with the real case and removes the line (decision #106).
