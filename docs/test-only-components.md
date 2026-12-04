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

## Components slice 2a adds

Rulings #125 and #130 put these in the test seam for slice 2a. Each follows REQ-SEC-068 items 1, 2, 4, 5 and 6, and the same entry point and guard as the components above. Every route they add is listed in `src/test-seam/routes.ts`, the seam's route table; `test/test-seam-routes.test.ts` fails when that table and the registered routes differ, and when any listed route answers a caller that is neither on loopback nor holding the credential (also with a forged `X-Forwarded-For`, `X-Real-IP` or `Forwarded` header: the guard reads the socket address only).

6. **Scope, steward, agent and grant seeding** (`src/test-seam/seed.ts`): `POST /__test/scopes` (a group or org scope with its group mappings, sealed name and stewards), `DELETE /__test/scopes/:id/groups/:group` (removes a mapping), `POST /__test/stewards`, `POST /__test/agents` (sets the `status` of an agent row that a real registration created; it never creates a row and never sets `level`) and `POST` and `DELETE /__test/agents/:client/grants`. A release server does these only on the admin page (REQ-AUTHZ-011). Unknown keys in a body are refused with 400, so a case cannot pass a level, a key or a ciphertext by accident.
7. **Item seeding** (`src/test-seam/seed.ts`): `POST /__test/items` creates an item in any status, including `published` with its approval, through the server's own sealing, projection, citation and source snapshot code (REQ-SEC-068 item 5). It accepts only status, scope, writer, approver, title, content, label, sources and timestamps; it never accepts plaintext rows, ciphertext or keys. The version events record `write` and `approve`; they have no channel column, so the approval page as channel is not recorded. A release server publishes only through the approval page (REQ-SEC-023).
8. **Fault injection** (`src/test-seam/faults.ts`): `POST /__test/faults` sets a fault on the decision point, the directory, the key provider, the embedder, the read log write or the projection, in the mode `error`, `timeout`, `http_500` or `respond` (with a body); `DELETE /__test/faults` clears them all. The decision point and the directory take `failFromCall` (the Nth call fails and every later one; for the decision point only Resource Search calls count, per request and subject), the decision point takes `appliesTo: "item_evaluations"`, and `{"setting": "resource_search_page_size", "value": n}` sets the page size of every Resource Search, so a case can make page 1 succeed and page 2 fail (TC-LEAK-062). The collaborators are wrapped by `createServer` options that only the test entry point passes (`wrapPdp`, `wrapDirectory`, `wrapEmbedder`, `wrapProvider`, `wrapHealth`); the read log and projection faults are a `before insert` trigger named `witan_seam_fault` on the store, which `DELETE` drops, so no release code carries a fault check (TC-LEAK-039, 060 to 062, 078).
9. **Inspection hook** (`src/test-seam/inspect.ts`): `GET /__test/inspect/:id`, read-only and content-free (REQ-SEC-068 item 6). For an item or version ID it reports the class M fields (including the org ID), which store holds a row, key or entry for it (each queried on its own), the source snapshot with version IDs, and the facts of the sealed header. It never returns a title, content, label, key material, wrapped bytes, display name, scope or group name, account name, address or query text.
10. **Observation window setting** (`src/test-seam/index.ts`): `POST /__test/read-log-window` with `{"seconds": n}` sets the window W in the item store, never below its floor of 60 seconds.
11. **Read log re-timing on a clock jump** (`src/test-seam/clock-jump.ts`, run by `POST /__test/clock`): a forward jump moves the read log entries by whole partitions, then purges expired ones, so the window can be crossed without a row update that would leave the old tuple behind (REQ-CRYPT-118 item 3, TC-CRYPT-017). A forward jump also runs the key refreshes that fall due.
12. **Test-build notice** (`createServer` option `notice`, passed only by `src/test-seam/main.ts`): the sign-in page shows a line saying this is a test build, and the release image's page shows none (REQ-SEC-068 item 2). The admin page shows it when that page exists (slice 3).

## Components slice 2b adds

13. **Step faults** (`src/test-seam/faults.ts`): `POST /__test/faults` with `{"target": "transition_step", "step", "mode"}` arms a fault at a named point of the server: `step` is `after_new_wrap`, `after_state_commit`, `before_old_wrap_removal` (a version transition), `sweep_after_read` (the stale wrap sweep) or `after_factor_verified` (inside a verified factor check). `mode` is `error` (throws once), `exit` (ends the process once) or `hold` (waits at the step). Each fires once. `POST /__test/faults/release` with `{"step"}` lets a held call go on and answers 204, or 409 when nothing is held at that step. `DELETE /__test/faults` also drops these and lets held calls go on. The hooks are options of `createServer` that only the test entry point passes; release code has no fault check.
14. **Sweep pass** (`POST /__test/sweep`): runs one pass of the stale wrap sweep with its three guards (REQ-CRYPT-032 item 4), the same function the server runs hourly. 204 whatever it found.
15. **Declared limits** (`src/test-seam/limits.ts`): `GET /__test/limits` returns numbers only: `N` (1), `M` (the per-source failure limit), `L` (the account failure cap), `firstWaitSeconds`, `secondWaitSeconds` (after failure N + 1), `thirdWaitSeconds`, `longestWaitSeconds`, `pendingTotpSeconds`, `recoverySessionSeconds`, `freshnessSeconds`, `challengeSeconds` and `productionLongestWaitSeconds`. The second and third wait are left out when the schedule has no such entry. A `factor` object (`N`, `L`, the waits) is added when the factor counter's cap is lower than the password counter's (`WITAN_TEST_FACTOR_MAX_FAILURES`, default 4; the factor counter runs on the same wait schedule). The test entry point runs short waits (`WITAN_TEST_WAITS_SECONDS`, `WITAN_TEST_MAX_FAILURES`, `WITAN_TEST_FACTOR_MAX_FAILURES`, `WITAN_TEST_SOURCE_LIMIT`; defaults 2,4,6,8 / 6 / 5); the release build has no setting for them.
16. **Account enabling** (`src/test-seam/index.ts`): `POST /__test/users/:username/enable` sets a disabled account back to active; the counterpart of the `disable` route. It touches no factor, credential or recovery code, and no seam route may.
17. **Wrap age and wrap counts** (`src/test-seam/tamper.ts`, `src/test-seam/inspect.ts`): `POST /__test/tamper` with `{"store": "keyring", "versionId", "wrapAgeSeconds": n}` makes every wrap of the version's data key look n seconds old (the sweep's grace is measured on the keyring database clock). `GET /__test/inspect/:id` adds `stores.wraps` (wraps of the version's data key) and `stores.old_wraps` (those that do not match the version's committed state); counts only.

Process control for the conformance adapter (`logs`, `restart`, the physical and logical dumps, an empty or foreign keyring) is not a seam route. It is done by the adapter and `scripts/conformance-restart.sh` with `docker` and `psql`, from outside the server.

## Names the release image must not contain

TC-AUTH-034 (a) searches the release image (outside `node_modules`) for every name below and fails on any match:

- `/__test` (the prefix of every seam route)
- `test-seam` (the seam's source and output directory)
- `WITAN_TEST_` (the prefix of every test-build setting, including `WITAN_TEST_HARNESS_HOST`, `WITAN_TEST_HARNESS_CA` and `WITAN_TEST_HOOK_TOKEN`)
- `sign-hook`, `harness-cimd`, `x-witan-test-hook`, `test_key_log`
- the static part of every path in the seam's route table (`src/test-seam/routes.ts`), read by the script itself, so a route added to the seam is forbidden in the image from the moment it is listed, and the table test fails if it is not listed;
- the seam's fault and setting names (`witan_seam_fault`, `resource_search_page_size`, `item_evaluations`, `failFromCall`, `appliesTo`, `read_log_write`, `injected fault`, `transition_step`, `wrapAgeSeconds`, `nothing_held`, `old_wraps`), each one only while no non-seam source uses it.

The release image's `package.json` carries no `scripts`, because the build script names the test build's switch.

The test-mode setting `WITAN_ENV=test` does not start with `WITAN_TEST_`, so this search does not catch it. TC-AUTH-034 (b) covers it: it starts the release image with the test build's settings (`WITAN_ENV=test`, `WITAN_TEST_SEAM`, the harness host and CA, the hook credential) and probes every route of the table, with and without the credential, expecting 404, and checks that the sign-in page shows no test-build notice. It does this once for each configuration source the server has: the environment, then the same settings as command-line flags. The server has no configuration file and no admin option that could enable the seam, and the setup CLI runs and exits, so neither has anything to probe; a new source needs a new run in the script.

## What is not yet met

- The test-build notice is on the sign-in page. The admin page does not exist yet (slice 3) and shows the same notice when it does.
- REQ-SEC-068 item 4 (the signing hook's uses appear in the key lifecycle log, REQ-CRYPT-072) is met on the server side: the hook writes `signing_hook_use` entries to `key_log` and `/__test/key-log` reads them (ruling #132; the test-only table `test_key_log` is gone). The conformance case `REQ-SEC-068 key lifecycle log` is still declared with `notBuilt` and listed in `expected-failures.txt` until the conformance branch replaces it with the real case and removes the line (decision #106).
