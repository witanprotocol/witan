# Test-only components

<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->

REQ-SEC-068 names three test-only components. They exist so the conformance suite can test behaviour a normal server must refuse. They are compiled and switched on only in the test image, and the release image holds none of them. TC-AUTH-034 (`scripts/check-release-image.sh`) checks that on the real release image.

## How the test image is built and started

| | Test image | Release image |
|---|---|---|
| Build | `docker build --build-arg WITAN_TEST_SEAM=1 -f packages/server/Dockerfile .` (`pnpm --filter server build` with `WITAN_TEST_SEAM=1` also compiles `tsconfig.seam.json`) | the same command without the argument |
| Entry point | `node dist/test-seam/main.js` | `node dist/index.js` |
| Source | `packages/server/src/test-seam/` (compiled to `dist/test-seam/`) | not compiled, not copied; the output directory is cleaned before a release build |

`scripts/conformance-run.sh` builds and starts the test image, generates the per-run credentials below and removes them when it exits.

## The three components

1. **Signing hook** (`src/test-seam/sign-hook.ts`, route under `/__test/`). Signs a header and claims chosen by the caller with the brain's current signing key, so TC-AUTH-002 can mint tokens the server would never issue.
   - Enabled by: the test entry point, with `WITAN_TEST_HOOK_TOKEN` set. Without the token only loopback callers are accepted; with it, a caller must send it in the `x-witan-test-hook` header.
   - Every use, allowed or refused, is written to the table `test_key_log`, readable at `/__test/key-log` by the same guard. The release image has neither route nor table.
   - Absent from the release image because the module is not compiled into it, the route prefix `/__test` does not exist there, and TC-AUTH-034 fails if any of these names appear in the image: `sign-hook`, `x-witan-test-hook`, `test_key_log`, `WITAN_TEST_HOOK`.
2. **SSRF exemption for the harness host** (`src/test-seam/harness-cimd.ts`). The CIMD fetch guard (REQ-SEC-005) exempts exactly one host name, matched as the client sent it and never by resolved address. Every other check (https only, size and time limits, no redirects) still applies.
   - Enabled by: the test entry point, with `WITAN_TEST_HARNESS_HOST` and `WITAN_TEST_HARNESS_CA` both set (one without the other enables nothing).
   - Absent from the release image because `bootstrap.ts` accepts the CIMD dependencies only from the entry point that passes them, and the release entry point passes none. TC-AUTH-034 starts the release image with the harness variables set and checks that a `client_id` on the harness host is refused without a request reaching it.
3. **Harness trust anchor** (same file). One certificate authority, generated per run by `scripts/harness-ca.sh`, trusted for the CIMD fetch to the harness host only. It is never added to the system trust roots, and no other connection (identity provider, key provider, webhook) trusts it (TC-AUTH-036).
   - Enabled by: `WITAN_TEST_HARNESS_CA` (PEM) in the test image.
   - Absent from the release image for the same reason as the exemption, and TC-AUTH-034 fails if the name `WITAN_TEST_HARNESS` appears in the image.

## What is not yet met

REQ-SEC-068 item 4 requires the signing hook's uses to appear in the key lifecycle log (REQ-CRYPT-072). That log is not built, so the hook writes to the test-only table `test_key_log`. The conformance case `REQ-SEC-068 the key lifecycle log records each use of the signing hook` is declared with `notBuilt(id, reason)`, which takes no body: the case records the pair (full test name, id) and is then skipped with the note `not built yet: <reason>` (so vitest and the results file show it as skipped, never as passed), and that pair is on the expected-failures list until REQ-CRYPT-072 exists (decision #106). The gate fails when a listed pair is not recorded, when a recorded pair is not listed, or when a case is missing from `cases.txt`. When the log is built, replace the `notBuilt` call with the real case and remove the line.
