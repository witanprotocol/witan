// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The seam's route table: every test-only route, by method and path. No imports on purpose, so that
// scripts/check-release-image.sh can read it with plain `node` and probe each one against a release build (TC-AUTH-034).
// test/test-seam-routes.test.ts compares this list with the routes the seam really registers, so a new route that is not listed fails the build.
export const SEAM_ROUTES: ReadonlyArray<readonly [method: string, path: string]> = [
  ["POST", "/__test/seed-directory"],
  ["POST", "/__test/users"],
  ["DELETE", "/__test/users/:username"],
  ["POST", "/__test/users/:username/disable"],
  ["POST", "/__test/users/:username/enable"],
  ["POST", "/__test/users/:username/revoke-sessions"],
  ["POST", "/__test/groups/:group/members"],
  ["DELETE", "/__test/groups/:group/members/:username"],
  ["POST", "/__test/read-log-window"],
  ["POST", "/__test/clock"],
  ["POST", "/__test/sign"],
  ["GET", "/__test/key-log"],
  ["POST", "/__test/tamper"],
  ["GET", "/__test/inspect/:id"],
  ["POST", "/__test/faults"],
  ["DELETE", "/__test/faults"],
  ["POST", "/__test/faults/release"],
  ["POST", "/__test/sweep"],
  ["GET", "/__test/limits"],
  ["POST", "/__test/scopes"],
  ["POST", "/__test/stewards"],
  ["DELETE", "/__test/scopes/:id/groups/:group"],
  ["POST", "/__test/agents"],
  ["POST", "/__test/agents/:client/grants"],
  ["DELETE", "/__test/agents/:client/grants/:id"],
  ["POST", "/__test/items"],
  ["GET", "/__test/audit/verify"],
  ["GET", "/__test/audit/head"],
  ["POST", "/__test/audit/action"],
  ["POST", "/__test/audit-hook"],
  ["POST", "/__test/audit-hook/release"],
];
