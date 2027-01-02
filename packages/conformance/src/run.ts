// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run: `pnpm --filter conformance run:local` (WITAN_CONFORMANCE_URL, default http://localhost:3000).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HttpAdapter, DEFAULT_CLIENT, type ServerAdapter } from "./adapter.js";
import { accountSecurityCases } from "./cases/account-security.js";
import { approvalCases } from "./cases/approval.js";
import { authCases } from "./cases/auth.js";
import { authItemCases } from "./cases/auth-items.js";
import { brainCases } from "./cases/brain.js";
import { brainLinkCases } from "./cases/brain-links.js";
import { crypt033Cases } from "./cases/crypt-033.js";
import { crypt034Cases } from "./cases/crypt-034.js";
import { account2cCases } from "./cases/account-2c.js";
import { dirLeakCases } from "./cases/dir-leak.js";
import { crypt2bCases } from "./cases/crypt-2b.js";
import { cryptAuthnCases } from "./cases/crypt-authn.js";
import { correctionCases } from "./cases/corrections.js";
import { cryptCases } from "./cases/crypt.js";
import { declassificationCases } from "./cases/declassification.js";
import { deleteSharedCases } from "./cases/delete-shared.js";
import { eraseCases } from "./cases/erase.js";
import { restoreCases } from "./cases/restore.js";
import { factorAuditCases } from "./cases/factor-audit.js";
import { holdCases } from "./cases/hold.js";
import { passkeyButtonCases } from "./cases/passkey-buttons.js";
import { adminAuthCases } from "./cases/admin-auth.js";
import { adminClauseCases } from "./cases/admin-clauses.js";
import { agentIdentityCases } from "./cases/agent-identity.js";
import { adminCryptCases } from "./cases/admin-crypt.js";
import { adminLeakCases } from "./cases/admin-leak.js";
import { passkeySignInCases } from "./cases/passkey-signin.js";
import { factorCases } from "./cases/factors.js";
import { leakCases } from "./cases/leak.js";
import { poisCases } from "./cases/pois.js";
import { scriptSafetyCases } from "./cases/script-safety.js";
import { throttleCases } from "./cases/throttle.js";
import { World } from "./cases/world.js";
import { FIXTURE_DIRECTORY } from "./fixture.js";
import { startHarnessFromEnv, type HarnessListener } from "./harness.js";

const adapter: ServerAdapter = new HttpAdapter(new URL(process.env["WITAN_CONFORMANCE_URL"] ?? "http://localhost:3000"));
const get = (): ServerAdapter => adapter;

// The harness listener (REQ-SEC-068 host), started once for the run; undefined when the run script did not set it up.
let harness: HarnessListener | undefined;
export const getHarness = (): HarnessListener | undefined => harness;
beforeAll(async () => {
  harness = await startHarnessFromEnv();
});
afterAll(async () => {
  await harness?.close();
});

describe("adapter smoke (slice 1)", () => {
  beforeAll(() => adapter.seedDirectory(FIXTURE_DIRECTORY));

  it("signs alice in and lists the slice 2b tools", async () => {
    const t = await adapter.signIn("alice", DEFAULT_CLIENT);
    const res = await fetch(new URL("/mcp", adapter.baseUrl), {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${t.access_token}`,
        "mcp-protocol-version": "2026-07-28",
        "mcp-method": "tools/list",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {
          _meta: {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": { name: "witan-conformance", version: "0" },
            "io.modelcontextprotocol/clientCapabilities": {},
          },
        },
      }),
    });
    expect(res.status).toBe(200);
    const tools = ((await res.json()) as { result: { tools: { name: string }[] } }).result.tools;
    expect(tools.map((t) => t.name).sort()).toEqual(["brain_delete", "brain_get", "brain_list_pending", "brain_list_scopes", "brain_propose", "brain_reject", "brain_remember", "brain_search", "brain_supersede", "brain_withdraw"]);
  });
});

// Item cases first: authCases reseeds the directory over and over, and the item fixture (written by the fixture's
// people) must be built and used before that. One world, built once, shared by the item case files.
const world = new World(adapter, () => {
  const h = getHarness();
  if (!h) throw new Error("the item cases need the harness listener; run through scripts/conformance-run.sh");
  return h;
});
leakCases(world);
poisCases(world);
cryptCases(world);
authItemCases(world);
// Slice 2b: the cases that need pages, factors and the approval flow. The ones that restart the server or move the clock a long way run last.
approvalCases(world);
declassificationCases(world);
correctionCases(world);
eraseCases(world);
deleteSharedCases(world);
restoreCases(world);
factorCases(world);
accountSecurityCases(world);
factorAuditCases(world);
holdCases(world);
passkeyButtonCases(world);
cryptAuthnCases(world);
crypt2bCases(world);
scriptSafetyCases(world, getHarness);
throttleCases(world);
passkeySignInCases(world);
crypt033Cases(world);
crypt034Cases(world);
account2cCases(world);
dirLeakCases(world);
adminAuthCases(world);
adminClauseCases(world);
agentIdentityCases(world, getHarness);
adminLeakCases(world);
adminCryptCases(world);
// The Brain pages: they come last, and count on no note an earlier case left.
brainCases(world, getHarness);
brainLinkCases(world);

authCases(get, getHarness);
