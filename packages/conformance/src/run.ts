// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run: `pnpm --filter conformance run:local` (WITAN_CONFORMANCE_URL, default http://localhost:3000).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HttpAdapter, DEFAULT_CLIENT, type ServerAdapter } from "./adapter.js";
import { authCases } from "./cases/auth.js";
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

  it("signs alice in and lists zero tools", async () => {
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
    expect(((await res.json()) as { result: { tools: unknown[] } }).result.tools).toEqual([]);
  });
});

authCases(get, getHarness);
