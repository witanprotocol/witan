// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CLAUDE_CODE_REDIRECTS, parseClientArgs, runSetupClient, SetupRefused } from "../src/cli/setup.js";
import { resolveClient } from "../src/oauth/clients.js";
import { matchRedirectUri } from "../src/oauth/redirect.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("witan setup client (fix round 2, item 14)", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
    await db.pool.query("truncate oauth_clients cascade");
  });
  afterAll(async () => {
    await db.stop();
  });

  it("registers a public client that the authorization server resolves", async () => {
    await runSetupClient(db.pool, { clientId: "claude-code", name: "Claude Code", redirectUris: [...CLAUDE_CODE_REDIRECTS] });
    const c = await resolveClient(db.pool, "claude-code");
    expect(c).toMatchObject({ name: "Claude Code", source: "registered", tokenEndpointAuthMethod: "none" });
    // Claude Code picks a loopback port; the portless registered entries are the base for any port.
    expect(matchRedirectUri(c.redirectUris, "http://localhost:54321/callback").ok).toBe(true);
    expect(matchRedirectUri(c.redirectUris, "http://127.0.0.1:54321/callback").ok).toBe(true);
    expect(matchRedirectUri(c.redirectUris, "http://localhost:54321/other").ok).toBe(false);
  });

  it("registering again replaces the redirect URIs", async () => {
    await runSetupClient(db.pool, { clientId: "claude-code", name: "Claude Code", redirectUris: ["https://example.test/cb"] });
    expect((await resolveClient(db.pool, "claude-code")).redirectUris).toEqual(["https://example.test/cb"]);
  });

  it.each([
    ["an https client ID (that is a client metadata document)", { clientId: "https://x.test/c", redirectUris: ["https://x.test/cb"] }],
    ["an empty client ID", { clientId: " ", redirectUris: ["https://x.test/cb"] }],
    ["no redirect URI", { clientId: "c", redirectUris: [] }],
    ["a redirect URI with a fragment", { clientId: "c", redirectUris: ["https://x.test/cb#f"] }],
    ["a redirect URI with userinfo", { clientId: "c", redirectUris: ["https://u@x.test/cb"] }],
    ["a plain http non-loopback redirect URI", { clientId: "c", redirectUris: ["http://x.test/cb"] }],
    ["a custom scheme", { clientId: "c", redirectUris: ["myapp://cb"] }],
  ])("refuses %s", async (_n, c) => {
    await expect(runSetupClient(db.pool, { name: "C", ...c })).rejects.toBeInstanceOf(SetupRefused);
  });

  it("parses the command line, defaulting to the Claude Code loopback redirects", () => {
    expect(parseClientArgs(["--id", "claude-code"])).toEqual({
      clientId: "claude-code",
      name: "claude-code",
      redirectUris: [...CLAUDE_CODE_REDIRECTS],
    });
    expect(parseClientArgs(["--id", "x", "--name", "X App", "--redirect", "https://a.test/cb", "--redirect", "https://b.test/cb"])).toEqual({
      clientId: "x",
      name: "X App",
      redirectUris: ["https://a.test/cb", "https://b.test/cb"],
    });
    expect(() => parseClientArgs([])).toThrow(SetupRefused);
  });
});
