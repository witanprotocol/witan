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
    ["a name over 200 code points (REQ-PRIN-034 item 2)", { clientId: "long-name", name: "\u{1F600}".repeat(201), redirectUris: ["https://x.test/cb"] }],
    ["an empty name (AgentRef.name has minLength 1)", { clientId: "empty-name", name: "", redirectUris: ["https://x.test/cb"] }],
    ["a name of White_Space only (U+3000, U+0085, U+0020)", { clientId: "blank-name", name: "\u3000\u0085 ", redirectUris: ["https://x.test/cb"] }],
  ])("refuses %s", async (_n, c) => {
    await expect(runSetupClient(db.pool, { name: "C", ...c })).rejects.toBeInstanceOf(SetupRefused);
    expect((await db.pool.query("select 1 from oauth_clients where client_id = $1", [c.clientId.trim()])).rowCount).toBe(0);
  });

  it("a long client ID given with no name is refused for the ID the name defaults to, not as an over-long name someone gave", async () => {
    const clientId = "c".repeat(201);
    const refused = runSetupClient(db.pool, parseClientArgs(["--id", clientId, "--redirect", "https://x.test/cb"]));
    await expect(refused).rejects.toThrow("the client ID is longer than 200 characters and the name defaults to it: give a --name of at most 200 characters");
    expect((await db.pool.query("select 1 from oauth_clients where client_id = $1", [clientId])).rowCount).toBe(0);
  });

  it("accepts a name of 200 code points, counted as code points (400 UTF-16 code units here)", async () => {
    await runSetupClient(db.pool, { clientId: "name-200", name: "\u{1F600}".repeat(200), redirectUris: ["https://x.test/cb"] });
    expect((await db.pool.query("select client_name from oauth_clients where client_id = 'name-200'")).rows).toEqual([{ client_name: "\u{1F600}".repeat(200) }]);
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

describe("witan setup client: strict arguments (fix round 3, item 4)", () => {
  it.each([
    ["an unknown flag", ["--id", "c", "--redirects", "https://a.test/cb"]],
    ["a misspelt flag", ["--id", "c", "--nmae", "X"]],
    ["a positional argument", ["--id", "c", "extra"]],
    ["--id without a value", ["--id"]],
    ["--id followed by another flag", ["--id", "--name", "X"]],
    ["--name without a value", ["--id", "c", "--name"]],
    ["--name with an empty value", ["--id", "c", "--name", ""]],
    ["--redirect without a value (it must not fall back to the defaults)", ["--id", "c", "--redirect"]],
    ["--redirect followed by another flag", ["--id", "c", "--redirect", "--name", "X"]],
    ["--id given twice", ["--id", "a", "--id", "b"]],
    ["--name given twice", ["--id", "c", "--name", "A", "--name", "B"]],
  ])("refuses %s", (_n, argv) => {
    expect(() => parseClientArgs(argv)).toThrow(SetupRefused);
  });

  it("defaults apply only when the flag is absent", () => {
    expect(parseClientArgs(["--id", "c", "--name", "N"]).redirectUris).toEqual([...CLAUDE_CODE_REDIRECTS]);
    expect(parseClientArgs(["--id", "c", "--redirect", "https://a.test/cb"]).redirectUris).toEqual(["https://a.test/cb"]);
    expect(parseClientArgs(["--id", "c"]).name).toBe("c");
  });
});

describe("witan setup client: loopback hosts as at authorization (fix round 3, items 3 and 5)", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
    await db.pool.query("truncate oauth_clients cascade");
  });
  afterAll(async () => {
    await db.stop();
  });

  it("accepts http://[::1]/cb, and a client using it gets the port exception", async () => {
    await runSetupClient(db.pool, { clientId: "v6", name: "V6", redirectUris: ["http://[::1]/callback"] });
    const c = await resolveClient(db.pool, "v6");
    expect(matchRedirectUri(c.redirectUris, "http://[::1]:54321/callback").ok).toBe(true);
  });

  it.each([
    "http://2130706433/cb",
    "http://0x7f000001/cb",
    "http://127.1/cb",
    "http://127.0.0.2/cb",
    "http://[0:0:0:0:0:0:0:1]/cb",
    "http://[::ffff:127.0.0.1]/cb",
    "http://foo.localhost/cb",
    "http://evil.example\\@localhost/cb",
  ])("refuses %s: only localhost, 127.0.0.1 and [::1] are loopback hosts", async (uri) => {
    await expect(runSetupClient(db.pool, { clientId: "c", name: "C", redirectUris: [uri] })).rejects.toBeInstanceOf(SetupRefused);
  });
});
