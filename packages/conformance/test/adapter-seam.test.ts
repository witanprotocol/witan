// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { HttpAdapter } from "../src/adapter.js";
import { FIXTURE_DIRECTORY, FIXTURE_LEAK006 } from "../src/fixture.js";

interface Seen { method: string; url: string; body: string; hook: string | undefined }
let server: Server | undefined;
afterEach(() => new Promise<void>((r) => (server ? server.close(() => r()) : r())));
const fake = async (reply: (s: Seen) => [number, unknown]): Promise<{ a: HttpAdapter; seen: Seen[] }> => {
  const seen: Seen[] = [];
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const s = { method: req.method ?? "", url: req.url ?? "", body: Buffer.concat(chunks).toString(), hook: req.headers["x-witan-test-hook"] as string | undefined };
      seen.push(s);
      const [code, json] = reply(s);
      res.writeHead(code, { "content-type": "application/json" }).end(json === undefined ? undefined : JSON.stringify(json));
    });
  }).listen(0);
  await new Promise((r) => server?.once("listening", r));
  const port = (server.address() as { port: number }).port;
  return { a: new HttpAdapter(new URL(`http://127.0.0.1:${port}`), new Map(), { hookToken: "tok" }), seen };
};

describe("fixture", () => {
  it("has hana as a flat G-fin member and keeps gina and G-fin-sub out of the seeded directory", () => {
    expect(FIXTURE_DIRECTORY.users.find((u) => u.username === "hana")?.groups).toEqual(["G-fin"]);
    expect(FIXTURE_DIRECTORY.users.some((u) => u.username === "gina")).toBe(false);
    expect(FIXTURE_DIRECTORY.groups.some((g) => g.name === "G-fin-sub")).toBe(false);
    expect(FIXTURE_LEAK006.groups).toEqual([{ name: "G-fin-sub", parent: "G-fin" }]);
    expect(FIXTURE_LEAK006.users.map((u) => [u.username, u.groups])).toEqual([["gina", ["G-fin-sub"]]]);
  });
});

describe("single-change seam methods", () => {
  it("each calls its one route and nothing else", async () => {
    const { a, seen } = await fake(() => [204, undefined]);
    await a.addUser({ username: "zed", password: "pw", groups: ["G-fin"] });
    await a.deleteUser("alice");
    await a.disableUser("bob");
    await a.revokeSessions("carol");
    await a.addMember("G-fin", "erin");
    await a.removeMember("G-fin", "alice");
    expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual([
      "POST /__test/users",
      "DELETE /__test/users/alice",
      "POST /__test/users/bob/disable",
      "POST /__test/users/carol/revoke-sessions",
      "POST /__test/groups/G-fin/members",
      "DELETE /__test/groups/G-fin/members/alice",
    ]);
    expect(JSON.parse(seen[4]?.body ?? "")).toEqual({ username: "erin" });
  });
  it("addUser remembers the password so the user can sign in, and a failing route throws", async () => {
    const { a } = await fake((s) => (s.url.endsWith("/nobody") ? [404, { error: "not_found" }] : [204, undefined]));
    await a.addUser({ username: "zed", password: "pw", groups: [] });
    const err = await a.login("zed").then(() => "", (e: Error) => e.message);
    expect(err).not.toMatch(/unknown user/);
    await expect(a.deleteUser("nobody")).rejects.toThrow(/404/);
  });
});

describe("test hooks", () => {
  it("signToken sends the credential and returns the token; keyLog reads the log", async () => {
    const { a, seen } = await fake((s) => (s.url === "/__test/sign" ? [200, { token: "t.t.t" }] : [200, [{ use: "sign" }]]));
    expect(await a.signToken({ alg: "ES256", jwk: {} }, { sub: "x" })).toBe("t.t.t");
    expect(await a.keyLog()).toEqual([{ use: "sign" }]);
    expect(seen.map((s) => s.hook)).toEqual(["tok", "tok"]);
    expect(JSON.parse(seen[0]?.body ?? "")).toEqual({ header: { alg: "ES256", jwk: {} }, claims: { sub: "x" } });
  });
  it("dbDump refuses without a database container name", async () => {
    const { a } = await fake(() => [204, undefined]);
    const prev = process.env["WITAN_CONFORMANCE_DB_CONTAINER"];
    delete process.env["WITAN_CONFORMANCE_DB_CONTAINER"];
    try {
      await expect(a.dbDump()).rejects.toThrow(/WITAN_CONFORMANCE_DB_CONTAINER/);
    } finally {
      if (prev !== undefined) process.env["WITAN_CONFORMANCE_DB_CONTAINER"] = prev;
    }
  });
});
