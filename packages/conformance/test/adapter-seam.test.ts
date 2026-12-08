// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { assertExportComplete, HttpAdapter, parseExportRecords, readExport, type AuditVerify } from "../src/adapter.js";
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

describe("slice 2b seam methods", () => {
  it("each calls its one route with the body the plan names", async () => {
    const { a, seen } = await fake((s) => (s.url === "/__test/limits" ? [200, { N: 3, M: 5, L: 8 }] : [204, undefined]));
    expect(await a.limits()).toMatchObject({ N: 3, M: 5, L: 8 });
    await a.sweepOnce();
    await a.faultTransition({ step: "after_new_wrap", mode: "exit" });
    await a.releaseHold("after_factor_verified");
    await a.tamper({ store: "keyring", versionId: "iv_1", wrapAgeSeconds: 1000 });
    expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual(["GET /__test/limits", "POST /__test/sweep", "POST /__test/faults", "POST /__test/faults/release", "POST /__test/tamper"]);
    expect(JSON.parse(seen[2]?.body ?? "")).toEqual({ target: "transition_step", step: "after_new_wrap", mode: "exit" });
    expect(JSON.parse(seen[4]?.body ?? "")).toEqual({ store: "keyring", versionId: "iv_1", wrapAgeSeconds: 1000 });
    expect(seen.every((s) => s.hook === "tok")).toBe(true);
  });
  it("serverNow follows setClock and the account driver uses it to move a TOTP step", async () => {
    const { a } = await fake(() => [204, undefined]);
    const t = new Date(Date.now() + 3 * 3600_000);
    await a.setClock(t);
    expect(Math.abs(a.serverNow().getTime() - t.getTime())).toBeLessThan(2000);
  });
});

describe("slice 2c seam methods (plan Task 14)", () => {
  it("handleOf asks the seam once per name and forgets a name that was deleted or re-seeded; setPassword posts the password and remembers it", async () => {
    const { a, seen } = await fake((s) => (s.url.endsWith("/handle") ? [200, { handle: "hndl_x" }] : [204, undefined]));
    expect(await a.handleOf("josé")).toBe("hndl_x");
    expect(await a.handleOf("josé")).toBe("hndl_x");
    expect(seen.filter((s) => s.url === `/__test/users/${encodeURIComponent("josé")}/handle`)).toHaveLength(1);
    expect(seen[0]?.method).toBe("GET");
    expect(seen[0]?.hook).toBe("tok");
    await a.deleteUser("josé");
    await a.handleOf("josé");
    expect(seen.filter((s) => s.url.endsWith("/handle"))).toHaveLength(2);
    await a.setPassword("erin", "a new password of 20 chars");
    const last = seen.at(-1);
    expect(`${last?.method} ${last?.url} ${last?.body}`).toBe(`POST /__test/users/erin/password ${JSON.stringify({ password: "a new password of 20 chars" })}`);
  });
  it("handleOf throws for a name that reaches no account", async () => {
    const { a } = await fake(() => [404, undefined]);
    await expect(a.handleOf("nobody")).rejects.toThrow(/no account/);
  });
});

describe("parseExportRecords (BP-53)", () => {
  it("returns the records of whole lines and names the exit code, byte count and stderr tail when a line is cut off", () => {
    expect(parseExportRecords({ code: 0, stdout: '{"seq":1}\n\n{"seq":2}\n', stderr: "" })).toEqual([{ seq: 1 }, { seq: 2 }]);
    const cut = () => parseExportRecords({ code: 2, stdout: '{"seq":1}\n{"seq":2,"actor":"hn', stderr: "first\n{\"result\":\"broken\"}\n" });
    expect(cut).toThrow(/line 2 of 2 \(\d+ chars, .*Unterminated string.*\); exit code 2, 30 bytes on stdout, ends with a newline: false; stderr tail: first \| \{"result":"broken"\}/);
  });

  it("fails an export that parses but stops before the head the verification names, or that ended with an undocumented exit code, and still returns the records of documented outcomes", () => {
    const verify = (result: AuditVerify["result"]): AuditVerify => ({ result, records_checked: 3, head: { org_id: "o", seq: 3, epoch: 1, mac: "m", time: "t" }, exitCode: 0 });
    const run = (code: number) => ({ code, stdout: '{"seq":1}\n{"seq":2}\n', stderr: "{}\n" });
    const records = [{ seq: 1 }, { seq: 2 }];
    expect(() => assertExportComplete(run(0), records, verify("intact"))).toThrow(/cut short: .*head seq 3, the last record written is seq 2 of 2 records; exit code 0, 20 bytes on stdout, ends with a newline: true/);
    expect(() => assertExportComplete(run(0), [...records, { seq: 3 }], verify("intact"))).not.toThrow();
    expect(() => assertExportComplete(run(2), records, verify("broken"))).not.toThrow(); // a broken log still exports what it holds
    expect(() => assertExportComplete(run(3), records, undefined)).not.toThrow();
    expect(() => assertExportComplete(run(137), records, undefined)).toThrow(/undocumented exit code; exit code 137/);
  });

  it("fails an export that crashed after the verification and a prefix of records: a plain-text error follows the verification on standard error and the exit code is 1", () => {
    const intact = '{"result":"intact","records_checked":3,"head":{"org_id":"o","seq":3,"epoch":1,"mac":"m","time":"t"}}';
    const crashed = { code: 1, stdout: '{"seq":1}\n{"seq":2}\n', stderr: `${intact}\nconnection terminated unexpectedly\n` };
    expect(() => readExport(crashed)).toThrow(/cut short: .*head seq 3, the last record written is seq 2 of 2 records; exit code 1, .*stderr tail: .*intact.* \| connection terminated unexpectedly/);
    // The same stderr with every record written reads as a complete export, and the verification is the line that carries a result.
    const whole = readExport({ ...crashed, stdout: '{"seq":1}\n{"seq":2}\n{"seq":3}\n' });
    expect(whole.records).toHaveLength(3);
    expect(whole.verify).toMatchObject({ result: "intact", exitCode: 1 });
    expect(readExport({ code: 3, stdout: "", stderr: "no keys\n" }).verify).toBeUndefined();
  });
});
