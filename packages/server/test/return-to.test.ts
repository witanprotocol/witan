// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { safeReturnTo } from "../src/web/signin.js";
import { afterStepup, stepupReturnTo } from "../src/web/stepup.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "./helpers/factors.js";
import { handleOfName } from "./helpers/accounts.js";

const BASE = new URL("http://localhost:3000");

describe("item 12: return_to yields only a same-origin path", () => {
  it.each([
    ["/authorize?x=1", "/authorize?x=1"],
    ["http://localhost:3000/authorize?y=2", "/authorize?y=2"],
    ["http://localhost:3000/", "/"],
    // Absolute URL on our origin whose path starts with "//": the Location would be a network-path reference.
    ["http://localhost:3000//evil.example/x", "/"],
    ["http://localhost:3000///evil.example", "/"],
    ["//evil.example/x", "/"],
    ["/\\evil.example", "/"],
    ["http://localhost:3000/\\evil.example", "/"],
    ["https://evil.example/x", "/"],
    ["http://localhost:3000.evil.example/x", "/"],
    ["javascript:alert(1)", "/"],
    ["/ok\nx", "/"],
    // Fix round 1, item 8 (Rex I1): a value that is not printable ASCII once normalised never reaches a Location header.
    ["/\u20ac", "/%E2%82%AC"],
    ["/caf\u00e9?q=\u00e9", "/caf%C3%A9?q=%C3%A9"],
    ["http://localhost:3000/\u20ac?x=\u20ac", "/%E2%82%AC?x=%E2%82%AC"],
    ["/a\u007fb", "/a%7Fb"],
    ["/..//evil.example", "/"],
    ["/a b", "/a%20b"],
    ["/a\u2028b", "/a%E2%80%A8b"],
    ["/x#frag", "/x"],
    ["", "/"],
    [undefined, "/"],
  ])("%s -> %s", (raw, want) => {
    expect(safeReturnTo(raw, BASE)).toBe(want);
  });

  // #277 item 1, TC-AUTH-057 (d): the step-up return is `safeReturnTo` narrowed to the pages that ask for a step-up; sign-in keeps `safeReturnTo` alone.
  it.each([
    ["/admin", "/admin"],
    ["/admin/agents/r1", "/admin/agents/r1"],
    ["/admin?tab=keys", "/admin?tab=keys"],
    ["/administrator", "/"],
    ["/adminx/y", "/"],
    ["/approvals/p1", "/approvals/p1"],
    ["/declassifications", "/declassifications"],
    ["/account/password", "/account/password"],
    ["/account/factors/totp", "/account/factors/totp"],
    ["/account/other", "/"],
    ["/authorize?client_id=x", "/"],
    ["https://evil.example/admin", "/"],
    ["//evil.example/admin", "/"],
    ["/\\evil.example", "/"],
    ["/%2F%2Fevil.example", "/"],
    ["javascript:alert(1)", "/"],
    ["http://localhost:3000/admin/x", "/admin/x"],
  ])("step-up return %s -> %s", (raw, want) => {
    expect(stepupReturnTo(raw, BASE)).toBe(want);
    // The sign-in return of an OAuth request is not narrowed.
    if (raw.startsWith("/authorize")) expect(safeReturnTo(raw, BASE)).toBe(raw);
  });

  it.each([
    ["/", undefined, "/"],
    ["/approvals/p1", undefined, "/approvals/p1?stepped=1"],
    ["/admin/x", "0123456789abcdefghjkmnpqrs", "/admin/x?stepped=1&draft=0123456789abcdefghjkmnpqrs"],
    ["/admin/x?page=3", "0123456789abcdefghjkmnpqrs", "/admin/x?page=3&stepped=1&draft=0123456789abcdefghjkmnpqrs"],
    ["/admin/x", "not a key", "/admin/x?stepped=1"],
  ])("after a step-up %s with draft %s goes to %s", (returnTo, draft, want) => {
    expect(afterStepup(returnTo, draft)).toBe(want);
  });

  it("every result is printable ASCII, whatever the input", () => {
    for (let c = 0; c < 0x3000; c += 7) {
      const out = safeReturnTo(`/p${String.fromCharCode(c)}q?k=${String.fromCharCode(c)}`, BASE);
      expect(/^[\x21-\x7e]+$/.test(out), `U+${c.toString(16)}`).toBe(true);
    }
  });

  it("every result is '/' or a path whose Location cannot be read as network-path", () => {
    for (const raw of ["http://localhost:3000//a", "http://localhost:3000/%2F/a", "/a//b", "http://localhost:3000/a"]) {
      const out = safeReturnTo(raw, BASE);
      expect(out.startsWith("//")).toBe(false);
      expect(new URL(out, BASE).origin).toBe(BASE.origin);
    }
  });
});

// REQ-WRT-029 item 7: the queue opens only from this server's own pages, so another site's link to sign-in cannot lead to it afterwards.
describe("the way back that another site's link to sign-in names is never the approval queue", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot();
  });
  afterAll(async () => {
    await w.stop();
  });

  it("a signed-in person: the step-up, factors and notice pages lead to Home of the Brain pages too", async () => {
    await w.mkUser("wendy");
    const b = w.browser();
    await b.signin("wendy", PASSWORD);
    for (const path of ["/stepup?", "/account/factors?prompt=1&"]) {
      const url = `${path}return_to=/approvals`;
      expect((await b.req("GET", url, undefined, { "sec-fetch-site": "cross-site" })).body, url).not.toMatch(/(?:href|value)="\/approvals"[^>]*>(?:Cancel|Skip)|name="return_to" value="\/approvals"/);
      expect((await b.req("GET", url)).body, url).toMatch(/"\/approvals"/);
    }
    expect((await b.req("GET", "/notices?return_to=/approvals", undefined, { "sec-fetch-site": "cross-site" })).headers["location"]).toBe("/brain");
    expect((await b.req("GET", "/notices?return_to=/approvals")).headers["location"]).toBe("/approvals");
  });

  it("goes to Home of the Brain pages instead, also through a page with a way back of its own", async () => {
    const back = async (to: string, headers: Record<string, string>, path = "/signin") =>
      /name="return_to" value="([^"]*)"/.exec((await w.app.inject({ url: `${path}?return_to=${encodeURIComponent(to)}`, headers })).body)?.[1];
    const nested = (to: string) => `/notices?return_to=${encodeURIComponent(to)}`;
    for (const to of ["/approvals", "/%61pprovals", "/approvals?order=newest", "/hidden", nested("/approvals"), nested(nested("/approvals"))]) {
      for (const path of ["/signin", "/signin/refused"]) expect(await back(to, { "sec-fetch-site": "cross-site" }, path), to).toBe("/brain");
      expect(await back(to, {}), to).toBe("/brain");
      for (const site of ["same-origin", "none"]) expect(await back(to, { "sec-fetch-site": site }), to).toBe(to);
    }
    for (const to of ["/approvals/x", "/hidden/x", "/declassifications", "/restore-requests", "/admin", nested("/approvals/x")]) expect(await back(to, { "sec-fetch-site": "cross-site" }), to).toBe(to);
  });
});

// Rex I1: the value that used to make `finish` throw after the session was made (a 500, no cookie, an orphan session) now signs in and lands on an ASCII path.
describe("a return_to outside printable ASCII does not break sign-in, step-up or notices (fix round 1, item 8)", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  it("sign-in with the code on the first form, sign-in with a password only, and step-up all redirect to the encoded path", async () => {
    const euro = "/\u20ac?x=\u20ac";
    const plain = `plain-${randomUUID().slice(0, 8)}`;
    await w.mkUser(plain);
    const a = await w.browser().signin(plain, PASSWORD, { return_to: euro });
    expect(a.statusCode).toBe(303);
    expect(a.headers["location"]).toBe("/%E2%82%AC?x=%E2%82%AC");
    expect(await w.liveSessions((await handleOfName(w.k, plain)) as string)).toBe(1);

    const name = `totp-${randomUUID().slice(0, 8)}`;
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    const b = w.browser();
    const res = await b.signin(name, PASSWORD, { code: w.code(secret), return_to: "/a\u007fb" });
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe("/a%7Fb");

    w.clock.advance(11 * 60);
    await b.req("GET", "/stepup?return_to=%2Fadmin%2F%E2%82%AC");
    const step = await b.req("POST", "/stepup", { code: w.code(secret, 1), return_to: "/admin/\u20ac" });
    expect(step.statusCode).toBe(303);
    expect(step.headers["location"]).toBe("/admin/%E2%82%AC?stepped=1");
  });
});
