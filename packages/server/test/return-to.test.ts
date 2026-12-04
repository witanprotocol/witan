// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { safeReturnTo } from "../src/web/signin.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "./helpers/factors.js";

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
    expect(await w.liveSessions((await w.k.db.pool.query("select p.person_handle from users u join persons p on p.id = u.person_id where u.username = $1", [plain])).rows[0].person_handle)).toBe(1);

    const name = `totp-${randomUUID().slice(0, 8)}`;
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    const b = w.browser();
    const res = await b.signin(name, PASSWORD, { code: w.code(secret), return_to: "/a\u007fb" });
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe("/a%7Fb");

    w.clock.advance(11 * 60);
    await b.req("GET", "/stepup?return_to=%2F%E2%82%AC");
    const step = await b.req("POST", "/stepup", { code: w.code(secret, 1), return_to: "/\u20ac" });
    expect(step.statusCode).toBe(303);
    expect(step.headers["location"]).toBe("/%E2%82%AC");
  });
});
