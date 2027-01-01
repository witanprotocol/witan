// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { binaryControl, grep, grepDirectory, grepLimits, grepNear, heldBy, nameCanary, nameForms, normaliseSetupCode, setupCodeHash, setupCodeStrings, withoutRandom } from "../src/grep.js";
import { base32Encode } from "../src/totp.js";

const SECRET = "CANARY-F1-BODY";

describe("grep", () => {
  it("finds the string in every encoding the crypto cases name", () => {
    const raw = Buffer.from(`xx ${SECRET} yy`);
    expect(grep(raw, [SECRET])).toEqual([`${SECRET} as raw`]);
    expect(grep(Buffer.concat([Buffer.from("zz"), Buffer.from(SECRET, "utf16le")]), [SECRET])[0]).toContain("utf16le");
    expect(grep(Buffer.from(`q ${Buffer.from(SECRET).toString("hex")} q`), [SECRET])[0]).toContain("hex");
  });

  it("finds base64 and base64url at all three alignments", () => {
    for (const pad of ["", "a", "ab"]) {
      for (const enc of ["base64", "base64url"] as const) {
        const stream = Buffer.from(Buffer.concat([Buffer.from(pad), Buffer.from(SECRET), Buffer.from("tail")]).toString(enc));
        const hits = grep(stream, [SECRET]);
        expect(hits.length, `${enc} with ${pad.length} bytes of lead`).toBeGreaterThan(0);
      }
    }
  });

  it("finds nothing in unrelated bytes and does not match a different canary", () => {
    const noise = Buffer.from("INSERT INTO public.items VALUES ('CANARY-F2-BODY');");
    expect(grep(noise, [SECRET])).toEqual([]);
    expect(grep(Buffer.alloc(4096, 7), [SECRET])).toEqual([]);
  });

  it("withoutRandom takes out the random values that can hold a short name by chance, and nothing else", () => {
    const cursor = (name: string): string => `AQEAmB3Tth1${name}54ORL2vL-x_9Qe0aZ`;
    const csrf = (name: string): string => `${"k".repeat(43 - name.length)}${name}`;
    const handle = `q2${"carol"}7xkdaveabcdefg234`.padEnd(26, "z");
    for (const random of [
      `<a href="/brain/mine?cursor=${cursor("S-fin")}">Next page</a>`,
      `<a href="/brain/search?s=${handle}&amp;cursor=${cursor("dave")}">`,
      `{"items":[],"next_cursor":"${cursor("S-fin")}"}`,
      JSON.stringify({ text: JSON.stringify({ next_cursor: cursor("S-fin") }) }),
      `<input type="hidden" name="csrf" value="${csrf("carol")}">`,
      `["set-cookie","__Host-witan_csrf=${csrf("S-sales")}; Path=/"]`,
      `{"id":"fac_${"S-fin".padEnd(22, "x")}"}`,
      `<a href="/brain/notes/iv_0${"dave".padEnd(25, "7")}">`,
      `["location","/signin?return_to=%2Fbrain%2Fnotes%2Fiv_0${"dave".padEnd(25, "7")}"]`,
      `{"action_id":"act_${"dave".padEnd(26, "7")}"}`,
      `{"subject":"${handle}"}`,
    ]) expect(withoutRandom(random), random).not.toMatch(/S-fin|S-sales|carol|dave/i);
    for (const real of [
      "<h1>S-fin</h1>", '<p title="In S-fin">', '<li id="scope-S-fin-and-a-long-list-of-words">', "xS-finx", "/brain/places/S-fin", "?cursor=S-fin", "?s=S-fin", `S-fin_${"0".repeat(26)}`, '"next_cursor":"S-fin"', '<input name="csrf" value="S-fin">',
      `<a href="/brain/mine?cursor=${cursor("x")}">S-fin</a>`, `<a href="/brain/notes/iv_${"0".repeat(26)}?from=S-fin">`, '<input type="hidden" name="scope" value="a-value-that-is-long-and-holds-S-fin-too">',
    ]) expect(withoutRandom(real), real).toContain("S-fin");
  });

  it("heldBy finds a name in a cursor, in the clear or encoded: a short one in every cursor of the page, a long one in any", () => {
    const id = `iv_${"0".repeat(26)}`;
    const random = "AQEAmB3Tth1S-fin54ORL2vL-x_9Qe0aZ"; // holds the name by chance
    const json = (n: number): string => Buffer.from(JSON.stringify({ n, place: "S-fin", id })).toString("base64url");
    for (const cursor of [(n: number) => `S-fin_${id}_${n}`, json, (n: number) => `v1.${json(n)}`, (n: number) => Buffer.from(`${n} S-fin ${id}`).toString("hex")]) {
      expect(heldBy([cursor(1), cursor(2)], ["S-fin", id, "S-sales"]), cursor(1)).toEqual(["S-fin", id]);
      expect(heldBy([cursor(1), random.replace("S-fin", "")], ["S-fin", id]), cursor(1)).toEqual([id]);
    }
    expect(heldBy([random, random.replace("S-fin", "kkkkk")], ["S-fin", id])).toEqual([]);
  });

  it("grepNear sees two strings only when they are close", () => {
    const stream = Buffer.from(`bobhandle${"-".repeat(40)}ver_123${"x".repeat(5000)}ver_999`);
    expect(grepNear(stream, "bobhandle", "ver_123", 100)).toBe(true);
    expect(grepNear(stream, "bobhandle", "ver_999", 100)).toBe(false);
  });
});

describe("grep forms of a factor secret (Cass PI10)", () => {
  // A 20-byte TOTP secret and a 16-character recovery code, planted in every form the plan names.
  const secret = Buffer.from("a1b2c3d4e5f60718293a4b5c6d7e8f9011223344", "hex");
  const code = "7GQZ0M2VX9HT4KD8";
  const forms = (v: Buffer): Record<string, string>[] => {
    const out: Record<string, string>[] = [];
    for (const lead of [0, 1, 2, 3, 4]) {
      const buf = Buffer.concat([Buffer.alloc(lead, 0x41), v, Buffer.from("tail")]);
      const bytes = Buffer.concat([Buffer.alloc(lead, 0x41), v]);
      out.push({
        [`raw+${String(lead)}`]: buf.toString("latin1"),
        [`hex+${String(lead)}`]: buf.toString("hex"),
        [`HEX+${String(lead)}`]: buf.toString("hex").toUpperCase(),
        [`base64 padded+${String(lead)}`]: bytes.toString("base64"),
        [`base64 unpadded+${String(lead)}`]: bytes.toString("base64").replace(/=+$/, ""),
        [`base64url+${String(lead)}`]: bytes.toString("base64url"),
        [`base32 padded+${String(lead)}`]: base32Encode(bytes),
        [`base32 unpadded+${String(lead)}`]: base32Encode(bytes, false),
        [`base32 lower+${String(lead)}`]: base32Encode(bytes, false).toLowerCase(),
        [`base32 lower padded+${String(lead)}`]: base32Encode(bytes).toLowerCase(),
      });
    }
    return out;
  };
  it("finds a planted secret in every form and at every alignment", () => {
    for (const row of forms(secret)) {
      for (const [name, text] of Object.entries(row)) {
        // The unpadded base64 and base32 of a longer stream carry the value's core; the stream here ends right after the value.
        const target = name.startsWith("raw") ? Buffer.from(text, "latin1") : Buffer.from(`xx ${text} yy`);
        expect(grep(target, [secret]).length, name).toBeGreaterThan(0);
      }
    }
  });
  it("finds a recovery code as shown, in lower case, and as the base32 text of its characters", () => {
    expect(grep(Buffer.from(`code: ${code}`), [code])).toHaveLength(1);
    expect(grep(Buffer.from(Buffer.from(code).toString("base64")), [code]).length).toBeGreaterThan(0);
    expect(grep(Buffer.from(base32Encode(Buffer.from(code), false)), [code]).length).toBeGreaterThan(0);
    expect(grep(Buffer.from(base32Encode(Buffer.from(code), false).toLowerCase()), [code]).length).toBeGreaterThan(0);
  });
  it("does not find a different secret in any of those forms", () => {
    const other = Buffer.from("00112233445566778899aabbccddeeff00112233", "hex");
    for (const row of forms(other)) for (const text of Object.values(row)) expect(grep(Buffer.from(`xx ${text} yy`, "latin1"), [secret])).toEqual([]);
  });
});

describe("tarMembers", () => {
  const header = (name: string, size: number): Buffer => {
    const h = Buffer.alloc(512);
    h.write(name, 0);
    h.write(size.toString(8).padStart(11, "0"), 124);
    h.write("0", 156);
    return h;
  };
  const member = (name: string, data: string): Buffer => {
    const body = Buffer.alloc(Math.ceil(Buffer.byteLength(data) / 512) * 512);
    body.write(data);
    return Buffer.concat([header(name, Buffer.byteLength(data)), body]);
  };
  it("reads names and bytes and stops at the end blocks", async () => {
    const { tarMembers } = await import("../src/grep.js");
    const tar = Buffer.concat([member("base/1/100", "alpha"), member("base/1/101.1", "x".repeat(600)), Buffer.alloc(1024)]);
    const m = tarMembers(tar);
    expect(m.map((x) => x.name)).toEqual(["base/1/100", "base/1/101.1"]);
    expect(m[0]?.data.toString()).toBe("alpha");
    expect(m[1]?.data.length).toBe(600);
  });
});

describe("grepDirectory (the directory strings, TC-CRYPT-001)", () => {
  const dir = (strings: string[]): { strings: string[]; plainPrefixes: string[] } => ({ strings, plainPrefixes: ["$argon2", "$scrypt$", "$2a$", "$2b$", "$2y$", "$pbkdf2"] });
  const NAME = "blocklist-tester"; // 16 bytes: every encoding of grep applies

  it("finds a long name planted in every encoding", () => {
    for (const planted of [Buffer.from(NAME), Buffer.from(NAME, "utf16le"), Buffer.from(Buffer.from(NAME).toString("hex")), Buffer.from(Buffer.from(NAME).toString("base64")), Buffer.from(Buffer.from(NAME).toString("base64url"))]) {
      expect(grepDirectory(Buffer.concat([Buffer.from("xx "), planted, Buffer.from(" yy")]), dir([NAME])), planted.toString("latin1").slice(0, 20)).not.toEqual([]);
    }
  });

  it("finds a short name as a whole value in a text target, in each form, and not inside another word", () => {
    expect(grepDirectory(Buffer.from("INSERT INTO t VALUES ('bob', 1);"), dir(["bob"]))).toEqual(["bob as raw"]);
    expect(grepDirectory(Buffer.from("bobbin and abob and bobx"), dir(["bob"]))).toEqual([]);
    expect(grepDirectory(Buffer.from("{bob} guard_bob"), dir(["bob"]))).toEqual(["bob as raw"]);
    expect(grepDirectory(Buffer.from("guard_bob"), dir(["bob"]))).toEqual(["bob as raw"]);
    expect(grepDirectory(Buffer.from(`('${Buffer.from("bob").toString("base64")}')`), dir(["bob"]))).toEqual(["bob as base64"]);
    expect(grepDirectory(Buffer.from(`'\\x${Buffer.from("bob").toString("hex")}'`), dir(["bob"]))).toEqual(["bob as hex"]);
    expect(grepDirectory(Buffer.from(`0x${Buffer.from("bob").toString("hex")}`), dir(["bob"]))).toEqual(["bob as hex"]);
    expect(grepDirectory(Buffer.from("xx626f62xx"), dir(["bob"]))).toEqual([]);
  });

  it("finds a short name after its length header in a binary target and not at random", () => {
    const one = Buffer.from([((3 + 1) << 1) | 1]);
    const page = (head: Buffer, v: string): Buffer => Buffer.concat([Buffer.alloc(100, 0xff), head, Buffer.from(v), Buffer.alloc(100, 0xff)]);
    expect(grepDirectory(page(one, "bob"), dir(["bob"]), { binary: true })).toEqual(["bob as raw"]);
    const four = Buffer.alloc(4);
    four.writeUInt32LE((3 + 4) << 2);
    expect(grepDirectory(page(four, "bob"), dir(["bob"]), { binary: true })).toEqual(["bob as raw"]);
    expect(grepDirectory(Buffer.concat([Buffer.alloc(10, 0xff), Buffer.from("\x00bob\x00"), Buffer.alloc(10, 0xff)]), dir(["bob"]), { binary: true })).toEqual([]);
    // a name of 4 bytes or more bounded by non-alphanumeric bytes counts without a header; one under 3 bytes is not searched in a binary copy
    expect(grepDirectory(Buffer.concat([Buffer.alloc(10, 0xff), Buffer.from("\x00erin\x00"), Buffer.alloc(10, 0xff)]), dir(["erin"]), { binary: true })).toEqual(["erin as raw"]);
    expect(grepDirectory(page(Buffer.from([((2 + 1) << 1) | 1]), "al"), dir(["al"]), { binary: true })).toEqual([]);
    expect(grepDirectory(Buffer.from("('al')"), dir(["al"]))).toEqual(["al as raw"]);
    // the hex of a ciphertext that happens to hold the bytes of a short name is not a hit
    expect(grepDirectory(Buffer.from(`\\x00ff${Buffer.from("bob").toString("hex")}00ff`), dir(["bob"]))).toEqual([]);
  });

  it("finds a short name in UTF-16", () => {
    expect(grepDirectory(Buffer.concat([Buffer.from("zz"), Buffer.from("erin", "utf16le")]), dir(["erin"]))[0]).toContain("utf16le");
  });

  it("searches the hash prefixes as plain text only", () => {
    expect(grepDirectory(Buffer.from("x $argon2id$v=19$m=65536 y"), dir([]))).toEqual(["$argon2 as raw"]);
    expect(grepDirectory(Buffer.from("x $2b$12$abc y"), dir([]))).toEqual(["$2b$ as raw"]);
    expect(grepDirectory(Buffer.from(Buffer.from("$argon2id$").toString("base64")), dir([]))).toEqual([]);
    expect(grepDirectory(Buffer.from(Buffer.from("$argon2id$").toString("hex")), dir([]))).toEqual([]);
  });

  it("states the limits of a short string and of an encoding under 3 bytes in a binary copy", () => {
    const lines = grepLimits({ strings: ["bob", "alice-long-name"] }, true);
    expect(lines.some((l) => /"bob" \(3 bytes\) only as a whole stored value/.test(l))).toBe(true);
    expect(lines.some((l) => /alice-long-name/.test(l))).toBe(false);
    expect(grepLimits({ strings: ["al"] }, true).some((l) => /did not search the raw form of "al" \(2 bytes\) in a binary copy/.test(l))).toBe(true);
    expect(grepLimits({ strings: ["al"] }, false).some((l) => /did not search/.test(l))).toBe(false);
  });
  it("the binary control counts only a match through the length header", () => {
    const dir = { strings: ["admin"], plainPrefixes: [] };
    const bounded = Buffer.concat([Buffer.from([0, 0]), Buffer.from(" admin "), Buffer.from([0, 0])]);
    expect(grepDirectory(bounded, dir, { binary: true })).not.toEqual([]);
    expect(grepDirectory(bounded, dir, { binary: true, headerOnly: true })).toEqual([]);
    const headed = Buffer.concat([Buffer.from([0xff, ((5 + 1) << 1) | 1]), Buffer.from("admin"), Buffer.from([0xff])]);
    expect(grepDirectory(headed, dir, { binary: true, headerOnly: true })).not.toEqual([]);
    expect(binaryControl(Buffer.concat([Buffer.from([((3 + 1) << 1) | 1]), Buffer.from("org")]))).toEqual(["org"]);
  });
});

describe("slice 3 helpers", () => {
  it("normalises a setup code and hashes it over lp(label) lp(handle) lp(code) (REQ-CRYPT-111 item 12.2)", () => {
    expect(normaliseSetupCode("h7qk-2m9d-xw4r-p3tn")).toBe("H7QK2M9DXW4RP3TN");
    expect(normaliseSetupCode("HOLI-0000-0000-0000")).toBe("H0110000" + "00000000");
    const h = setupCodeHash("handle-1", "H7QK-2M9D-XW4R-P3TN");
    expect(h).toHaveLength(32);
    expect(setupCodeHash("handle-1", "h7qk 2m9d xw4r p3tn")).toEqual(h);
    expect(setupCodeHash("handle-2", "H7QK-2M9D-XW4R-P3TN")).not.toEqual(h);
  });
  it("finds a setup code, its hash and a name's SHA-256 in every encoding", () => {
    const code = "H7QK-2M9D-XW4R-P3TN";
    const strings = setupCodeStrings(code, ["handle-1"]);
    const hash = setupCodeHash("handle-1", code);
    expect(grep(Buffer.from(`row ${hash.toString("hex")}`), strings)).not.toEqual([]);
    expect(grep(Buffer.from(`row ${code.replace(/-/g, "")}`), strings)).not.toEqual([]);
    expect(grep(Buffer.from("nothing here at all"), strings)).toEqual([]);
    const forms = nameForms("Canary-G-abcdefghijklmnop");
    expect(grep(Buffer.from("x canary-g-abcdefghijklmnop y"), forms)).not.toEqual([]);
  });
  it("draws a name canary from letters that are their own skeleton (no l, m, o, no digits)", () => {
    for (let i = 0; i < 50; i++) expect(nameCanary("Canary-G")).toMatch(/^Canary-G-[a-kn-z]{16}$/);
  });
});
