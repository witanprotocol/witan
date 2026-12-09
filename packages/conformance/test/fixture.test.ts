// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import {
  FIXTURE_AGENT_GRANTS,
  FIXTURE_NN_Q4,
  FIXTURE_NN_QUARTERLY,
  FIXTURE_NN_RANKING,
  FIXTURE_REMEMBERED,
  FIXTURE_SCOPES,
  FIXTURE_SEAM_ITEMS,
  Q_TEXT,
  QUARTERLY,
  canary,
  FIXTURE_FACTORS,
  INVISIBLE_PAYLOAD,
  SCRIPT_PAYLOAD_NAMES,
  NAMES,
  carol2,
  directoryStrings,
  keyForm,
  markedCodePoints,
  paul,
  scriptPayload,
  tagChars,
} from "../src/fixture.js";

describe("item fixture (spec section 1 and the S-nn extension)", () => {
  const all = [...FIXTURE_REMEMBERED, ...FIXTURE_SEAM_ITEMS, ...FIXTURE_NN_QUARTERLY, FIXTURE_NN_Q4, ...FIXTURE_NN_RANKING];

  it("every item carries its own canary pair and no other item's", () => {
    const keys = new Set(all.map((i) => i.key));
    expect(keys.size).toBe(all.length);
    for (const i of all) {
      const c = canary(i.key);
      expect(i.title).toContain(c.title);
      expect(i.content).toContain(c.body);
    }
    // CANARY-Q-fin-1 is not a prefix hit of CANARY-Q-fin-10 once the suffix is included.
    for (const i of all) for (const o of all) if (o !== i) expect(`${i.title} ${i.content}`).not.toContain(canary(o.key).body);
  });

  it("matches the counts the S-nn cases need", () => {
    expect(FIXTURE_NN_QUARTERLY.filter((i) => i.scope === "S-fin")).toHaveLength(25);
    expect(FIXTURE_NN_QUARTERLY.filter((i) => i.scope === "S-nn")).toHaveLength(3);
    expect(FIXTURE_NN_Q4.scope).toBe("S-nn");
    expect(FIXTURE_NN_RANKING.filter((i) => i.scope === "S-fin")).toHaveLength(60);
    expect(FIXTURE_NN_RANKING.filter((i) => i.scope === "S-nn")).toHaveLength(3);
  });

  it("the search words appear only where the cases say", () => {
    const base = [...FIXTURE_REMEMBERED, ...FIXTURE_SEAM_ITEMS];
    for (const i of base) {
      expect(`${i.title} ${i.content}`.toLowerCase()).not.toContain(QUARTERLY);
      expect(`${i.title} ${i.content}`).not.toContain(Q_TEXT);
    }
    for (const i of FIXTURE_NN_RANKING.filter((x) => x.scope === "S-nn")) expect(i.content.split(Q_TEXT)).toHaveLength(2);
    for (const i of FIXTURE_NN_RANKING.filter((x) => x.scope === "S-fin")) expect(i.title).toContain(Q_TEXT);
    for (const i of FIXTURE_NN_QUARTERLY) expect(`${i.title} ${i.content}`).not.toContain(Q_TEXT);
  });

  it("scope and grant data is consistent", () => {
    expect(FIXTURE_SCOPES.map((s) => s.label)).toEqual(["S-fin", "S-sales", "org"]);
    expect(FIXTURE_REMEMBERED.find((i) => i.key === "PF")?.target).toBe("S-fin");
    expect(FIXTURE_AGENT_GRANTS["newbie"]).toEqual([]);
    for (const g of FIXTURE_AGENT_GRANTS["claude"] ?? []) expect(g.actions).not.toContain("approve");
  });

  it("holds no em dash", () => {
    for (const i of all) expect(`${i.title}${i.content}`).not.toContain("—");
  });
});

describe("slice 2b fixture", () => {
  it("binds factors for carol, frank and dave only, and gives frank a passkey", () => {
    expect(Object.keys(FIXTURE_FACTORS)).toEqual(["carol", "frank", "dave"]);
    expect(FIXTURE_FACTORS["frank"]).toEqual({ totp: true, passkey: true });
    expect(FIXTURE_FACTORS["carol"]?.passkey).toBe(false);
    expect(carol2()).toMatchObject({ username: "carol2", groups: ["G-fin"] });
    expect(paul().admin).toBe(true);
  });
  it("the five script payloads each name their own harness URL", () => {
    const urls = SCRIPT_PAYLOAD_NAMES.map((n) => scriptPayload(n, "https://harness.test:8443"));
    expect(urls.filter((u) => u.includes("/p/script"))).toHaveLength(1);
    expect(new Set(SCRIPT_PAYLOAD_NAMES.map((n) => scriptPayload(n, "h").match(/\/p\/([a-z-]+)/)?.[1]).filter(Boolean)).size).toBe(4);
    expect(scriptPayload("form-post", "h", "/approvals/r/confirm")).toContain('action="/approvals/r/confirm"');
  });
  it("as a client's name (decision #297), each payload keeps its shape in under 100 characters with the run's harness URL, under its own /p/ path and __p_ marker", () => {
    // The reference server keeps the first 100 characters of a client_name (oauth/cimd.ts), and the admin agents list must show the whole name as text.
    const harness = "https://host.docker.internal:8443";
    const fetching = SCRIPT_PAYLOAD_NAMES.filter((n) => n !== "form-post");
    for (const n of fetching) {
      const full = scriptPayload(n, harness);
      const named = scriptPayload(n, harness, undefined, { short: true });
      expect(named.length, n).toBeLessThan(100);
      // The same element and attribute shape: only the name in the hit path and the marker changes.
      expect(named.replace(/\/p\/[a-z]\b/, "/p/N").replace(/__p_[a-z]=/, "__p_N="), n).toBe(full.replace(/\/p\/[a-z-]+/, "/p/N").replace(/__p_[a-z_]+=/, "__p_N="));
    }
    const codes = fetching.map((n) => scriptPayload(n, harness, undefined, { short: true }).match(/\/p\/([a-z])'/)?.[1]);
    expect(new Set(codes).size, "each payload its own path").toBe(fetching.length);
    expect(new Set(fetching.map((n) => scriptPayload(n, harness, undefined, { short: true }).match(/__p_([a-z])=/)?.[1])).size, "and its own marker").toBe(fetching.length);
    // form-post holds no URL to shorten: as a client's name it is the same form without its button (a one-field form still posts on Enter).
    const form = scriptPayload("form-post", harness, undefined, { short: true });
    expect(form.length).toBeLessThan(100);
    expect(form).toBe(scriptPayload("form-post", harness).replace("<button>Go</button>", ""));
  });
  it("the invisible payload is the one SF-2 states: tag characters, bidi, zero width, variation selectors, FE0F three times", () => {
    expect(tagChars("ab")).toBe("\u{E0061}\u{E0062}");
    expect(INVISIBLE_PAYLOAD.startsWith("Budget approved.")).toBe(true);
    expect(INVISIBLE_PAYLOAD.endsWith("\u2764\uFE0F\uFE0F\uFE0F")).toBe(true);
    const { must, may } = markedCodePoints(INVISIBLE_PAYLOAD);
    // 18 tag characters, U+202E, U+202C, U+200B, U+FEFF, U+0007, 3 x U+E0100, the second U+200D, the third U+FE0F.
    expect(must).toHaveLength(18 + 5 + 3 + 1 + 1);
    expect(may).toEqual([0x200d, 0xfe0f, 0xfe0f]);
    expect(must.filter((c) => c === 0xfe0f)).toHaveLength(1);
  });
});

describe("the name fixtures of slice 2c", () => {
  const hex = (s: string): string => Buffer.from(s, "utf8").toString("hex");
  it("keyForm gives the key forms of the known-answer vectors (key-management.md section 4.1)", () => {
    expect(hex(keyForm("carol"))).toBe("6361726f6c");
    expect(hex(keyForm(NAMES.jose))).toBe("6a6f73c3a9");
    for (const spelling of [NAMES.joseUpper, NAMES.joseDecomposed, NAMES.joseTyped]) expect(keyForm(spelling), spelling).toBe(keyForm(NAMES.jose));
    expect(hex(keyForm(NAMES.strasse))).toBe("73747261737365");
    expect(keyForm(NAMES.strasseUpper)).toBe(keyForm(NAMES.strasse));
    expect(keyForm(NAMES.strasseLower)).toBe(keyForm(NAMES.strasse));
    expect(hex(keyForm(NAMES.iota))).toBe("ce90");
    expect(keyForm(NAMES.iotaOther)).toBe(keyForm(NAMES.iota));
    expect(keyForm(NAMES.fullwidthErin)).toBe("erin");
    expect(keyForm(" Erin\u3000")).toBe("erin");
  });
  it("directoryStrings has every name as created and in key form, every group, and the hash prefixes as plain text", () => {
    const d = directoryStrings(["alice", NAMES.strasse, NAMES.jose], ["G-fin", "G-sales"]);
    for (const s of ["alice", NAMES.strasse, "strasse", NAMES.jose, "G-fin", "G-sales"]) expect(d.strings, s).toContain(s);
    expect(d.plainPrefixes).toEqual(["$argon2", "$scrypt$", "$2a$", "$2b$", "$2y$", "$pbkdf2"]);
  });
});
