// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The password blocklist and the one acceptance function (REQ-SEC-064, REQ-SEC-063, REQ-SEC-081 item 4; decision #148).
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { activeBlocklist, configureBlocklist, newPasswordAcceptable, shippedEntryCount, type PasswordContext } from "../../src/accounts/blocklist.js";
import { loadConfig } from "../../src/config.js";

const DATA = new URL("../../data/blocklist.txt", import.meta.url);
const entries = readFileSync(DATA, "utf8").split("\n").filter((l) => l !== "" && !l.startsWith("#! "));
const long = entries.find((e) => [...e].length >= 15) as string;

const ctx = (over: Partial<PasswordContext> = {}): PasswordContext => ({ accountName: "carol", orgName: "Acme Brain", hasFactor: false, ...over });

afterEach(() => {
  configureBlocklist(undefined);
  vi.restoreAllMocks();
});

describe("the shipped list", () => {
  it("holds only entries of 8 or more code points, from the pinned SecLists commit, and the notice sits next to it", () => {
    expect(entries.length).toBe(shippedEntryCount());
    expect(entries.length).toBeGreaterThan(40_000);
    for (const e of entries) expect([...e].length).toBeGreaterThanOrEqual(8);
    const head = readFileSync(DATA, "utf8").split("\n").filter((l) => l.startsWith("#! ")).join("\n");
    expect(head).toContain("1a7bb9127eca9e6ff2fc0301c597fe6e16a0cb56");
    expect(head).toContain("MIT");
    expect(readFileSync(new URL("../../data/blocklist.LICENSE", import.meta.url), "utf8")).toContain("Copyright (c) 2018 Daniel Miessler");
    expect(readFileSync(new URL("../../../../THIRD_PARTY_NOTICES.md", import.meta.url), "utf8")).toContain("1a7bb9127eca9e6ff2fc0301c597fe6e16a0cb56");
    expect(readFileSync(new URL("../../../../NOTICE", import.meta.url), "utf8")).toContain("SecLists");
  });

  it("has an entry of 15 or more code points, which TC-AUTH-031 (f) needs", () => {
    expect(long).toBeDefined();
  });
});

describe("newPasswordAcceptable (REQ-SEC-063, 064)", () => {
  it("refuses a list entry as blocklisted, with a factor and without, and says so apart from too short", () => {
    expect(newPasswordAcceptable("Password1", ctx({ hasFactor: true }))).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("123456789012345", ctx({ hasFactor: true }))).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("123456789012345", ctx({ hasFactor: false }))).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable(long, ctx({ hasFactor: false }))).toEqual({ ok: false, reason: "blocklisted" });
    // 9 code points and no factor: too short comes first, the length rule being the stricter statement
    expect(newPasswordAcceptable("Password1", ctx({ hasFactor: false }))).toEqual({ ok: false, reason: "too_short" });
  });

  it("applies the length rule of REQ-SEC-063: 15 code points, or 8 with a bound factor", () => {
    expect(newPasswordAcceptable("x7Kq-w9Zp2", ctx({ hasFactor: false }))).toEqual({ ok: false, reason: "too_short" });
    expect(newPasswordAcceptable("x7Kq-w9Zp2", ctx({ hasFactor: true }))).toEqual({ ok: true });
    expect(newPasswordAcceptable("x7Kq-w9", ctx({ hasFactor: true }))).toEqual({ ok: false, reason: "too_short" });
    expect(newPasswordAcceptable("x7Kq-w9Zp2-u3Vn", ctx({ hasFactor: false }))).toEqual({ ok: true });
    expect(newPasswordAcceptable("x7Kq-w9Zp2-u3V", ctx({ hasFactor: false }))).toEqual({ ok: false, reason: "too_short" });
    // code points, not UTF-16 units: 15 astral characters are 15 code points
    expect(newPasswordAcceptable("\u{1f600}".repeat(7) + "ab", ctx({ hasFactor: false }))).toEqual({ ok: false, reason: "too_short" });
    expect(newPasswordAcceptable("\u{1f4a1}".repeat(15), ctx({ hasFactor: false }))).toEqual({ ok: true });
  });

  it("accepts a 15 code point password that is on no list", () => {
    expect(newPasswordAcceptable("correct horse battery staple", ctx())).toEqual({ ok: true });
  });

  it("refuses the account name, case folded, for that account only", () => {
    expect(newPasswordAcceptable("BLOCKLIST-TESTER", ctx({ accountName: "blocklist-tester", hasFactor: true }))).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("blocklist-tester", ctx({ accountName: "BLOCKLIST-Tester", hasFactor: true }))).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("BLOCKLIST-TESTER", ctx({ accountName: "someone-else", hasFactor: true }))).toEqual({ ok: true });
    // full case folding, not lower-casing
    expect(newPasswordAcceptable("STRASSE-STRASSE", ctx({ accountName: "Straße-Straße", hasFactor: false }))).toEqual({ ok: false, reason: "blocklisted" });
  });

  it("refuses the organisation name and the word Witan, and ignores a null organisation name", () => {
    expect(newPasswordAcceptable("acme brain", ctx({ hasFactor: true }))).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("WITAN", ctx({ hasFactor: true }))).toEqual({ ok: false, reason: "too_short" });
    expect(newPasswordAcceptable("witan", ctx({ hasFactor: false, orgName: null }))).toEqual({ ok: false, reason: "too_short" });
    // Witan has fewer than 8 code points, so the constant only bites where the length rule allows it: a 15 code point run of the word does not
    expect(newPasswordAcceptable("witanwitanwitan", ctx({ hasFactor: false }))).toEqual({ ok: true });
    expect(newPasswordAcceptable("Any org name", ctx({ orgName: null, hasFactor: true }))).toEqual({ ok: true });
  });

  it("compares the whole password: a passphrase that merely contains a list word is accepted", () => {
    expect(newPasswordAcceptable("my password1 is long", ctx())).toEqual({ ok: true });
    expect(newPasswordAcceptable("password1-and-more-words", ctx())).toEqual({ ok: true });
    expect(newPasswordAcceptable("carol is my name, mostly", ctx())).toEqual({ ok: true });
  });

  it("compares with case folding and nothing else: no trimming and no normalisation", () => {
    expect(newPasswordAcceptable("PASSWORD1", ctx({ hasFactor: true }))).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable(" Password1", ctx({ hasFactor: true }))).toEqual({ ok: true });
    expect(newPasswordAcceptable("Password1 ", ctx({ hasFactor: true }))).toEqual({ ok: true });
    // fullwidth forms are a different password to the server, which applies no normalisation before hashing
    expect(newPasswordAcceptable("Ｐａｓｓｗｏｒｄ１", ctx({ hasFactor: true }))).toEqual({ ok: true });
  });
});

describe("the operator's list and the loading", () => {
  const dir = mkdtempSync(join(tmpdir(), "witan-blocklist-"));
  const file = (text: string): string => {
    const p = join(dir, `list-${Math.random().toString(36).slice(2)}`);
    writeFileSync(p, text);
    return p;
  };

  it("adds its entries to the shipped list, one per line", () => {
    expect(newPasswordAcceptable("acme-rocket-fuel-9", ctx())).toEqual({ ok: true });
    const before = activeBlocklist().size;
    configureBlocklist(file("acme-rocket-fuel-9\r\n\nSecond Entry 1234\n"));
    expect(activeBlocklist().size).toBe(before + 2);
    expect(newPasswordAcceptable("acme-rocket-fuel-9", ctx())).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("ACME-ROCKET-FUEL-9", ctx())).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("second entry 1234", ctx())).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("acme-rocket-fuel-9 ", ctx())).toEqual({ ok: true });
  });

  it("an unreadable operator file fails the start with a message that names the file and holds no entry", () => {
    const missing = join(dir, "does-not-exist");
    expect(() => configureBlocklist(missing)).toThrow(/WITAN_PASSWORD_BLOCKLIST_FILE/);
    expect(() => configureBlocklist(missing)).toThrow(missing);
    expect(() => configureBlocklist(dir)).toThrow(/WITAN_PASSWORD_BLOCKLIST_FILE/);
    // a failed configuration leaves the shipped list in force, never an empty one
    expect(newPasswordAcceptable("Password1", ctx({ hasFactor: true }))).toEqual({ ok: false, reason: "blocklisted" });
  });

  it("the config reads the file path from WITAN_PASSWORD_BLOCKLIST_FILE and defaults to none", () => {
    const base = { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: "postgres://u:p@h/d", WITAN_KEYRING_DATABASE_URL: "postgres://u:p@h/k" };
    expect(loadConfig(base).passwordBlocklistFile).toBeUndefined();
    expect(loadConfig({ ...base, WITAN_PASSWORD_BLOCKLIST_FILE: "/etc/witan/blocklist.txt" }).passwordBlocklistFile).toBe("/etc/witan/blocklist.txt");
  });

  it("is read once at start and held as a set: a change of the file is not seen, and no network call is made", () => {
    const connect = vi.spyOn(net.Socket.prototype, "connect");
    const p = file("only-at-start-1\n");
    configureBlocklist(p);
    writeFileSync(p, "something-else-entirely\n");
    expect(newPasswordAcceptable("only-at-start-1", ctx({ hasFactor: true }))).toEqual({ ok: false, reason: "blocklisted" });
    expect(newPasswordAcceptable("something-else-entirely", ctx({ hasFactor: true }))).toEqual({ ok: true });
    expect(activeBlocklist()).toBe(activeBlocklist());
    expect(connect).not.toHaveBeenCalled();
    rmSync(dir, { recursive: true, force: true });
  });
});
