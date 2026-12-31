// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 1: the copy deck (Uma I8, I9, R2-1; decision #278). No pronoun for an account, none of the phrases the plan retired, no em dash.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DONE_KEYS, FIELD_ERROR_KEYS, FORM_LINE_KEYS, REFUSAL_KEYS, WARNING_KEYS } from "../../../src/admin/api.js";
import * as copy from "../../../src/web/admin/copy.js";

const SRC = join(import.meta.dirname, "../../../src/web");
const adminFiles = [...readdirSync(join(SRC, "admin")).map((f) => join(SRC, "admin", f)), join(SRC, "setup-account.ts")].filter((f) => f.endsWith(".ts") && !f.endsWith("copy.ts")).filter((f) => { try { readFileSync(f); return true; } catch { return false; } });

/** Every string reachable from the exports of copy.ts, calling each function with sample arguments. */
function strings(v: unknown, out: string[] = []): string[] {
  if (typeof v === "string") out.push(v);
  else if (typeof v === "function") for (const args of [["Alex", "Sales", 1], ["Alex", "Sales", 2]] as const) strings((v as (...a: unknown[]) => unknown)(...args), out);
  else if (Array.isArray(v)) v.forEach((x) => strings(x, out));
  else if (v && typeof v === "object") Object.values(v).forEach((x) => strings(x, out));
  return out;
}

describe("admin copy", () => {
  const all = strings(Object.values(copy));

  it("has a done line for every DoneKey, a form line for every FormLineKey, a refusal for every RefusalKey, and a warning for every WarningKey", () => {
    for (const k of DONE_KEYS) expect(copy.DONE[k], k).toMatch(/\S/);
    for (const k of FORM_LINE_KEYS) expect(copy.FORM_LINE[k], k).toMatch(/\S/);
    for (const k of REFUSAL_KEYS) expect(copy.REFUSAL[k]({}).text, k).toMatch(/\S/);
    for (const k of WARNING_KEYS) expect(k === "display_name_shared" ? copy.NAME_WARNING.h1("Alex", "alex") : copy.WARNING[k]("Notes Assistant").h1, k).toMatch(/\S/);
    for (const k of FIELD_ERROR_KEYS) expect(copy.fieldError(k, "group", "Alex"), k).toMatch(/\S/);
    // A name that is too long says the limit (Quinn Q6).
    expect(copy.fieldError("name_too_long", "account")).toBe("Account names can be at most 256 characters.");
    expect(copy.fieldError("name_too_long", "group")).toBe("Group names can be at most 200 characters.");
    expect(copy.fieldError("name_too_long", "scope")).toBe("Scope names can be at most 200 characters.");
    expect(copy.fieldError("name_too_long", "org")).toBe("The organisation name can be at most 200 characters.");
  });

  it("never calls an account her, his, she or he (Uma I8)", () => {
    const source = readFileSync(join(SRC, "admin/copy.ts"), "utf8").replace(/\/\/.*$/gm, "");
    for (const w of [" her ", " his ", " she ", " he ", " her.", " his.", " hers "]) expect(source.toLowerCase(), w).not.toContain(w);
    for (const s of all) expect(` ${s} `, s).not.toMatch(/ (her|his|she|he) /i);
  });

  it("holds none of the phrases the plan retired: look alike (#277), 30 minutes passed (I9), turn it back on yourself (#278), out-of-band (R2-1)", () => {
    const files = [join(SRC, "admin/copy.ts"), ...adminFiles];
    for (const f of files) {
      const src = readFileSync(f, "utf8").replace(/\/\/.*$/gm, "");
      for (const bad of ["look alike", "30 minutes passed", "turn it back on yourself", "out-of-band", "—"]) expect(src, `${bad} in ${f}`).not.toContain(bad);
    }
    for (const s of all) expect(s).not.toMatch(/look alike|30 minutes passed|turn it back on yourself|out-of-band|—/i);
  });

  it("says that the entries are lost after a restart as well as after 30 minutes (I9)", () => {
    expect(copy.FORM_LINE.draft_expired).toBe("Your entries were not kept. This happens after 30 minutes, or when Witan restarts. Enter them again.");
  });
});
