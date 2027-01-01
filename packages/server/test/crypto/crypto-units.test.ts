// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createSecretKey, randomBytes } from "node:crypto";
import { chmodSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CryptoError, NONCE_BYTES, TAG_BYTES, open, seal } from "../../src/crypto/aead.js";
import { RECORD_TYPES, UnknownLayout, aad, info, lp, type RecordTypeName } from "../../src/crypto/encoding.js";
import { hkdf } from "../../src/crypto/kdf.js";
import { KeyFileError, LocalKeyProvider, deriveLocalKek, formatKeyFile, parseKeyFile, readKeyFile } from "../../src/crypto/local-provider.js";

const hex = (s: string) => Buffer.from(s, "hex");

describe("HKDF-SHA-256 (RFC 5869 appendix A)", () => {
  it("test case 1 (with salt and info)", () => {
    const okm = hkdf(hex("0b".repeat(22)), hex("f0f1f2f3f4f5f6f7f8f9"), 42, hex("000102030405060708090a0b0c"));
    expect(okm.toString("hex")).toBe(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
  });
  it("test case 3 (empty salt and info), the form the server uses", () => {
    const okm = hkdf(hex("0b".repeat(22)), new Uint8Array(0), 42);
    expect(okm.toString("hex")).toBe(
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    );
  });
});

describe("lp, info and aad (REQ-CRYPT-121)", () => {
  it("lp is a 4-byte big-endian length then the bytes; integers are decimal ASCII", () => {
    expect(lp("ab").toString("hex")).toBe("000000026162");
    expect(lp(12).toString("hex")).toBe("000000023132");
    expect(() => lp(-1)).toThrow();
    expect(() => lp(1.5)).toThrow();
  });

  it("info is the label, then the parts, each length-prefixed", () => {
    expect(info("a", "b", 3)).toEqual(Buffer.concat([lp("a"), lp("b"), lp(3)]));
  });

  it("pins the field list of every record type", () => {
    expect(JSON.stringify(RECORD_TYPES)).toBe(
      JSON.stringify({
        org_key: { layouts: [1], fields: ["org_id", "kek_id", "kek_version", "org_key_version"] },
        person_key: { layouts: [1], fields: ["org_id", "person_handle", "person_key_version", "org_key_version"] },
        item_dek_wrap_person: {
          layouts: [2],
          fields: ["org_id", "version_id", "dek_id", "person_key_version", "writer_handle", "scope_id", "status_class", "target_scope_id"],
        },
        item_dek_wrap_shared: { layouts: [2], fields: ["org_id", "version_id", "dek_id", "epoch", "scope_id"] },
        item_body: { layouts: [1], fields: ["org_id", "version_id", "field", "dek_id"] },
        scope: { layouts: [1], fields: ["org_id", "scope_id", "field", "org_key_version"] },
        directory_group: { layouts: [1], fields: ["org_id", "group_id", "field", "org_key_version"] },
        signing_key: { layouts: [1], fields: ["org_id", "kid", "alg", "org_key_version"] },
        person_record: { layouts: [1], fields: ["org_id", "person_handle", "field", "person_key_version"] },
        audit_detail: { layouts: [1], fields: ["org_id", "record_id", "field", "epoch"] },
        read_audit_record: { layouts: [1], fields: ["org_id", "record_id", "field", "key_id", "person_handle", "day"] },
        read_audit_period_key: { layouts: [1], fields: ["org_id", "key_id", "week", "epoch"] },
        cursor: { layouts: [1], fields: ["org_id", "person_handle", "agent_id", "query_hash", "day"] },
      }),
    );
    // REQ-CRYPT-127 layout 2: a person wrap binds the writer, scope, status class and target scope; a shared wrap binds the scope. Layout 1 is gone.
    expect(RECORD_TYPES.item_dek_wrap_person.fields.slice(-4)).toEqual(["writer_handle", "scope_id", "status_class", "target_scope_id"]);
    expect(RECORD_TYPES.item_dek_wrap_shared.fields.at(-1)).toBe("scope_id");
    expect(RECORD_TYPES.item_dek_wrap_person.layouts).toEqual([2]);
    expect(RECORD_TYPES.item_dek_wrap_shared.layouts).toEqual([2]);
  });

  it("gives distinct bytes for every pair of distinct inputs (property test, including boundary shifts)", () => {
    const names = Object.keys(RECORD_TYPES) as RecordTypeName[];
    const seen = new Map<string, string>();
    const alphabet = ["", "a", "b", "ab", "a b", "\u0000", "é", "12", "1", "2"];
    for (let i = 0; i < 4000; i++) {
      const name = names[randomBytes(1)[0]! % names.length]!;
      const values: Record<string, string> = {};
      for (const f of RECORD_TYPES[name].fields) values[f] = alphabet[randomBytes(1)[0]! % alphabet.length]! + (randomBytes(1)[0]! % 3 === 0 ? "" : alphabet[randomBytes(1)[0]! % alphabet.length]!);
      const key = JSON.stringify([name, values]);
      const bytes = aad(name, values).toString("hex");
      const prior = seen.get(bytes);
      if (prior !== undefined) expect(prior).toBe(key);
      seen.set(bytes, key);
    }
    // The classic ambiguity: moving a boundary between two fields changes the bytes.
    const a = aad("scope", { org_id: "ab", scope_id: "c", field: "name", org_key_version: 1 });
    const b = aad("scope", { org_id: "a", scope_id: "bc", field: "name", org_key_version: 1 });
    expect(a.equals(b)).toBe(false);
  });

  it("requires exactly the fields of the record type and a layout from the code-fixed set", () => {
    const v = { org_id: "o", scope_id: "s", field: "name", org_key_version: 1 };
    expect(() => aad("scope", { ...v, extra: "x" })).toThrow(/binds exactly/);
    expect(() => aad("scope", { org_id: "o", scope_id: "s", field: "name" })).toThrow(/binds exactly/);
    expect(() => aad("scope", v, 2)).toThrow(UnknownLayout);
    expect(() => aad("scope", v, 0)).toThrow(UnknownLayout);
  });
});

describe("AES-256-GCM seal and open", () => {
  const key = createSecretKey(randomBytes(32));
  const base = { org_id: "org", version_id: "v", field: "body", dek_id: "dk" };
  const A = aad("item_body", base);

  it("round trips, and the header carries format, algorithm and key ID", () => {
    const s = seal(key, "dk_1", Buffer.from("hello"), A);
    expect(s[0]).toBe(1);
    expect(s[1]).toBe(1);
    expect(open(key, s, A, "dk_1").toString()).toBe("hello");
  });

  it.each(Object.keys(base))("fails when the AAD field %s changes", (field) => {
    const s = seal(key, "dk", Buffer.from("x"), A);
    expect(() => open(key, s, aad("item_body", { ...base, [field]: "changed" }), "dk")).toThrow(CryptoError);
  });

  it("fails for a flipped header byte, a truncated tag, an unknown format or algorithm byte and a short value", () => {
    const s = seal(key, "dk", Buffer.from("x"), A);
    for (let i = 0; i < 4 + 2 + NONCE_BYTES; i++) {
      const c = Buffer.from(s);
      c[i] = (c[i] as number) ^ 0x01;
      expect(() => open(key, c, A, "dk"), `byte ${i}`).toThrow(CryptoError);
    }
    expect(() => open(key, s.subarray(0, s.length - 1), A, "dk")).toThrow(CryptoError);
    const fmt = Buffer.from(s);
    fmt[0] = 2;
    expect(() => open(key, fmt, A, "dk")).toThrowError(expect.objectContaining({ reason: "unknown_format" }));
    const alg = Buffer.from(s);
    alg[1] = 2;
    expect(() => open(key, alg, A, "dk")).toThrowError(expect.objectContaining({ reason: "unknown_algorithm" }));
    const minimum = 4 + 2 + NONCE_BYTES + TAG_BYTES;
    expect(() => open(key, Buffer.alloc(minimum - 1, 1), A, "dk")).toThrow(CryptoError);
    expect(() => open(key, s, A, "other")).toThrowError(expect.objectContaining({ reason: "key_id_mismatch" }));
  });

  it("gives 10,000 distinct nonces for 10,000 seals", () => {
    const nonces = new Set<string>();
    for (let i = 0; i < 10_000; i++) {
      const s = seal(key, "dk", Buffer.from("x"), A);
      nonces.add(s.subarray(4 + 2, 4 + 2 + NONCE_BYTES).toString("hex"));
    }
    expect(nonces.size).toBe(10_000);
  });

  it("a data key wrap whose stored layout is unknown, or not in the code-fixed set, fails closed", () => {
    const fields = { org_id: "o", version_id: "v", dek_id: "d", person_key_version: 1, writer_handle: "w", scope_id: "s", status_class: "private", target_scope_id: "" };
    const wrapped = seal(key, "pk", randomBytes(32), aad("item_dek_wrap_person", fields));
    expect(open(key, wrapped, aad("item_dek_wrap_person", fields), "pk")).toHaveLength(32);
    expect(open(key, wrapped, aad("item_dek_wrap_person", fields, 2), "pk")).toHaveLength(32);
    // Layout 1 of an earlier draft is never accepted (REQ-CRYPT-127).
    for (const stored of [0, 1, 3, 99]) {
      expect(() => open(key, wrapped, aad("item_dek_wrap_person", fields, stored), "pk")).toThrow(UnknownLayout);
    }
  });
});

describe("local key file (REQ-CRYPT-119)", () => {
  const secret = randomBytes(32);
  const good = formatKeyFile(secret);
  const dir = mkdtempSync(join(tmpdir(), "witan-kf-"));
  const write = (name: string, text: string, mode = 0o400) => {
    const p = join(dir, name);
    writeFileSync(p, text, { mode });
    chmodSync(p, mode);
    return p;
  };

  it("accepts the one line, with or without the final line feed", () => {
    expect(parseKeyFile(good, "p")).toEqual(secret);
    expect(parseKeyFile(good.trimEnd(), "p")).toEqual(secret);
  });

  it("derives the KEK and a stable KEK ID of 26 base32 characters from separate labels", () => {
    const a = deriveLocalKek(secret);
    const b = deriveLocalKek(secret);
    expect(a.kekId).toMatch(/^lk_[a-z2-7]{26}$/);
    expect(a.kekId).toBe(b.kekId);
    expect(a.kek.export().equals(b.kek.export())).toBe(true);
    expect(a.kek.export().equals(secret)).toBe(false);
  });

  it.each([
    ["wrong label", `witan-local-kek-v2 ${secret.toString("base64url")}\n`],
    ["short", `witan-local-kek-v1 ${secret.toString("base64url").slice(0, 42)}\n`],
    ["long", `${good.trimEnd()}A\n`],
    ["padding", `witan-local-kek-v1 ${secret.toString("base64")}\n`],
    ["standard alphabet", `witan-local-kek-v1 ${"+".repeat(43)}\n`],
    ["two lines", `${good}${good}`],
    ["trailing space", `${good.trimEnd()} \n`],
    ["empty", ""],
    // The last base64url character of 32 bytes carries 4 unused bits; a non-zero value there decodes to the same bytes.
    ["non-zero unused bits", `witan-local-kek-v1 ${good.slice(19, 61)}${"AEIMQUYcgkosw048".includes(good.charAt(61)) ? "B" : "A"}\n`],
  ])("rejects a malformed file: %s, and the error holds no file byte", (_n, text) => {
    const p = write(`bad-${_n}`, text);
    let thrown: unknown;
    try {
      readKeyFile(p);
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(KeyFileError);
    const message = (thrown as Error).message;
    expect(message).toContain(p);
    expect(message).not.toContain(secret.toString("base64url"));
    expect(message).not.toContain(secret.toString("base64url").slice(0, 8));
    expect(message).not.toContain("witan-local-kek-v");
  });

  it("refuses a missing file, a directory and a file that others can write; warns when others can read; follows symbolic links", () => {
    expect(() => readKeyFile(join(dir, "nope"))).toThrowError(expect.objectContaining({ check: "missing" }));
    expect(() => readKeyFile(dir)).toThrowError(expect.objectContaining({ check: "not_regular" }));
    expect(() => readKeyFile(write("gw", good, 0o620))).toThrowError(expect.objectContaining({ check: "writable_by_others" }));
    expect(() => readKeyFile(write("ow", good, 0o602))).toThrowError(expect.objectContaining({ check: "writable_by_others" }));
    const warnings: string[] = [];
    expect(readKeyFile(write("gr", good, 0o640), (m) => warnings.push(m))).toEqual(secret);
    expect(warnings).toHaveLength(1);
    const target = write("target", good, 0o600);
    const link = join(dir, "link");
    symlinkSync(target, link);
    expect(readKeyFile(link)).toEqual(secret);
    const badTarget = write("bad-target", good, 0o666);
    const badLink = join(dir, "bad-link");
    symlinkSync(badTarget, badLink);
    expect(() => readKeyFile(badLink)).toThrowError(expect.objectContaining({ check: "writable_by_others" }));
    const msg = (() => { try { readKeyFile(badLink); } catch (e) { return (e as Error).message; } return ""; })();
    expect(msg).toMatch(/WSL/);
  });

  it("wraps and unwraps an org key, binds the org and key version, and rejects a foreign KEK ID without unwrapping", () => {
    const p = write("prov", good);
    const prov = new LocalKeyProvider(p);
    const orgKey = randomBytes(32);
    const w = prov.wrap(orgKey, { orgId: "org_a", orgKeyVersion: 1 });
    expect(prov.unwrap(w.kekId, w.kekVersion, w.blob, { orgId: "org_a", orgKeyVersion: 1 }).export()).toEqual(orgKey);
    expect(() => prov.unwrap(w.kekId, w.kekVersion, w.blob, { orgId: "org_b", orgKeyVersion: 1 })).toThrow(CryptoError);
    expect(() => prov.unwrap(w.kekId, w.kekVersion, w.blob, { orgId: "org_a", orgKeyVersion: 2 })).toThrow(CryptoError);
    expect(() => prov.unwrap("lk_other", w.kekVersion, w.blob, { orgId: "org_a", orgKeyVersion: 1 })).toThrow(/does not belong/);
    expect(w.blob.includes(orgKey)).toBe(false);
  });
});
