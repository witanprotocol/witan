// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one function from a credential ID to its `builtin-cred` lookup entry (REQ-CRYPT-111 item 2, REQ-CRYPT-121): the known answers of
// key-management.md, the strict base64url decode that gives one credential ID one entry, and the scan that keeps every caller on it.
import { createHmac, createSecretKey } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { CredentialIdInvalid, credentialMac, MAX_CREDENTIAL_ID_BYTES } from "../../src/accounts/credential-mac.js";
import { lp } from "../../src/crypto/encoding.js";
import { KeyService } from "../../src/crypto/key-service.js";
import type { KeyringStore, OrgKeyRecord } from "../../src/keyring/store.js";
import { ManualClock } from "../helpers/keys.js";

// The vector of section 4.1: the org key is the bytes 32 to 63, the org ID and org key version 1.
const ORG_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => 32 + i));
const ORG_ID = "org_fsyfvym4aeexzp3yjhbd658vnf";

function service(): KeyService {
  const ks = new KeyService({ clock: new ManualClock(), provider: {} as never, kekFile: "none", log: () => undefined, ring: {} as KeyringStore, readOrgId: async () => ORG_ID });
  ks.adopt({ kind: "ready", orgKey: createSecretKey(ORG_KEY), record: { version: 1, orgId: ORG_ID } as OrgKeyRecord }, ORG_ID);
  return ks;
}

describe("builtin-cred entries (REQ-CRYPT-111 item 2), known answers", () => {
  const ks = service();

  const cases: Array<[string, string, string]> = [
    ["000102030405060708090a0b0c0d0e0f", "AAECAwQFBgcICQoLDA0ODw", "eca281291777f157ef0ec1df1fe22c8b39ddf1ca20d16c9b03b15b787da4265f"],
    ["ff".repeat(32), "__________________________________________8", "0b0ee7e14deba0f982d26c161ab27ebe09564f6056367f1ab3c0a7dbf54d8d84"],
    ["6361726f6c", "Y2Fyb2w", "90d9b48ea6d5dbd2008e0f14f77008ac2aabf7129191646518e1ad0e6562ac73"],
  ];
  for (const [hex, text, entry] of cases) {
    it(`the credential ID ${hex.slice(0, 16)}... gives the spec's entry, from its bytes and from its base64url text`, () => {
      expect(Buffer.from(hex, "hex").toString("base64url")).toBe(text);
      expect(ks.builtinCredMac(Buffer.from(hex, "hex")).toString("hex")).toBe(entry);
      expect(credentialMac(ks, text).toString("hex")).toBe(entry);
    });
  }

  it("the entry of the bytes of `carol` differs from the builtin-name entry of `carol`: the labels keep the two kinds apart", () => {
    expect(credentialMac(ks, "Y2Fyb2w").toString("hex")).not.toBe(ks.builtinNameMac("carol").toString("hex"));
    expect(ks.builtinNameMac("carol").toString("hex")).toBe("f233364bf158a163dcbe6b8a18d68248e881c30d971727f2dd96856baed3e402");
  });

  it("the MAC is over the raw bytes, never the text: the MAC over the text's UTF-8 is the spec's counter-example and is never returned", () => {
    const overText = createHmac("sha256", ks.lookupKey()).update(lp("witan/v1/builtin-cred")).update(lp(Buffer.from("AAECAwQFBgcICQoLDA0ODw", "utf8"))).digest("hex");
    expect(overText).toBe("c5105ba9554d487405924ea36f586d2354e82139bd8186b854a326fd3004e998");
    expect(credentialMac(ks, "AAECAwQFBgcICQoLDA0ODw").toString("hex")).not.toBe(overText);
  });

  it("an entry is the full 32 bytes, and the key service refuses an empty credential ID", () => {
    expect(ks.builtinCredMac(Buffer.from([1]))).toHaveLength(32);
    expect(() => ks.builtinCredMac(Buffer.alloc(0))).toThrow();
  });

  it("one credential ID gives one entry across two key services on one org key", () => {
    expect(credentialMac(service(), "AAECAwQFBgcICQoLDA0ODw").equals(credentialMac(ks, "AAECAwQFBgcICQoLDA0ODw"))).toBe(true);
  });
});

describe("credentialMac decodes strictly, so one credential ID has one text (REQ-CRYPT-111 item 2)", () => {
  const ks = service();
  const refused: Array<[string, string]> = [
    ["padding", "AAECAwQFBgcICQoLDA0ODw=="],
    ["one pad character", "Y2Fyb2w="],
    ["a character of the other base64 alphabet", "AAECAwQFBgcICQoLDA0OD+"],
    ["a slash", "__________________________________________/"],
    ["a character outside every alphabet", "AAECAwQFBgcICQoLDA0OD*"],
    ["a space", "AAECAwQF BgcICQoLDA0ODw"],
    ["non-zero trailing bits", "AAECAwQFBgcICQoLDA0ODx"],
    ["non-zero trailing bits on the last of 32 bytes", "__________________________________________9"],
    ["a dangling single character", "Y2Fyb2wA0"],
    ["an empty text", ""],
    ["more than 1023 bytes", Buffer.alloc(MAX_CREDENTIAL_ID_BYTES + 1, 7).toString("base64url")],
  ];
  for (const [what, text] of refused) {
    it(`refuses ${what} with the one error`, () => {
      let err: unknown;
      try {
        credentialMac(ks, text);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(CredentialIdInvalid);
      // the same message whatever the cause, and never the text itself
      expect((err as Error).message).toBe("not a credential ID");
    });
  }

  it("refuses a value that is not a string", () => {
    expect(() => credentialMac(ks, 42 as unknown as string)).toThrow(CredentialIdInvalid);
    expect(() => credentialMac(ks, undefined as unknown as string)).toThrow(CredentialIdInvalid);
  });

  it("accepts exactly 1023 bytes and a single byte", () => {
    expect(credentialMac(ks, Buffer.alloc(MAX_CREDENTIAL_ID_BYTES, 7).toString("base64url"))).toHaveLength(32);
    expect(credentialMac(ks, "AA")).toHaveLength(32);
  });
});

describe("scan: builtinCredMac is called only through credentialMac (Global constraints, one function)", () => {
  const SRC = new URL("../../src/", import.meta.url).pathname;
  const walk = (d: string): string[] => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : f.endsWith(".ts") ? [join(d, f)] : []));

  it("no source file outside credential-mac.ts and key-service.ts calls builtinCredMac(", () => {
    const callers = walk(SRC)
      .map((p) => ({ rel: relative(SRC, p), text: readFileSync(p, "utf8") }))
      .filter((f) => /\bbuiltinCredMac\(/.test(f.text))
      .map((f) => f.rel)
      .sort();
    expect(callers).toEqual(["accounts/credential-mac.ts", "crypto/key-service.ts"]);
  });
});
