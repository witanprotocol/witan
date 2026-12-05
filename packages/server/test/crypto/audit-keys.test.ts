// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createSecretKey } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AuditUnavailable, UnknownAuditEpoch } from "../../src/audit/errors.js";
import { KeyService, deriveAuditKeys } from "../../src/crypto/key-service.js";
import type { KeyringStore, OrgKeyRecord } from "../../src/keyring/store.js";
import { ManualClock } from "../helpers/keys.js";

// The vector of REQ-CRYPT-071 (spec round 2, S4): the org key is the bytes 32 to 63, org ID and epoch as below.
const ORG_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => 32 + i));
const ORG_ID = "org_fsyfvym4aeexzp3yjhbd658vnf";

function service(opts: { orgKeyVersion?: number } = {}): { ks: KeyService; clock: ManualClock } {
  const clock = new ManualClock();
  const ks = new KeyService({
    clock,
    provider: {} as never,
    kekFile: "none",
    log: () => undefined,
    ring: {} as KeyringStore,
    readOrgId: async () => ORG_ID,
  });
  const record = { version: opts.orgKeyVersion ?? 1, orgId: ORG_ID } as OrgKeyRecord;
  ks.adopt({ kind: "ready", orgKey: createSecretKey(ORG_KEY), record }, ORG_ID);
  return { ks, clock };
}

describe("audit key derivation (REQ-CRYPT-071)", () => {
  it("matches the known answer: audit key, MAC subkey and seal subkey of epoch 1", () => {
    const k = deriveAuditKeys(createSecretKey(ORG_KEY), ORG_ID, 1);
    expect(k.auditKey.export().toString("hex")).toBe("4e038b4b66f0f529d72d0d88fd8168264a9c3f3597f6ecad6d5466049d805d9a");
    expect(k.macKey.export().toString("hex")).toBe("5849060d6b5e5e6328dc9bc135dd08a8b5ba75eb8d2588842f6bdbf5f9989e0c");
    expect(k.sealKey.export().toString("hex")).toBe("4b53f19302b2c5d410d3656d382e93249bc72a1eaede5e6b53abfafb45c49ac2");
  });

  it("the audit key itself is never a MAC key, and the MAC and seal subkeys differ", () => {
    const k = deriveAuditKeys(createSecretKey(ORG_KEY), ORG_ID, 1);
    expect(k.macKey.export().equals(k.auditKey.export())).toBe(false);
    expect(k.sealKey.export().equals(k.auditKey.export())).toBe(false);
    expect(k.macKey.export().equals(k.sealKey.export())).toBe(false);
  });

  it("two epochs derive different MAC keys", () => {
    const a = deriveAuditKeys(createSecretKey(ORG_KEY), ORG_ID, 1).macKey.export();
    const b = deriveAuditKeys(createSecretKey(ORG_KEY), ORG_ID, 2).macKey.export();
    expect(a.equals(b)).toBe(false);
  });

  it("the key service hands out the current epoch's subkeys and names its epoch", () => {
    const { ks } = service();
    ks.adoptAuditEpochs([{ epoch: 1, orgKeyVersion: 1 }]);
    expect(ks.auditEpoch()).toBe(1);
    expect(ks.auditMacKey(1).export().toString("hex")).toBe("5849060d6b5e5e6328dc9bc135dd08a8b5ba75eb8d2588842f6bdbf5f9989e0c");
    expect(ks.auditSealKey(1).export().toString("hex")).toBe("4b53f19302b2c5d410d3656d382e93249bc72a1eaede5e6b53abfafb45c49ac2");
  });

  it("an epoch other than the current one is unknown, because the archive of earlier epochs belongs to org key rotation", () => {
    const { ks } = service();
    ks.adoptAuditEpochs([{ epoch: 1, orgKeyVersion: 1 }]);
    expect(() => ks.auditMacKey(2)).toThrow(UnknownAuditEpoch);
    expect(() => ks.auditSealKey(2)).toThrow(UnknownAuditEpoch);
    expect(() => ks.auditMacKey(0)).toThrow(UnknownAuditEpoch);
  });

  it("two audit_epochs rows for the current org key version, or none, refuse; the highest epoch is never taken", () => {
    const { ks } = service();
    expect(() => ks.auditEpoch()).toThrow(AuditUnavailable); // no rows loaded
    ks.adoptAuditEpochs([]);
    expect(() => ks.auditEpoch()).toThrow(AuditUnavailable);
    ks.adoptAuditEpochs([
      { epoch: 1, orgKeyVersion: 1 },
      { epoch: 2, orgKeyVersion: 1 },
    ]);
    expect(() => ks.auditEpoch()).toThrow(AuditUnavailable);
    ks.adoptAuditEpochs([{ epoch: 3, orgKeyVersion: 2 }]); // a row for another org key version is not the current epoch
    expect(() => ks.auditEpoch()).toThrow(AuditUnavailable);
  });

  it("a key service that is not serving gives no audit key, and no error carries key bytes", () => {
    const { ks, clock } = service();
    ks.adoptAuditEpochs([{ epoch: 1, orgKeyVersion: 1 }]);
    clock.advanceMinutes(16);
    let err: unknown;
    try {
      ks.auditMacKey(1);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(Error);
    const text = String((err as Error).message) + String((err as Error).stack);
    expect(text).not.toContain(ORG_KEY.toString("hex"));
    expect(text).not.toContain("5849060d");
  });
});
