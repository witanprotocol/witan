// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createSecretKey, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Clock } from "../../src/clock.js";
import { computeKcv, KeyService } from "../../src/crypto/key-service.js";
import type { KeyProvider } from "../../src/crypto/provider.js";
import type { KeyringStore, OrgKeyRecord } from "../../src/keyring/store.js";

/**
 * The host's two clocks. `real` moves both; `wallStep` moves only the wall clock, as an NTP step does (REQ-CRYPT-034: the bound also holds on the
 * monotonic clock, which a step of the wall clock does not move).
 */
class Host implements Clock {
  real = 0;
  wallStep = 0;
  down = false;
  now(): Date {
    return new Date(Date.parse("2026-12-04T10:00:00Z") + this.real + this.wallStep);
  }
  mono = (): number => this.real;
}

function build(h: Host): KeyService {
  const orgId = "org_1";
  const raw = randomBytes(32);
  const orgKey = createSecretKey(Buffer.from(raw));
  const record = { version: 1, orgId, kekId: "kek_1", kekVersion: 1, wrapped: Buffer.alloc(8), kcv: computeKcv(orgKey, orgId) } as unknown as OrgKeyRecord;
  const provider = {
    type: "stub",
    currentKekId() {
      if (h.down) throw new Error("provider unreachable");
      return "kek_1";
    },
    unwrap() {
      if (h.down) throw new Error("provider unreachable");
      return createSecretKey(Buffer.from(raw));
    },
    wrap: () => {
      throw new Error("unused");
    },
    describe: () => ({}),
  } as unknown as KeyProvider;
  const ring = { getOrgKey: async () => record, log: async () => undefined } as unknown as KeyringStore;
  const ks = new KeyService({ clock: h, monotonicMs: h.mono, provider, kekFile: "k", log: () => undefined, ring, readOrgId: async () => orgId });
  ks.adopt({ kind: "ready", orgKey, record }, orgId);
  return ks;
}

const MIN = 60_000;

/** Real time passes in 30-second ticks, as the server's timer does. */
async function pass(h: Host, ks: KeyService, minutes: number): Promise<void> {
  for (let t = 0; t < minutes * 2; t += 1) {
    h.real += 30_000;
    await ks.tick();
  }
}

describe("the 15-minute bound on a monotonic clock as well (REQ-CRYPT-034, review Cass I-F1)", () => {
  it("(a) a backward step of the wall clock does not bring an expired key back while the provider is down", async () => {
    const h = new Host();
    const ks = build(h);
    h.down = true;
    await pass(h, ks, 16);
    expect(ks.serving(), "16 real minutes after the last unwrap").toBe(false);
    h.wallStep -= 5 * MIN; // wall-clock age is now about 11 minutes, monotonic age 16
    await ks.tick();
    expect(ks.serving(), "after the step back").toBe(false);
    h.wallStep -= 25 * MIN; // a longer step: the wall-clock age is negative, and comes back into range as real time passes
    for (let i = 0; i < 90; i += 1) {
      h.real += 30_000;
      expect(ks.serving(), `${i * 30} s after the longer step`).toBe(false);
      await ks.tick();
    }
  });

  it("(b) a wall clock that was ahead at the last unwrap does not make the key serve after it is corrected", async () => {
    const h = new Host();
    const ks = build(h);
    h.wallStep = 40 * MIN; // a bad time source: the next healthy unwrap happens at a time 40 minutes ahead
    await ks.tick();
    await pass(h, ks, 13);
    expect(ks.serving(), "healthy, still unwrapping").toBe(true);
    h.wallStep = 0; // the clock is corrected (the wall-clock age is now negative), and at that moment the provider goes away
    h.down = true;
    // About 40 real minutes on, the wall-clock age is back in the range 0 to 15 minutes, while the monotonic age is far beyond 15.
    for (let i = 0; i < 150; i += 1) {
      h.real += 30_000;
      expect(ks.serving(), `${i * 30} s later`).toBe(false);
      await ks.tick();
    }
  });

  it("serves until the monotonic bound while the provider is down, and not a second longer", async () => {
    const h = new Host();
    const ks = build(h);
    h.down = true;
    await pass(h, ks, 14);
    expect(ks.serving()).toBe(true);
    await pass(h, ks, 2);
    expect(ks.serving()).toBe(false);
  });

  it("a forward step of the wall clock expires the key at once, and an unwrap is tried at once", async () => {
    const h = new Host();
    const ks = build(h);
    h.wallStep = 20 * MIN;
    expect(ks.serving()).toBe(false);
    await ks.tick(); // healthy provider: unwrapped again at once
    expect(ks.serving()).toBe(true);
  });

  it("a wall clock that stands still neither extends the bound nor stops the refresh: both follow the monotonic clock", async () => {
    const h = new Host();
    const ks = build(h);
    const standStill = (): void => {
      h.wallStep = -h.real;
    };
    standStill();
    for (let i = 0; i < 26; i += 1) {
      h.real += 30_000;
      standStill();
      await ks.tick();
    }
    h.down = true; // 13 minutes on: the unwrap due at 12 minutes on the monotonic clock has happened, although the wall clock never moved
    for (let i = 0; i < 26; i += 1) {
      h.real += 30_000;
      standStill();
      await ks.tick();
    }
    expect(ks.serving(), "14 minutes after the last unwrap (at minute 12), the wall-clock age is 0").toBe(true);
    for (let i = 0; i < 8; i += 1) {
      h.real += 30_000;
      standStill();
      await ks.tick();
    }
    expect(ks.serving(), "18 minutes after the last unwrap, the wall-clock age is still 0").toBe(false);
  });
});
