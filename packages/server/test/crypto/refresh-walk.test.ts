// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createSecretKey, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Clock } from "../../src/clock.js";
import { computeKcv, KeyService } from "../../src/crypto/key-service.js";
import type { KeyProvider } from "../../src/crypto/provider.js";
import type { KeyringStore, OrgKeyRecord } from "../../src/keyring/store.js";

/** The seam's clock: real time moves on its own, a test jump changes the offset and ticks the key service as `/__test/clock` does. */
class World implements Clock {
  real = Date.parse("2026-12-04T10:00:00Z");
  offset = 0;
  down = false;
  now(): Date {
    return new Date(this.real + this.offset);
  }
}

function build(w: World): KeyService {
  const orgId = "org_1";
  const raw = randomBytes(32);
  const orgKey = createSecretKey(Buffer.from(raw));
  const record = { version: 1, orgId, kekId: "kek_1", kekVersion: 1, wrapped: Buffer.alloc(8), kcv: computeKcv(orgKey, orgId) } as unknown as OrgKeyRecord;
  const provider = {
    type: "stub",
    currentKekId() {
      if (w.down) throw new Error("injected fault");
      return "kek_1";
    },
    unwrap() {
      if (w.down) throw new Error("injected fault");
      return createSecretKey(Buffer.from(raw));
    },
    wrap: () => {
      throw new Error("unused");
    },
    describe: () => ({}),
  } as unknown as KeyProvider;
  const ring = { getOrgKey: async () => record, log: async () => undefined } as unknown as KeyringStore;
  const ks = new KeyService({ clock: w, provider, kekFile: "k", log: () => undefined, ring, readOrgId: async () => orgId });
  ks.adopt({ kind: "ready", orgKey, record }, orgId);
  return ks;
}

/** A tiny deterministic generator, so a failing walk can be replayed from its seed. */
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

const MIN = 60_000;
const JUMPS = [1, 5, 14, 16, 17, 32, 180, 545].map((m) => m * MIN);

describe("key service on a clock the test seam moves (REQ-CRYPT-034, conformance runs 8 and 9)", () => {
  it("plain uptime with a healthy provider never lapses, past 15 minutes and for hours", async () => {
    const w = new World();
    const ks = build(w);
    for (let t = 0; t < 6 * 3600; t += 5) {
      w.real += 5000;
      expect(ks.serving(), `${t + 5} s after start`).toBe(true);
      if ((t + 5) % 30 === 0) await ks.tick();
    }
  });

  it("jumps forward and back with a healthy provider never lapse (walks, seeds 1 to 200)", async () => {
    for (let seed = 1; seed <= 200; seed++) {
      const next = rng(seed);
      const w = new World();
      const ks = build(w);
      const trace: string[] = [];
      for (let step = 0; step < 60; step++) {
        if (next() < 0.25) {
          const j = JUMPS[Math.floor(next() * JUMPS.length)] ?? MIN;
          const forward = next() < 0.5 || w.offset === 0;
          w.offset = forward ? w.offset + j : 0; // a case ends with setClock(new Date()): back to real time
          trace.push(forward ? `+${j / MIN}m` : "reset");
          await ks.tick(); // the seam ticks on every clock move
        } else {
          const secs = Math.floor(next() * 120) + 1;
          for (let s = 0; s < secs; s += 5) {
            w.real += 5000;
            if (!ks.serving()) throw new Error(`seed ${seed}: not serving after ${trace.join(" ")} then ${s}s of real time (offset ${w.offset / MIN} min)`);
            if (((w.real / 1000) | 0) % 30 === 0) await ks.tick();
          }
          trace.push(`${secs}s`);
        }
        if (!ks.serving()) throw new Error(`seed ${seed}: not serving after ${trace.join(" ")} (offset ${w.offset / MIN} min)`);
      }
    }
  });
});
