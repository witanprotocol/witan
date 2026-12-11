// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import { raiseAlert } from "../alerts/raise.js";
import type { KeyringStore } from "../keyring/store.js";
import type { VerifyResult } from "./schema-types.js";
import { verifyChain, verifyKeysFromService } from "./verify.js";

export interface ScheduledVerifierDeps {
  keys: Pick<KeyService, "serving" | "setupPending" | "currentOrgId" | "auditMacKey">;
  /** The keyring as the serving role (it may read the chain floor). */
  ring: Pick<KeyringStore, "auditFloor">;
  /** The item store as the serving role: reads `audit_records`, and writes the integrity alert. */
  pool: Pick<Pool, "connect" | "query">;
  clock: Clock;
  log: (message: string) => void;
}

export interface ScheduledVerifier {
  /** Verifies the whole chain now. Null while setup is pending or when the verification could not read its stores; never throws. */
  run(): Promise<VerifyResult | null>;
  /** Runs when no verification completed in the last 24 hours on the injected clock. Returns whether a verification completed (intact or broken). */
  maybeRun(): Promise<boolean>;
  last(): { at: Date; result: VerifyResult } | null;
  /** Resolves when no run is in flight (shutdown and tests). */
  idle(): Promise<void>;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * The server's own verification (REQ-AUD-043): at every startup, after the key service picks up a key, and at least once a day. A broken result
 * raises the content-free integrity alert of kind `audit_chain` with the first broken `seq` and the reason and nothing else; a verification that
 * cannot run (key service not serving, a store that cannot be read) is logged and is never reported as intact or broken. It changes nothing.
 */
export function createScheduledVerifier(d: ScheduledVerifierDeps): ScheduledVerifier {
  let inflight: Promise<VerifyResult | null> | null = null;
  let last: { at: Date; result: VerifyResult } | null = null;
  let lastCompleted: Date | null = null;

  async function once(): Promise<VerifyResult | null> {
    if (d.keys.setupPending()) return null;
    let result: VerifyResult;
    try {
      result = await verifyChain({ keys: verifyKeysFromService(d.keys), ring: d.ring, pool: d.pool });
    } catch {
      d.log("audit chain verification could not run: the item store or the keyring could not be read");
      return null;
    }
    const at = d.clock.now();
    last = { at, result };
    if (result.result === "error") {
      d.log("audit chain verification could not run: the key service is not serving");
    } else {
      lastCompleted = at;
      if (result.result === "broken") {
        const { seq, reason } = result.first_failure;
        // Raised, never awaited (REQ-CRYPT-130 item 8); the log line below still tells the operator.
        raiseAlert({ pool: d.pool, clock: d.clock }, { kind: "audit_chain", subject: { type: "audit_seq", seq } });
        d.log(`the audit chain is broken: ${reason} at seq ${seq}; audited actions may fail until the log is restored (docs/audit-log.md)`);
      }
    }
    return result;
  }

  function run(): Promise<VerifyResult | null> {
    inflight ??= once().finally(() => {
      inflight = null;
    });
    return inflight;
  }

  return {
    run,
    async maybeRun() {
      if (lastCompleted && d.clock.now().getTime() - lastCompleted.getTime() < DAY_MS) return false;
      const r = await run();
      return r !== null && r.result !== "error";
    },
    last: () => last,
    async idle() {
      await inflight?.catch(() => undefined);
    },
  };
}
