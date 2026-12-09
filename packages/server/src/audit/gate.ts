// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import { raiseAlert } from "../alerts/raise.js";
import type { KeyringStore } from "../keyring/store.js";
import type { GateSink } from "./append.js";
import { UnknownAuditEpoch } from "./errors.js";
import { floorTag, GENESIS, macEquals, startMarkerTag } from "./mac.js";
import { rowMacValid, type AuditRow } from "./rows.js";

export type GateState =
  | { state: "setup_pending" }
  | { state: "ready" }
  | { state: "failed_closed"; reason: string };

export interface AuditGate extends GateSink {
  state(): GateState;
  /** Reads the floor, the marker, `seq` 1 and the record at the floor's `seq` as the serving role and sets the state. Creates nothing. */
  evaluate(): Promise<GateState>;
}

export interface GateDeps {
  keys: Pick<KeyService, "setupPending" | "serving" | "currentOrgId" | "auditEpoch" | "auditMacKey">;
  ring: Pick<KeyringStore, "auditFloor" | "auditStartMarker">;
  pool: Pick<Pool, "query">;
  clock: Clock;
  log: (message: string) => void;
}

/**
 * The start gate (REQ-AUD-025, 032). It is a cache used for logging and health, re-evaluated at startup, at the key service pickup and every hour;
 * it is never the reason an append goes ahead (`append` checks the floor itself, every time). It only reads, and creates no org key, marker, floor
 * or record on any path.
 */
export function createGate(d: GateDeps): AuditGate {
  let current: GateState = { state: "setup_pending" };
  let lastLogged = "";

  const damaged = (reason: string): string =>
    `the audit log is missing or damaged (${reason}); every audited action fails with unavailable until it is restored. The only way back is a restore ` +
    "from backup (witan restore) or a new deployment; see docs/audit-log.md";

  function set(next: GateState, line?: string): GateState {
    current = next;
    const key = next.state === "failed_closed" ? `failed:${next.reason}` : next.state;
    if (line && key !== lastLogged) d.log(line);
    lastLogged = key;
    return next;
  }

  /** The alert of a broken chain at `seq` (REQ-CRYPT-130): raised, never awaited; the state change does not depend on it. The reason is in the log line. */
  function alert(_reason: string, seq: number): void {
    raiseAlert({ pool: d.pool, clock: d.clock }, { kind: "audit_chain", subject: { type: "audit_seq", seq } });
  }

  async function fail(reason: string, alertReason: string, alertSeq: number, line: string): Promise<GateState> {
    alert(alertReason, alertSeq);
    return set({ state: "failed_closed", reason }, line);
  }

  return {
    state: () => current,

    failClosed(reason, _seq) {
      set({ state: "failed_closed", reason }, damaged(reason));
    },

    async evaluate() {
      if (d.keys.setupPending()) return set({ state: "setup_pending" });
      try {
        if (!d.keys.serving()) return set({ state: "failed_closed", reason: "unavailable" }, "the audit log cannot be checked: the key service is not serving");
        const orgId = d.keys.currentOrgId;
        const first = (await d.pool.query<AuditRow>("select * from audit_records where seq = 1")).rows[0];
        if (!first) {
          const any = (await d.pool.query("select 1 from audit_records limit 1")).rowCount !== 0;
          const reason = any ? "start_missing" : "log_empty";
          return await fail(reason, "missing_start", 1, damaged(reason));
        }
        let startOk = false;
        try {
          startOk = first.action === "audit.start" && rowMacValid(d.keys.auditMacKey(first.epoch), first, GENESIS);
        } catch (e) {
          if (!(e instanceof UnknownAuditEpoch)) throw e;
        }
        if (!startOk) return await fail("start_missing", "missing_start", 1, damaged("start_missing"));

        const floor = await d.ring.auditFloor();
        if (!floor) {
          const marker = await d.ring.auditStartMarker();
          const pending = marker !== null && marker.orgId === orgId && macEquals(marker.tag, startMarkerTag(d.keys.auditMacKey(d.keys.auditEpoch()), orgId));
          const line = pending
            ? "the audit log was not started completely; run witan audit finish-setup (see docs/audit-log.md). Audited actions fail with unavailable until then"
            : damaged("floor_missing");
          return await fail("floor_missing", "floor_invalid", 1, line);
        }
        let tagOk = false;
        try {
          tagOk = macEquals(floorTag(d.keys.auditMacKey(floor.epoch), orgId, floor.seq, floor.mac), floor.tag);
        } catch (e) {
          if (!(e instanceof UnknownAuditEpoch)) throw e;
        }
        if (!tagOk) return await fail("floor_invalid", "floor_invalid", floor.seq, damaged("floor_invalid"));
        const at = (await d.pool.query<{ mac: Buffer }>("select mac from audit_records where seq = $1", [floor.seq])).rows[0];
        if (!at || !macEquals(at.mac, floor.mac)) return await fail("below_floor", "below_floor", floor.seq, damaged("below_floor"));
        return set({ state: "ready" });
      } catch {
        return set({ state: "failed_closed", reason: "unavailable" }, "the audit log cannot be checked right now; audited actions fail with unavailable until it can");
      }
    },
  };
}
