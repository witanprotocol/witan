// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Audit, AuditControl } from "./append.js";
import type { AuditGate } from "./gate.js";

/**
 * The start gate's re-check, at start, at key pickup and every hour: the only thing that clears or sets the sticking integrity failure of the append
 * path from outside it (fix round 1 item 2, fix round 3 item 1). A whole log clears it. A gate failure other than `unavailable` (the check could not run)
 * sets it, so a failure the hourly check finds stops appends and floor raises just as one the append path met does. Returns whether the log was whole.
 */
export async function recheckAudit(d: { gate: Pick<AuditGate, "evaluate">; audit: Pick<AuditControl, "markWhole" | "markBroken"> }): Promise<boolean> {
  const state = await d.gate.evaluate();
  if (state.state === "ready") {
    d.audit.markWhole();
    return true;
  }
  if (state.state === "failed_closed" && state.reason !== "unavailable") d.audit.markBroken(state.reason);
  return false;
}

/** The hourly tick's audit part: re-check the log, and retry the floor raise only when the gate found it whole. */
export async function auditTick(d: { gate: Pick<AuditGate, "evaluate">; audit: Pick<Audit, "retryFloorRaise"> & Pick<AuditControl, "markWhole" | "markBroken"> }): Promise<void> {
  if (await recheckAudit(d)) await d.audit.retryFloorRaise();
}
