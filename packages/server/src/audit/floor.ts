// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { KeyService } from "../crypto/key-service.js";
import type { AuditFloorRow, KeyringStore } from "../keyring/store.js";
import { floorTag, macEquals } from "./mac.js";
import { UnknownAuditEpoch } from "./errors.js";

/** What the serving process needs of the key service and the keyring to read and raise the chain floor. */
export interface FloorDeps {
  keys: Pick<KeyService, "currentOrgId" | "auditMacKey">;
  ring: Pick<KeyringStore, "auditFloor" | "raiseAuditFloor">;
}

/** The chain floor as read before an appending transaction takes its snapshot (REQ-AUD-040, 032), with the result of checking its tag. */
export interface FloorRead {
  readonly floor: AuditFloorRow | null;
  /** True when the floor's tag verifies under the audit MAC subkey of its epoch and the deployment's org ID. */
  readonly tagOk: boolean;
}

let lastChecked: { key: string; ok: boolean } | undefined;

/** The tag check is cached for one `(epoch, seq, mac, tag)`: the same floor is read before every append. */
function tagVerifies(d: FloorDeps, f: AuditFloorRow): boolean {
  const key = `${f.epoch}:${f.seq}:${f.mac.toString("hex")}:${f.tag.toString("hex")}`;
  if (lastChecked?.key === key) return lastChecked.ok;
  let ok: boolean;
  try {
    ok = macEquals(floorTag(d.keys.auditMacKey(f.epoch), d.keys.currentOrgId, f.seq, f.mac), f.tag);
  } catch (e) {
    if (!(e instanceof UnknownAuditEpoch)) throw e;
    ok = false;
  }
  lastChecked = { key, ok };
  return ok;
}

/** Reads the floor from the keyring and checks its tag. Throws what the keyring or the key service throws; the caller maps it to `unavailable`. */
export async function readFloor(d: FloorDeps): Promise<FloorRead> {
  const floor = await d.ring.auditFloor();
  return { floor, tagOk: floor === null ? false : tagVerifies(d, floor) };
}

/**
 * Raises the floor to a head this process appended and committed (REQ-AUD-032). The keyring function refuses a lower or equal `seq`, so a late
 * call never lowers it. Returns whether the floor moved. The only module that writes the floor.
 */
export async function raiseFloor(d: FloorDeps, head: { epoch: number; seq: number; mac: Buffer }): Promise<boolean> {
  const tag = floorTag(d.keys.auditMacKey(head.epoch), d.keys.currentOrgId, head.seq, head.mac);
  return d.ring.raiseAuditFloor(head.epoch, head.seq, head.mac, tag);
}
