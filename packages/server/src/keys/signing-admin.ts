// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Signing key rotation and revocation (plan Task 12; REQ-ADM-071, REQ-SEC-065 items 2 and 3, REQ-SEC-067, REQ-CRYPT-114, REQ-AUD-021; #277 item 4).
// One service for the admin page and the local operator's command. The audit record commits first (inside `runAdminAction` for the page, on its own
// for the command); then one keyring transaction makes the change with its key log entry, carrying the actor and the `action_id`; a failed change is
// followed by `action.failed`. Revoking the current key rotates in the same step. The instance that handles a revocation pauses the key once the
// request is accepted, drops it for good when the keyring change commits, and resumes it after a record or change that fails only once a fresh read
// finds the key still in use (Rex, Cass M6; REQ-SEC-067 item 3); every other instance stops at its next re-read.
import type { Pool, PoolClient } from "pg";
import { adminHandles, notify, type ActorRole, type NoticeKind } from "../accounts/notices.js";
import type { SigningKeyReason } from "../admin/api.js";
import { adminActions, type ActionId, type AuditActor, type AuditEntry } from "../audit/index.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import { rollbackAndRelease } from "../db/release.js";
import type { KeyringStore } from "../keyring/store.js";
import { newSigningKey, type Signer } from "../oauth/signer.js";

export interface SigningAdminDeps {
  /** The item store as the serving role: the notices. */
  pool: Pick<Pool, "connect">;
  keys: KeyService;
  ring: Pick<KeyringStore, "signingKeyRows" | "rotateSigningKey" | "revokeSigningKey">;
  clock: Pick<Clock, "now">;
  /** This instance's signer, told at once (REQ-SEC-067 item 3). The command runs without one. */
  signer?: Pick<Signer, "drop" | "refresh" | "pause">;
}

/** Who asks: an admin on the page (with its audit actor) or the local operator (REQ-SEC-067 item 1: no operating system user). */
export type KeyActor = { kind: "admin"; handle: string; audit: AuditActor } | { kind: "local_operator"; audit: AuditActor };

/** The keyring change failed after its record committed; `action.failed` was appended when the store could take it. */
export class SigningKeyChangeFailed extends Error {
  constructor(override readonly cause: unknown) {
    super("the signing key change failed after its audit record");
  }
}

/** One prepared action: the record to append first, the keyring change it describes, and what follows a change that committed. */
export interface PreparedKeyAction {
  entry: AuditEntry;
  change(actionId: ActionId): Promise<void>;
  after(): Promise<void>;
  /** A revocation: stops this instance using the key while this action is in progress (a pause of its own, R3-2). */
  pause?(): void;
  /**
   * A revocation that did not complete ends its own pause: this instance uses the key again once no other revocation of it is pending and a fresh read
   * finds it still in use.
   */
  resume?(): Promise<void>;
}

const keyLogActor = (a: KeyActor): string => (a.kind === "admin" ? a.handle : "local_operator");
const role = (a: KeyActor): ActorRole => (a.kind === "admin" ? "admin" : "local_operator");

/** Tells every admin, each about the server (subject: the recipient), in one transaction of its own after the change. */
async function tellAdmins(d: SigningAdminDeps, actor: KeyActor, kind: NoticeKind, keyId: string): Promise<void> {
  const c: PoolClient = await d.pool.connect();
  let done = false;
  try {
    await c.query("begin");
    const at = d.clock.now();
    for (const h of await adminHandles(c)) await notify(c, { recipients: [h], subject: h, kind, actorRole: role(actor), at, keyId });
    await c.query("commit");
    done = true;
  } finally {
    await rollbackAndRelease(c, done);
  }
}

/** Rotation: a new current key, the current one retired (it verifies for 20 more minutes, then the scheduled destroy runs). */
export async function prepareRotate(d: SigningAdminDeps, actor: KeyActor, reason: SigningKeyReason): Promise<PreparedKeyAction> {
  const current = (await d.ring.signingKeyRows()).find((r) => r.state === "current");
  if (!current) throw new Error("no current signing key");
  const next = await newSigningKey(d.keys);
  return {
    entry: adminActions.signingKeyRotate({ actor: actor.audit, retired: current.kid, newKey: next.kid, reason }),
    change: (actionId) => d.ring.rotateSigningKey(current.kid, next, { actionId, actor: keyLogActor(actor), at: d.clock.now() }),
    after: async () => {
      await d.signer?.refresh?.().catch(() => undefined);
      await tellAdmins(d, actor, "signing_key_rotated", current.kid);
    },
  };
}

/**
 * Revocation as compromised: the key is destroyed with its private part at once; the current key is replaced in the same keyring transaction, and
 * agents get new tokens on their own. Null when the key is not in the set (already destroyed, or unknown).
 */
export async function prepareRevoke(
  d: SigningAdminDeps,
  actor: KeyActor,
  kid: string,
  reason: SigningKeyReason,
): Promise<(PreparedKeyAction & { wasCurrent: boolean }) | null> {
  const row = (await d.ring.signingKeyRows()).find((r) => r.kid === kid && r.state !== "destroyed");
  if (!row) return null;
  const wasCurrent = row.state === "current";
  const next = wasCurrent ? await newSigningKey(d.keys) : null;
  let resumeMine: (() => Promise<void>) | undefined;
  return {
    wasCurrent,
    entry: adminActions.signingKeyRevoke({ actor: actor.audit, revoked: kid, ...(next ? { newKey: next.kid } : {}), wasCurrent, privatePart: "destroyed", reason }),
    change: async (actionId) => {
      await d.ring.revokeSigningKey(kid, next, { actionId, actor: keyLogActor(actor), at: d.clock.now() });
      // REQ-SEC-067 item 3: the pause becomes permanent once the revocation committed.
      d.signer?.drop?.(kid);
    },
    pause: () => {
      resumeMine = d.signer?.pause?.(kid);
    },
    resume: async () => {
      const r = resumeMine;
      resumeMine = undefined;
      await r?.();
    },
    after: async () => {
      await d.signer?.refresh?.().catch(() => undefined);
      await tellAdmins(d, actor, "signing_key_revoked", kid);
    },
  };
}
