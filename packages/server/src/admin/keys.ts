// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The signing keys of the settings section (plan Task 12; REQ-ADM-071). The list holds every key of the JWK Set by key ID with whether it is current or
// retired, and nothing else. Rotation and revocation are fresh actions with a reason from the list of REQ-AUD-070; the record commits inside
// `runAdminAction`, and the keyring change runs after the commit (`signing-admin.ts`), followed by `action.failed` if it fails.
import type { FloorCollector } from "../accounts/store.js";
import { actions, pageActor, withAuditedTx, type ActionId, type AuditActor } from "../audit/index.js";
import { prepareRevoke, prepareRotate, type PreparedKeyAction, type SigningAdminDeps } from "../keys/signing-admin.js";
import type { Signer } from "../oauth/signer.js";
import { act, stale } from "./act.js";
import type { AccountServiceDeps } from "./accounts.js";
import { SIGNING_KEY_REASONS, type AdminActor, type AdminResult, type FormToken, type KeyList, type SigningKeyId, type SigningKeyReason } from "./api.js";
import type { AdminTx } from "./commit.js";
import { issueForm } from "./forms.js";

export interface KeyServiceDeps extends AccountServiceDeps {
  /** This instance's signer: a revocation stops it using the key at once (REQ-SEC-067 item 3). */
  signer?: Pick<Signer, "drop" | "refresh" | "pause">;
}

/** The object of the rotate form: there is one current key, bound by its ID. */
export const ROTATE_REF = "current";
const who = (actor: AdminActor) => pageActor({ handle: actor.handle, kind: "full" });
const signingDeps = (d: KeyServiceDeps): SigningAdminDeps => ({ pool: d.pool, keys: d.keys, ring: d.ring, clock: d.clock, ...(d.signer ? { signer: d.signer } : {}) });

export async function listKeys(d: KeyServiceDeps, actor: AdminActor): Promise<KeyList> {
  // Only the keys of the JWK Set: current, and retired within its 20 minutes with its private part (Cass R2-I2).
  const rows = (await d.ring.signingKeyRows()).filter((r) => r.state !== "destroyed" && r.usable === true && r.sealedPrivate !== null);
  const current = rows.find((r) => r.state === "current");
  const revokeForms: KeyList["revokeForms"] = {};
  for (const r of rows) revokeForms[r.kid as SigningKeyId] = await issueForm(d.pool, actor.pageSessionId, "key.revoke", r.kid, { state: r.state });
  return {
    keys: rows.map((r) => ({ keyId: r.kid as SigningKeyId, state: r.state as "current" | "retired" })),
    forms: current ? { "key.rotate": await issueForm(d.pool, actor.pageSessionId, "key.rotate", ROTATE_REF, { current: current.kid }) } : {},
    revokeForms,
  };
}

const reasonOf = (r: SigningKeyReason | null): SigningKeyReason | null => (r !== null && (SIGNING_KEY_REASONS as readonly string[]).includes(r) ? r : null);
/** For these reasons the page also says to tell the person who runs the server (REQ-ADM-071). This build cannot rotate the org key (REQ-CRYPT-123), so it does not advise it. */
const ROTATE_ORG_TOO: readonly SigningKeyReason[] = ["key_exposed", "host_compromised"];

/**
 * Appends the record as the transaction's last statement and queues the keyring change for after the commit. A failed change appends `action.failed`
 * under the same `action_id` and is reported through `failed`, never thrown, so the commit's own after-steps (the floor raise) still run.
 */
async function recordThenChange(
  d: KeyServiceDeps,
  tx: AdminTx,
  collector: FloorCollector,
  actor: AuditActor,
  p: PreparedKeyAction,
  failed: { at?: unknown; changed?: true },
): Promise<void> {
  const actionId: ActionId = tx.newActionId();
  collector.afterCommit.push(async () => {
    try {
      await d.step?.("signing_key_after_audit");
      await p.change(actionId);
      failed.changed = true;
    } catch (e) {
      failed.at = e;
      await withAuditedTx(d.audit, d.pool, async (_c, own) => void (await own.append(actions.actionFailed({ actionId, actor, failedAction: p.entry.action })))).catch(() => undefined);
      return;
    }
    await p.after().catch(() => undefined);
  });
  await tx.append({ ...p.entry, actionId });
}

export async function rotateKey(d: KeyServiceDeps, actor: AdminActor, token: FormToken, input: { reason: SigningKeyReason | null }): Promise<AdminResult> {
  const reason = reasonOf(input.reason);
  if (!reason) return { kind: "invalid", fields: { reason: "reason_missing" }, input: {} };
  const failed: { at?: unknown } = {};
  const out = await act(d, actor, token, "key.rotate", ROTATE_REF, { org: "share", draft: { reason } }, async (tx, bound, collector) => {
    const p = await prepareRotate(signingDeps(d), { kind: "admin", handle: actor.handle, audit: who(actor) }, reason);
    // The current key the page showed is still the current one.
    if (p.entry.refs?.find((r) => r.role === "retired")?.id !== bound["current"]) return stale();
    await recordThenChange(d, tx, collector, who(actor), p, failed);
    return { kind: "done", line: "key_rotated" };
  });
  return "at" in failed ? { kind: "unavailable" } : out;
}

/** Revokes a key as compromised; revoking the current key makes a new one at once, and agents get new tokens on their own (REQ-ADM-071, REQ-SEC-067). */
export async function revokeKey(d: KeyServiceDeps, actor: AdminActor, token: FormToken, keyId: SigningKeyId, input: { reason: SigningKeyReason | null }): Promise<AdminResult> {
  const reason = reasonOf(input.reason);
  if (!reason) return { kind: "invalid", fields: { reason: "reason_missing" }, input: {} };
  const failed: { at?: unknown; changed?: true } = {};
  let paused: PreparedKeyAction | undefined;
  try {
    const out = await act(d, actor, token, "key.revoke", keyId, { org: "share", draft: { reason } }, async (tx, bound, collector) => {
      const p = await prepareRevoke(signingDeps(d), { kind: "admin", handle: actor.handle, audit: who(actor) }, keyId, reason);
      if (!p || bound["state"] !== (p.wasCurrent ? "current" : "retired")) return stale();
      // REQ-SEC-067 item 3 (Rex): from here this instance issues nothing with the key while the record and the keyring change are in progress. One
      // pause per request (R4-1): an audit retry reruns this body and keeps the pause the first run took, so the finally below lifts the only one.
      if (!paused) {
        paused = p;
        p.pause?.();
      }
      await recordThenChange(d, tx, collector, who(actor), p, failed);
      return { kind: "done", line: ROTATE_ORG_TOO.includes(reason) ? "key_revoked_rotate_org" : "key_revoked" };
    });
    return "at" in failed ? { kind: "unavailable" } : out;
  } finally {
    // A revocation that did not commit its keyring change (a failed record, a refused change, an error) resumes the key after a fresh read.
    if (paused && !failed.changed) await paused.resume?.();
  }
}
