// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import type { ActionId } from "./action-id.js";
import type { Audit } from "./append.js";
import { withAuditedTx } from "./tx.js";
import type { AuditEntry } from "./vocabulary.js";

export interface AuditFirstInput<T> {
  pool: Pick<Pool, "connect">;
  audit: Audit;
  /** The action as requested. Its attributes describe the change as requested (REQ-AUD-021). */
  entry: AuditEntry;
  /**
   * The change outside the item store (a keyring or key provider operation). It receives the action's ID, and the key lifecycle log entry it writes in
   * the same keyring transaction as the change MUST carry that ID (`KeyLogEntry.actionId`).
   */
  change: (actionId: ActionId) => Promise<T>;
  /** For a change that returns an identifier the first record could not hold: the second record of the same action, appended after the change. */
  appendSecond?: (result: T) => AuditEntry;
  /** `token.issue` style: a failed `sign` needs no `action.failed` record (REQ-AUD-021). */
  signCall?: boolean;
  /**
   * A retry after `AuditSecondRecordMissing` (fix round 1 item 13): the action ID and the result it carried. The first record is not written again and
   * the change does not run again; only the missing second record is appended, under the same action ID.
   */
  resume?: { actionId: ActionId; result: T };
}

/**
 * The change happened and its first record exists, but the second record could not be appended (REQ-AUD-021 item 4). It carries what a retry needs:
 * pass `{ actionId, result }` as `resume` and only the missing record is appended. Retrying without it would repeat the change (a second key).
 */
export class AuditSecondRecordMissing<T> extends Error {
  constructor(
    readonly actionId: ActionId,
    readonly result: T,
    override readonly cause: unknown,
  ) {
    super("the change was made and its second audit record could not be written; retry with the action ID and the result");
  }
}

/**
 * REQ-AUD-021: commits the action's record in its own item-store transaction, then starts the change. If the record cannot be appended the change
 * never starts and the error is rethrown. If the change then fails and the store can still be written, an `action.failed` record with the same
 * `action_id` and `failed_action` set to the action's name is appended before the change's own error is rethrown; if it cannot be written, the
 * change's error is still the one reported. A stop between the record and the change leaves a record with no key log entry for its `action_id` and no
 * `action.failed`, which is what the requirement says points at an incomplete change.
 */
export async function auditFirst<T>(i: AuditFirstInput<T>): Promise<{ actionId: ActionId; result: T }> {
  const actionId = i.resume?.actionId ?? i.entry.actionId ?? i.audit.newActionId();
  const appendOwn = (entry: AuditEntry): Promise<void> =>
    withAuditedTx(i.audit, i.pool, async (_client, tx) => {
      await tx.append({ ...entry, actionId });
    });

  if (i.resume) {
    if (!i.appendSecond) throw new TypeError("auditFirst: resume needs appendSecond");
    await appendOwn(i.appendSecond(i.resume.result));
    return { actionId, result: i.resume.result };
  }

  await appendOwn(i.entry);

  let result: T;
  try {
    result = await i.change(actionId);
  } catch (err) {
    if (!i.signCall) {
      await appendOwn({ action: "action.failed", actor: i.entry.actor, attrs: { failed_action: i.entry.action } }).catch(() => undefined);
    }
    throw err;
  }

  if (i.appendSecond) {
    try {
      await appendOwn(i.appendSecond(result));
    } catch (e) {
      throw new AuditSecondRecordMissing(actionId, result, e);
    }
  }
  return { actionId, result };
}
