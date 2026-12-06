// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The cutover of the one-time directory upgrade (REQ-CRYPT-129 items 7 and 9, REQ-CRYPT-120 item 8, section 1.3 items 10 and 11, REQ-AUD-020 and 070;
// BP-33 Task 12): one owner transaction that re-checks every seal, drops the plaintext columns, and appends `deployment.upgrade` as its last statement.
// Any failure before the commit rolls the drop and the record back together. A refused cutover changes nothing and writes no `deployment.upgrade`.
//
// The audit record is appended on the cutover's own owner client, as first-run setup does (`audit.append(client, floorRead, ...)`), after `beginFloor` and
// before the transaction; the chain floor is raised after the commit.
import type { Pool, PoolClient } from "pg";
import { keyForm } from "../accounts/name.js";
import type { AccountRecordStore } from "../accounts/store.js";
import type { ActionId } from "../audit/action-id.js";
import { actions, type Audit } from "../audit/index.js";
import type { KeyService } from "../crypto/key-service.js";
import type { PersonHandle } from "../directory/types.js";
import { openGroupNames } from "../items/sealing.js";
import { planUpgrade, UpgradeRefusal } from "./plan.js";

export interface CutoverDeps {
  owner: Pool;
  keys: KeyService;
  store: AccountRecordStore;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit">;
  actionId: string;
  log: (msg: string) => void;
  /** Test hook: runs inside the transaction after the columns are dropped and before the audit append (a fault here must roll everything back). */
  beforeAppend?: () => void | Promise<void>;
}

export interface CutoverResult {
  accounts: number;
  groups: number;
}

/** Checks every seal against the plaintext on the cutover's transaction. Returns the handles (and group IDs) that do not match. */
async function checkSeals(d: CutoverDeps, tx: PoolClient): Promise<string[]> {
  const plan = await planUpgrade(tx);
  const bad: string[] = [];
  for (const a of plan.accounts) {
    const opened = await d.store.openForUpgrade(a.handle as PersonHandle, { tx });
    const same = opened.kind === "v2" && keyForm(opened.record.name) === keyForm(a.name) && opened.record.passwordHash === a.passwordHash;
    if (!same) bad.push(a.handle);
  }
  const names = await openGroupNames(d.keys, tx, "all").catch(() => new Map<string, string | undefined>());
  for (const g of plan.groups) if (names.get(g.id) !== g.name) bad.push(`group ${g.id}`);
  return bad;
}

export async function runCutover(d: CutoverDeps): Promise<CutoverResult> {
  const floorRead = await d.audit.beginFloor();
  const tx = await d.owner.connect();
  let done = false;
  try {
    await tx.query("begin");
    // The upgrade lock is held by the gate on its own session; the table locks keep every writer out while the columns go.
    await tx.query("lock table persons, account_records, groups, users in share row exclusive mode");
    const plan = await planUpgrade(tx);
    const bad = await checkSeals(d, tx);
    if (bad.length > 0) {
      throw new UpgradeRefusal(
        "directory_cutover_check",
        `witan: cannot start. Before the old account names are removed, the sealed records of these did not match the earlier layout: ${bad.join(", ")}. Nothing was removed. Restore from a backup (witan restore), or start again if a run stopped half way.`,
      );
    }
    // Dropped (a column that an empty table lost at migration is already gone), not set to null: the planner statistics of the columns, and their indexes and constraints, go with them.
    await tx.query("alter table users drop column if exists username, drop column if exists password_hash");
    await tx.query("alter table groups alter column sealed_name set not null");
    await tx.query("alter table groups drop column if exists name");
    // 2b keyed the counters of unknown names by a MAC that equals the new entry value for most names, the join that the label split removes; they are transient.
    await tx.query("delete from account_guard where kind = 'unknown'");
    await tx.query("update directory_upgrade set step = 'cut_over', accounts = $1, groups = $2", [plan.accounts.length, plan.groups.length]);
    await d.beforeAppend?.();
    // The last statement on this client before the commit.
    const head = await d.audit.append(
      tx,
      floorRead,
      actions.deploymentUpgrade({ actionId: d.actionId as ActionId, step: "seal_builtin_directory", accounts: plan.accounts.length, groups: plan.groups.length }),
    );
    await tx.query("commit");
    done = true;
    await d.audit.afterCommit(head);
    d.log(`directory upgrade: cut over ${plan.accounts.length} accounts and ${plan.groups.length} groups`);
    return { accounts: plan.accounts.length, groups: plan.groups.length };
  } finally {
    if (!done) await tx.query("rollback").catch(() => undefined);
    tx.release();
  }
}
