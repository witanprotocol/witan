// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// One admin form's action as the account, group and scope services run it: `runAdminAction` with the locks the action needs, the target account when
// there is one (the freshness rows that depend on it, REQ-SEC-048), and the draft that a step-up keeps (REQ-ADM-005).
import type { FloorCollector } from "../accounts/store.js";
import type { PersonHandle } from "../directory/types.js";
import type { AccountAdminDeps } from "./accounts-create.js";
import type { AdminActor, AdminResult, FormKind, FormToken } from "./api.js";
import { LOST_DRAFT_KEY, type DraftInput } from "./drafts.js";
import { AdminAbort, runAdminAction, type AdminTx, type BodyResult, type RunOpts } from "./commit.js";
import type { Bound } from "./forms.js";

export type Body<T> = (tx: AdminTx, bound: Bound, collector: FloorCollector) => Promise<BodyResult<T>>;

export interface ActOpts {
  org: "share" | "update";
  names?: true;
  target?: PersonHandle;
  draft?: DraftInput;
  /** Checks against the token's own binding, before the freshness check (`RunOpts.check`). */
  check?: RunOpts["check"];
  /** The server's own grant diff for the `diff` freshness rule, read under the action's locks (REQ-SEC-048). */
  widens?: RunOpts["widens"];
}

export function act<T = undefined>(d: AccountAdminDeps, actor: AdminActor, token: FormToken, kind: FormKind, objectRef: string, o: ActOpts, body: Body<T>): Promise<AdminResult<T>> {
  const draft = o.draft;
  const store = d.drafts;
  // A draft the store cannot keep (too large, too many) comes back as a key that names none, so the form after the step-up says its entries were not kept.
  const keep = store && draft ? { draft: (bound: Bound) => store.keep(actor.pageSessionId, kind, objectRef, draft, bound) ?? LOST_DRAFT_KEY } : {};
  return runAdminAction<T>(d, actor, token, kind, objectRef, { locks: { org: o.org, ...(o.names ? { names: true as const } : {}) }, ...(o.target ? { target: o.target } : {}), ...(o.check ? { check: o.check } : {}), ...(o.widens ? { widens: o.widens } : {}), ...keep }, body);
}

/** Ends the action as `stale` `changed`: the object is not in the state the form was bound to. */
export const stale = (): never => {
  throw new AdminAbort({ kind: "stale", why: "changed" });
};
