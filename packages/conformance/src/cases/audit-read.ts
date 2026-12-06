// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The audit records a case reads from the item store's `audit_records` (the rows `witan audit export` prints), shared by the cases that check an action's record.
import type { ServerAdapter } from "../adapter.js";

export interface AuditRec {
  seq: number;
  action: string;
  actorKind: string;
  actor: string;
  attrs: Record<string, string>;
  refs: [string, string, string][];
}

export function auditReader(a: ServerAdapter): { mark: () => Promise<number>; since: (m: number) => Promise<AuditRec[]> } {
  return {
    /** The last sequence number now: the records of what happens next are those after it. */
    mark: async () => Number((await a.sql("item", "select coalesce(max(seq), 0) from audit_records")).trim()),
    since: async (m) => {
      const out = await a.sql("item", `select json_build_object('seq', seq, 'action', action, 'actorKind', actor_kind, 'actor', coalesce(actor, ''), 'attrs', attrs::jsonb, 'refs', refs::jsonb)::text from audit_records where seq > ${m} order by seq`);
      return out.split("\n").map((l) => l.trim()).filter((l) => l !== "").map((l) => JSON.parse(l) as AuditRec);
    },
  };
}
