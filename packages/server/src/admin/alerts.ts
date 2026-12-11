// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The alerts screen's read model (REQ-ADM-051, REQ-CRYPT-130 items 1, 5 and 6): newest first by last occurrence, each with its kind, times and count, and
// a subject only of a type the admin page may show. The operator reference (a data key ID or version ID) is never read here; the serving role cannot.
// Accounts whose record fails to open, and groups whose name fails to open, are derived from the current state at render, so the screen shows whether the
// condition still holds. Seen marks are each admin's own.
import type { Pool } from "pg";
import type { PersonHandle } from "../directory/types.js";
import type { AccountRef, AlertId, AlertSubject, AlertView, GroupId, GroupRef, SigningKeyId } from "./api.js";

/** The kind whose condition is live for an account: its record fails to open now, or it opens again. */
const RECORD_KIND = "person_record";

export interface AlertRender {
  /** The account as every screen names it (REQ-ADM-002), read from its opened record. */
  account(handle: PersonHandle): AccountRef | Promise<AccountRef>;
  /** The group with its name and short reference (REQ-ADM-020, 021), or null for a group that no longer exists. */
  group(id: GroupId): GroupRef | null | Promise<GroupRef | null>;
  /** The accounts whose person record fails to open as the page renders (REQ-CRYPT-130 item 6). */
  unreadableAccounts: readonly PersonHandle[];
  /** The groups whose name fails to open as the page renders (REQ-CRYPT-130 item 6). */
  unknownGroups: readonly GroupId[];
  /** The render time, for a live condition no stored alert stands for. */
  now: Date;
}

type Row = { id: string; kind: string; subject_type: string; subject: string | null; first_at: Date; last_at: Date; occurrences: number; seen: boolean };

/** The ID of a live condition that no stored alert stands for: it cannot be marked seen, because it is shown while the condition holds. */
const liveId = (type: "person" | "group", id: string): AlertId => `live-${type}-${id}` as AlertId;

/** The alerts as `viewer` sees them, newest first by last occurrence. */
export async function listAlerts(db: Pick<Pool, "query">, viewer: PersonHandle, r: AlertRender): Promise<AlertView[]> {
  const { rows } = await db.query<Row>(
    `select a.id::text as id, a.kind, a.subject_type, a.subject, a.first_at, a.last_at, a.occurrences,
            exists (select 1 from alert_seen s where s.alert_id = a.id and s.person_handle = $1 and s.seen_at >= a.last_at) as seen
       from integrity_alerts a
      order by a.last_at desc, a.id desc`,
    [viewer],
  );
  const unreadable = new Set<string>(r.unreadableAccounts);
  const unknown = new Set<string>(r.unknownGroups);
  const shownPeople = new Set<string>();
  const shownGroups = new Set<string>();
  const out: AlertView[] = [];
  for (const row of rows) {
    const view: AlertView = { id: row.id as AlertId, kind: row.kind, firstAt: row.first_at.toISOString(), lastAt: row.last_at.toISOString(), count: row.occurrences, seen: row.seen };
    const subject = await subjectOf(row, r);
    if (subject) view.subject = subject;
    if (row.subject_type === "person" && row.subject !== null && row.kind === RECORD_KIND) {
      view.live = unreadable.has(row.subject) ? "holds" : "cleared";
      shownPeople.add(row.subject);
    }
    if (row.subject_type === "group" && row.subject !== null) {
      view.live = unknown.has(row.subject) ? "holds" : "cleared";
      shownGroups.add(row.subject);
    }
    out.push(view);
  }
  const at = r.now.toISOString();
  const live: AlertView[] = [];
  for (const handle of r.unreadableAccounts) {
    if (shownPeople.has(handle)) continue;
    live.push({ id: liveId("person", handle), kind: RECORD_KIND, firstAt: at, lastAt: at, count: 1, subject: { type: "person", account: await r.account(handle) }, live: "holds", seen: false });
  }
  for (const id of r.unknownGroups) {
    if (shownGroups.has(id)) continue;
    const group = await r.group(id);
    live.push({ id: liveId("group", id), kind: "group_name", firstAt: at, lastAt: at, count: 1, ...(group ? { subject: { type: "group" as const, group } } : {}), live: "holds", seen: false });
  }
  return [...live, ...out];
}

async function subjectOf(row: Row, r: AlertRender): Promise<AlertSubject | undefined> {
  switch (row.subject_type) {
    case "person":
      return { type: "person", account: row.subject === null ? null : await r.account(row.subject as PersonHandle) };
    case "group": {
      const group = row.subject === null ? null : await r.group(row.subject as GroupId);
      return group ? { type: "group", group } : undefined;
    }
    case "signing_key":
      return row.subject === null ? undefined : { type: "signing_key", keyId: row.subject as SigningKeyId };
    case "audit_seq":
      return row.subject === null ? undefined : { type: "audit_seq", seq: Number(row.subject) };
    default:
      // `item` and `none`: an alert about a version shows no subject (REQ-CRYPT-130 item 1).
      return undefined;
  }
}

/** How many stored alerts `viewer` has not marked seen (the overview's first entry, REQ-ADM-007). */
export async function unseenAlerts(db: Pick<Pool, "query">, viewer: PersonHandle): Promise<number> {
  const { rows } = await db.query<{ n: number }>(
    "select count(*)::int as n from integrity_alerts a where not exists (select 1 from alert_seen s where s.alert_id = a.id and s.person_handle = $1 and s.seen_at >= a.last_at)",
    [viewer],
  );
  return rows[0]?.n ?? 0;
}

/**
 * Marks one alert seen for `viewer` only (REQ-CRYPT-130 item 5): no other admin's view changes. The mark covers the occurrences up to now and no later one,
 * so it counts only while `seen_at >= last_at`; its time is the database clock's, or the alert's last occurrence if that is later (an occurrence timed by an
 * application clock ahead of the database). Marking again moves it forward. Returns false for an alert that does not exist (or no longer does) and for a
 * live condition, which is shown while it holds.
 */
export async function markAlertSeen(db: Pick<Pool, "query">, viewer: PersonHandle, id: AlertId): Promise<boolean> {
  if (!/^[0-9]{1,18}$/.test(id)) return false;
  const r = await db.query(
    `insert into alert_seen as s (alert_id, person_handle, seen_at) select a.id, $2, greatest(now(), a.last_at) from integrity_alerts a where a.id = $1::bigint
     on conflict (alert_id, person_handle) do update set seen_at = greatest(s.seen_at, excluded.seen_at)`,
    [id, viewer],
  );
  return (r.rowCount ?? 0) === 1;
}
