// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Single-use admin forms (REQ-SEC-049, REQ-ADM-003). A form token is 128 random bits; the row holds only its SHA-256, the page session, the form kind, the
// object reference and what the form was bound to (generations, or the class M state of an unreadable account). The expected state is never taken from
// the form body (Cass A-Q4). A form of a revoked page session no longer works.
import { createHash, randomBytes } from "node:crypto";
import type { PoolClient } from "pg";
import type { FormKind, FormToken } from "./api.js";

/** What a form was bound to when it was shown: JSON values only, never a name. */
export type Bound = Readonly<Record<string, string | number | boolean | null | readonly (string | number)[]>>;

type Db = Pick<PoolClient, "query">;

const ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz";
const FORM_TTL_MS = 24 * 60 * 60 * 1000;

/** 128 random bits from the CSPRNG as 26 lower-case Crockford base32 characters: form tokens and draft keys. */
export const randomToken = (): string => base32(randomBytes(16));

function base32(bytes: Buffer): string {
  let bits = 0n;
  for (const b of bytes) bits = (bits << 8n) | BigInt(b);
  const n = Math.ceil((bytes.length * 8) / 5);
  bits <<= BigInt(n * 5 - bytes.length * 8);
  let out = "";
  for (let i = n - 1; i >= 0; i--) out += ALPHABET[Number((bits >> BigInt(i * 5)) & 31n)];
  return out;
}

export const formTokenHash = (token: string): Buffer => createHash("sha256").update(token, "utf8").digest();

/** Issues a form bound to `bound` for the page session `sessionId`, on the caller's connection or transaction. */
export async function issueForm(db: Db, sessionId: string, kind: FormKind, objectRef: string, bound: Bound): Promise<FormToken> {
  const token = randomToken() as FormToken;
  await db.query("insert into admin_forms (token_hash, page_session_id, kind, object_ref, bound) values ($1, $2, $3, $4, $5)", [
    formTokenHash(token),
    sessionId,
    kind,
    objectRef,
    JSON.stringify(bound),
  ]);
  return token;
}

/**
 * The form kind and object a token of this page session was issued for, and what it was bound to, or null (unknown, malformed, another session). Reads,
 * locks nothing: never a check, which the action makes under its locks (`consumeForm`).
 */
export async function formTarget(db: Db, sessionId: string, token: string): Promise<{ kind: FormKind; objectRef: string; bound: Bound } | null> {
  if (typeof token !== "string" || !/^[0-9a-z]{26}$/.test(token)) return null;
  const { rows } = await db.query<{ kind: FormKind; object_ref: string; bound: Bound }>("select kind, object_ref, bound from admin_forms where token_hash = $1 and page_session_id = $2", [
    formTokenHash(token),
    sessionId,
  ]);
  const r = rows[0];
  return r ? { kind: r.kind, objectRef: r.object_ref, bound: r.bound } : null;
}

/**
 * Locks the form row `for update` (lock order item 5) and checks it belongs to this live page session, kind and object. It does not mark the form used:
 * `markFormUsed` does, only when the action goes ahead (a step-up leaves the form unused, REQ-ADM-005). An unknown token, a token of another session,
 * kind or object, and a token of a revoked session are all `forbidden`.
 */
export async function consumeForm(tx: Db, sessionId: string, token: string, kind: FormKind, objectRef: string): Promise<{ bound: Bound } | "used" | "forbidden"> {
  if (typeof token !== "string" || !/^[0-9a-z]{26}$/.test(token)) return "forbidden";
  const { rows } = await tx.query<{ page_session_id: string; kind: string; object_ref: string; bound: Bound; used_at: Date | null; live: boolean }>(
    `select f.page_session_id, f.kind, f.object_ref, f.bound, f.used_at, (s.revoked_at is null) as live
       from admin_forms f join page_sessions s on s.id = f.page_session_id
      where f.token_hash = $1 for update of f`,
    [formTokenHash(token)],
  );
  const row = rows[0];
  if (!row || !row.live || row.page_session_id !== sessionId || row.kind !== kind || row.object_ref !== objectRef) return "forbidden";
  if (row.used_at !== null) return "used";
  return { bound: row.bound };
}

export async function markFormUsed(tx: Db, token: string, now: Date): Promise<void> {
  await tx.query("update admin_forms set used_at = $2 where token_hash = $1 and used_at is null", [formTokenHash(token), now]);
}

/** Removes forms older than a day and the forms of revoked page sessions (the maintenance sweep). Returns how many went. */
export async function sweepForms(db: Db, now: Date): Promise<number> {
  const { rowCount } = await db.query(
    `delete from admin_forms f where f.created_at < $1
        or exists (select 1 from page_sessions s where s.id = f.page_session_id and s.revoked_at is not null)`,
    [new Date(now.getTime() - FORM_TTL_MS)],
  );
  return rowCount ?? 0;
}
