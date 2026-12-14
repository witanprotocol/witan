// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Next-sign-in notices (REQ-SEC-062 item 4, REQ-SEC-075 item 2, REQ-SEC-076 item 5, REQ-SEC-077 item 5). There is no out-of-band channel in 2b, so
// every notice waits for its recipient's next sign-in and stays until the recipient dismisses it. A row holds handles, an enum kind, an enum actor role
// and a time; never a name, an address, a factor name or a secret.
import { rollbackAndRelease } from "../db/release.js";
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";

export const NOTICE_KINDS = [
  "password_reenabled",
  "factor_bound",
  "factor_removed",
  "factor_disabled",
  "factors_reset",
  "recovery_used",
  "recovery_codes_reissued",
  "first_factor_privileged",
  "password_changed",
  // Slice 3, to every admin (REQ-PRIN-029 items 4.3 and 5): an account's setup completed; its setup code was voided after too many attempts.
  "setup_completed",
  "setup_code_stopped",
  "admin_granted",
  "admin_removed",
  "account_enabled",
  "account_disabled",
  "signed_out_everywhere",
  // Slice 3 Task 12, to every admin: a signing key was rotated, or revoked (with the revoked key ID), from the page or by the local operator.
  "signing_key_rotated",
  "signing_key_revoked",
  // Alpha.2 T21, to every admin (REQ-PRIN-035 item 5): the local operator registered a pre-registered client, or changed one. Client ID and field names only.
  "client_registered",
  "client_changed",
] as const;
export type NoticeKind = (typeof NOTICE_KINDS)[number];
export type ActorRole = "holder" | "admin" | "local_operator" | "system";

export interface Notice {
  id: string;
  kind: NoticeKind;
  actorRole: ActorRole;
  /** True when the event was about the recipient's own account; otherwise the page says "another account" (slice 3 may resolve a display name). */
  aboutSelf: boolean;
  createdAt: Date;
  /** The signing key a key notice is about (the revoked key, or the one rotated out). */
  keyId?: string;
  /** The account a notice about another account is about: read only for a recipient who is an admin at render (REQ-PRIN-026 exception 2). */
  subjectHandle?: string;
  /** The pre-registered client a client notice is about: its ID, never its display name (REQ-CRYPT-112). */
  clientId?: string;
  /** The fields that changed, sorted and joined with `+`: `auth_method`, `name`, `redirect_uris`. For `client_changed`. */
  clientFields?: string;
}

/** The handles of every admin of the org at this moment: the recipients of a notice that goes to "every admin". */
export async function adminHandles(tx: Pick<PoolClient, "query">): Promise<string[]> {
  const { rows } = await tx.query<{ person_handle: string }>(
    "select p.person_handle from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active' order by p.person_handle",
  );
  return rows.map((r) => r.person_handle);
}

/**
 * Writes one notice per recipient, on the caller's transaction so it commits or rolls back with the change that causes it. The recipient set is fixed
 * now: an admin added later does not receive older notices.
 */
export async function notify(
  tx: Pick<PoolClient, "query">,
  n: { recipients: readonly string[]; subject: string; kind: NoticeKind; actorRole: ActorRole; at: Date; keyId?: string; clientId?: string; clientFields?: string },
): Promise<void> {
  await tx.query("select set_config('witan.notify', '1', true)");
  for (const r of new Set(n.recipients)) {
    await tx.query("insert into notices (person_handle, subject_handle, kind, actor_role, created_at, key_id, client_id, client_fields) values ($1, $2, $3, $4, $5, $6, $7, $8)", [
      r,
      n.subject,
      n.kind,
      n.actorRole,
      n.at,
      n.keyId ?? null,
      n.clientId ?? null,
      n.clientFields ?? null,
    ]);
  }
}

export class Notices {
  constructor(
    private readonly pool: Pool,
    private readonly clock: Clock,
  ) {}

  private async asRecipient<T>(handle: string, fn: (c: PoolClient) => Promise<T>): Promise<T> {
    const c = await this.pool.connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.account', $1, true)", [handle]);
      const r = await fn(c);
      await c.query("commit");
      await rollbackAndRelease(c, true);
      return r;
    } catch (e) {
      await rollbackAndRelease(c);
      throw e;
    }
  }

  async unreadFor(handle: string): Promise<Notice[]> {
    return this.asRecipient(handle, async (c) => {
      const { rows } = await c.query<{ id: string; kind: NoticeKind; actor_role: ActorRole; subject_handle: string; created_at: Date; key_id: string | null; client_id: string | null; client_fields: string | null }>(
        "select id, kind, actor_role, subject_handle, created_at, key_id, client_id, client_fields from notices where person_handle = $1 and dismissed_at is null order by created_at, id",
        [handle],
      );
      return rows.map((r) => ({
        id: r.id,
        kind: r.kind,
        actorRole: r.actor_role,
        aboutSelf: r.subject_handle === handle,
        createdAt: r.created_at,
        ...(r.key_id !== null ? { keyId: r.key_id } : {}),
        ...(r.client_id !== null ? { clientId: r.client_id } : {}),
        ...(r.client_fields !== null ? { clientFields: r.client_fields } : {}),
        ...(r.subject_handle !== handle ? { subjectHandle: r.subject_handle } : {}),
      }));
    });
  }

  /** True only when this recipient had that unread notice. Another person's notice, an unknown id and a dismissed one all give false. */
  async dismiss(handle: string, id: string): Promise<boolean> {
    return this.asRecipient(handle, async (c) => {
      const r = await c.query("update notices set dismissed_at = $3 where id = $2 and person_handle = $1 and dismissed_at is null", [handle, id, this.clock.now()]);
      return (r.rowCount ?? 0) === 1;
    });
  }

  /** Where a freshly signed-in session goes first: the notice page when it has unread notices not yet shown to this session, else straight on. */
  async interstitialFor(pageSessionId: string, handle: string, returnTo: string): Promise<string | null> {
    const shown = await this.pool.query<{ notices_shown_at: Date | null }>("select notices_shown_at from page_sessions where id = $1", [pageSessionId]);
    if (shown.rows[0]?.notices_shown_at) return null;
    if ((await this.unreadFor(handle)).length === 0) return null;
    return `/notices?return_to=${encodeURIComponent(returnTo)}`;
  }

  async markShown(pageSessionId: string): Promise<void> {
    await this.pool.query("update page_sessions set notices_shown_at = $2 where id = $1 and notices_shown_at is null", [pageSessionId, this.clock.now()]);
  }
}
