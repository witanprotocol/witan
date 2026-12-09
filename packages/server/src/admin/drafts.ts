// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The input of an admin form kept across a step-up (REQ-ADM-005 items 1 to 4, Kai K4, M2). In process memory only: a restart loses every draft and the
// page shows its `draft_expired` line. A draft belongs to one page session, by its ID, never to a handle: revoking another session of the same account
// leaves it. It is never written to a URL, a log line or a store, and never submitted by itself: the admin posts the refilled form.
import type { Clock } from "../clock.js";
import { FIELD_NAMES, type DraftKey, type FieldName, type FormKind, type KeptInput } from "./api.js";
import { randomToken } from "./forms.js";

/** The fields a draft may hold. No field of the contract is a secret; the reset tick is the one that is never kept (REQ-ADM-015). */
export type DraftField = Exclude<FieldName, "reset_tick">;
export type DraftInput = Readonly<Partial<Record<DraftField, string>>>;

const DRAFT_FIELDS: ReadonlySet<string> = new Set(FIELD_NAMES.filter((f) => f !== "reset_tick"));
export const DRAFT_TTL_MS = 30 * 60_000;
export const MAX_DRAFTS_PER_SESSION = 20;
export const MAX_DRAFT_BYTES = 16 * 1024;

interface Draft {
  kind: FormKind;
  objectRef: string;
  input: DraftInput;
  at: number;
}

export interface KeptDraft {
  kind: FormKind;
  objectRef: string;
  input: KeptInput;
}

export class DraftStore {
  private readonly bySession = new Map<string, Map<string, Draft>>();

  constructor(private readonly clock: Pick<Clock, "now">) {}

  /**
   * Keeps `input` for the page session `sessionId`, without the reset tick if one came past the type (it is never refilled). Null, keeping nothing, when
   * the input holds any other field a draft may not hold (a password, a code, a token), a value that is not one string, more than 16 KiB, or when the
   * session already holds 20 live drafts.
   */
  keep(sessionId: string, kind: FormKind, objectRef: string, input: DraftInput): DraftKey | null {
    const kept: Record<string, string> = {};
    for (const [field, value] of Object.entries(input)) {
      if (field === "reset_tick") continue;
      if (!DRAFT_FIELDS.has(field) || typeof value !== "string") return null;
      kept[field] = value;
    }
    if (Buffer.byteLength(JSON.stringify(kept), "utf8") > MAX_DRAFT_BYTES) return null;
    const now = this.clock.now().getTime();
    this.prune(now);
    const drafts = this.bySession.get(sessionId) ?? new Map<string, Draft>();
    if (drafts.size >= MAX_DRAFTS_PER_SESSION) return null;
    const key = randomToken();
    drafts.set(key, { kind, objectRef, input: kept, at: now });
    this.bySession.set(sessionId, drafts);
    return key as DraftKey;
  }

  /**
   * The draft to refill a form with, for its own session only; null when unknown, of another session, older than 30 minutes, or kept for another form
   * than `form` (REQ-ADM-005: keyed to the page session and the form, its kind and object).
   */
  get(sessionId: string, key: string, form?: { kind: FormKind; objectRef: string }): KeptDraft | null {
    const d = this.bySession.get(sessionId)?.get(key);
    if (!d) return null;
    if (form && (form.kind !== d.kind || form.objectRef !== d.objectRef)) return null;
    if (this.clock.now().getTime() - d.at > DRAFT_TTL_MS) {
      this.drop(sessionId, key);
      return null;
    }
    return { kind: d.kind, objectRef: d.objectRef, input: { ...d.input } };
  }

  /** Drops a draft at submit (REQ-ADM-005: a draft is used for one refill and one submit at most). */
  drop(sessionId: string, key: string): void {
    const drafts = this.bySession.get(sessionId);
    if (!drafts) return;
    drafts.delete(key);
    if (drafts.size === 0) this.bySession.delete(sessionId);
  }

  /** Drops every draft this page session kept for the form `kind` on `objectRef`: that form was submitted (REQ-ADM-005 item 1), whatever the outcome. */
  dropForm(sessionId: string, kind: FormKind, objectRef: string): void {
    const drafts = this.bySession.get(sessionId);
    if (!drafts) return;
    for (const [key, d] of drafts) if (d.kind === kind && d.objectRef === objectRef) drafts.delete(key);
    if (drafts.size === 0) this.bySession.delete(sessionId);
  }

  /** Drops every draft of these page sessions: they were revoked or signed out (the session revoke hook). */
  dropSessions(sessionIds: readonly string[]): void {
    for (const id of sessionIds) this.bySession.delete(id);
  }

  private prune(now: number): void {
    for (const [sessionId, drafts] of this.bySession) {
      for (const [key, d] of drafts) if (now - d.at > DRAFT_TTL_MS) drafts.delete(key);
      if (drafts.size === 0) this.bySession.delete(sessionId);
    }
  }
}
