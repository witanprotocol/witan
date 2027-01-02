// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { FACTOR_REF_SHAPE } from "./factor-ref.js";
import type { ActionId } from "./action-id.js";
import type { AuditActor, SessionKind } from "./actor.js";
import type { ActorKind, AuditRef, RefType } from "./record.js";

/**
 * The action vocabulary of REQ-AUD-070 and 071 as data, and the one validation function every record goes through (REQ-AUD-011: class M only).
 * Nothing the table does not list is accepted. A refusal names the rule and the key, never the value.
 */

/** The closed reason list of `signing_key.rotate` and `signing_key.revoke` (REQ-AUD-070). A plain attribute; the server refuses any other value. */
export const REASONS = ["key_exposed", "host_compromised", "staff_change", "precaution", "other"] as const;

/** The closed reason list of `factor.reset` (REQ-AUD-070, REQ-SEC-076 item 3, REQ-SEC-079 item 3). */
export const FACTOR_RESET_REASONS = ["factors_lost", "factors_compromised", "other"] as const;

/** The actions a grant can carry (REQ-AUTHZ-011); `agent.grant` writes them sorted and joined with `+`. */
export const GRANT_ACTION_NAMES = ["delete", "propose", "read", "reject", "supersede", "write_private"] as const;

/** The reasons verification reports (REQ-AUD-040, REQ-AUD-045), in the schema's `first_failure.reason`. */
export const VERIFY_REASONS = [
  "missing_start",
  "sequence_gap",
  "sequence_duplicate",
  "epoch_order",
  "unknown_epoch",
  "mac_mismatch",
  "head_mismatch",
  "floor_invalid",
  "below_floor",
  "kept_head_missing",
] as const;

export type Card = "1" | "?" | "+" | "*";
export interface RefDef {
  type: RefType;
  role: string;
  card: Card;
}
export interface AttrDef {
  /** `all`: required for every actor; `never`: optional; a list: required only for those actor kinds (`signing_key.rotate`). */
  requiredFor: "all" | "never" | readonly ActorKind[];
  /** A closed set. Without one, `check` holds the attribute to a strict pattern. */
  values?: readonly string[];
  check?: (v: string) => boolean;
}
export interface CountDef {
  required: boolean;
}
export interface ActionDef {
  actors: readonly ActorKind[];
  /** The session kinds a `person` actor of this action may come from. A recovery session is accepted only where listed. */
  sessions: readonly SessionKind[];
  /** For a recovery session only: the attribute value it additionally needs (`recovery_codes.issue` with `cause` `after_recovery`). */
  recoveryNeeds?: { attr: string; value: string };
  refs: readonly RefDef[];
  /** Groups of `type:role` keys of which exactly one must appear (`version.rollback` selector). */
  oneOf?: readonly (readonly string[])[];
  attrs: Readonly<Record<string, AttrDef>>;
  counts: Readonly<Record<string, CountDef>>;
  detail: readonly string[];
  detailRequired?: boolean;
  /** Present as data so the table is complete; refused by `validateEntry` while false (Kai N3, call 17, OI-32). */
  enabledInThisBuild: boolean;
  /** A rule between fields the columns above cannot state (an attribute value only for one actor kind, for example). Returns the refusal reason, or null. */
  rule?: (e: AuditEntry) => string | null;
}

const all = (values?: readonly string[], check?: (v: string) => boolean): AttrDef => ({ requiredFor: "all", ...(values ? { values } : {}), ...(check ? { check } : {}) });
const opt = (values?: readonly string[], check?: (v: string) => boolean): AttrDef => ({ requiredFor: "never", ...(values ? { values } : {}), ...(check ? { check } : {}) });

/** A strict RFC 3339 timestamp with a real calendar date, because a human types `backup_time`. */
export function isRfc3339(v: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-](\d{2}):(\d{2}))$/.exec(v);
  if (!m) return false;
  const [y, mo, d, h, mi, s] = [1, 2, 3, 4, 5, 6].map((i) => Number(m[i]));
  if (h! > 23 || mi! > 59 || s! > 59) return false;
  if (m[7] !== undefined && (Number(m[7]) > 23 || Number(m[8]) > 59)) return false;
  const t = new Date(Date.UTC(y!, mo! - 1, d!));
  return t.getUTCFullYear() === y && t.getUTCMonth() === mo! - 1 && t.getUTCDate() === d;
}
/** `agent.grant` `actions`: one or more grant actions, each once, sorted, joined with `+`. */
const isGrantActions = (v: string): boolean => {
  const parts = v.split("+");
  return parts.every((p) => (GRANT_ACTION_NAMES as readonly string[]).includes(p)) && parts.join("+") === [...new Set(parts)].sort().join("+");
};
/** `client.register` `fields`: from `auth_method`, `name` and `redirect_uris`, each once, sorted, joined with `+`. */
export const CLIENT_FIELDS = ["auth_method", "name", "redirect_uris"] as const;
const isClientFields = (v: string): boolean => {
  const parts = v.split("+");
  return parts.every((p) => (CLIENT_FIELDS as readonly string[]).includes(p)) && parts.join("+") === [...new Set(parts)].sort().join("+");
};
const isWindow = (v: string): boolean => /^[1-9][0-9]{3,4}$/.test(v) && Number(v) >= 3600 && Number(v) <= 86400;

const page: SessionKind[] = ["page"];
const mcpOrPage: SessionKind[] = ["mcp", "page"];
const subject: RefDef = { type: "person", role: "subject", card: "1" };
const factor: RefDef = { type: "factor", role: "", card: "1" };
const rd = (type: RefType, role: string, card: Card = "1"): RefDef => ({ type, role, card });

export const ACTIONS: Readonly<Record<string, ActionDef>> = {
  "audit.start": { actors: ["system"], sessions: [], refs: [], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  // The first admin, by first-run setup, in the transaction that creates the account (REQ-PRIN-017, REQ-AUD-025, OI-35). Slice 3 widens the actor.
  // The first admin, by first-run setup, or any other built-in account by an admin on the admin page (REQ-PRIN-029): `admin` for the one, `member` for the other.
  "account.create": {
    actors: ["local_operator", "person"],
    sessions: page,
    refs: [subject],
    attrs: { role: all(["admin", "member"]) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
    rule: (e) => ((e.actor.kind === "local_operator") === (e.attrs?.["role"] === "admin") ? null : "attr_value:role"),
  },
  // The one-time upgrade that seals the built-in directory (REQ-CRYPT-129 item 7): written by the server itself at start, by the cutover, never for a
  // refused upgrade. `step` is a closed list; a later upgrade adds a value, not an action.
  "deployment.upgrade": {
    actors: ["system"],
    sessions: [],
    refs: [],
    attrs: { step: all(["seal_builtin_directory"]) },
    counts: { accounts: { required: true }, groups: { required: true } },
    detail: [],
    enabledInThisBuild: true,
  },
  "deployment.restore": {
    actors: ["local_operator"],
    sessions: [],
    refs: [],
    attrs: { backup_time: all(undefined, isRfc3339), erasure_log_copy: opt(["lost"]) },
    counts: { restored_head_seq: { required: true }, floor_seq_before: { required: true }, late_entries: { required: false } },
    detail: [],
    enabledInThisBuild: true,
  },
  "action.failed": {
    actors: ["person", "local_operator", "provider_staff", "system"],
    sessions: ["mcp", "page", "recovery"],
    refs: [],
    // `failed_action` is an action name of this table other than `action.failed` and `audit.start`; checked in validateEntry.
    attrs: { failed_action: all() },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  "version.delete": {
    actors: ["person"],
    sessions: mcpOrPage,
    refs: [rd("version", "deleted", "+"), rd("scope", "")],
    attrs: {},
    counts: { withheld: { required: false } },
    detail: [],
    enabledInThisBuild: true,
  },
  // By the server only when the last confirmation of a request completes it.
  "version.restore": {
    actors: ["person", "system"],
    sessions: mcpOrPage,
    refs: [rd("version", "restored"), rd("scope", "")],
    attrs: { status: all(["published", "superseded"]) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  "version.restore_request": { actors: ["person"], sessions: mcpOrPage, refs: [rd("version", "withheld"), rd("scope", "")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "version.rollback": {
    actors: ["person"],
    sessions: mcpOrPage,
    // The table lists the version roles without a marker although a rollback names many; read as "*" (reported in builder.md).
    refs: [rd("person", "selector", "?"), rd("agent", "selector", "?"), rd("scope", "", "+"), rd("version", "withheld", "*"), rd("version", "erased", "*"), rd("version", "predecessor_withheld", "*")],
    oneOf: [["person:selector", "agent:selector"]],
    attrs: { mode: all(["withhold", "erase"]), from: opt(undefined, isRfc3339), to: opt(undefined, isRfc3339) },
    counts: { withheld: { required: false }, erased: { required: false }, returned: { required: false }, predecessors_withheld: { required: false } },
    detail: [],
    enabledInThisBuild: true,
  },
  "version.system_reject": {
    actors: ["system"],
    sessions: [],
    refs: [rd("version", "returned"), rd("scope", "target")],
    attrs: { cause: all(["source_removed", "source_withdrawn", "rollback"]) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  "version.restore_return": { actors: ["system"], sessions: [], refs: [rd("version", "returned")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "person.erase": {
    actors: ["person"],
    sessions: page,
    refs: [rd("person", "subject"), rd("version", "deleted", "*")],
    attrs: {},
    counts: { versions_to_delete: { required: false }, withheld: { required: false } },
    detail: [],
    enabledInThisBuild: true,
  },
  "account.email": {
    actors: ["person", "local_operator", "provider_staff", "system"],
    sessions: page,
    refs: [subject],
    attrs: { change: all(["set", "changed", "removed", "confirmed"]) },
    counts: {},
    detail: ["request_ref"],
    enabledInThisBuild: true,
  },
  "account.display_name": {
    actors: ["person"],
    sessions: page,
    refs: [subject],
    attrs: { change: all(["set", "changed", "removed"]) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  // The holder changes their own password (REQ-SEC-081), or sets the new password that removing the last factor needs (REQ-SEC-076 item 3).
  // It names no password, hash or length (REQ-AUD-011).
  "account.password_change": { actors: ["person"], sessions: page, refs: [subject], attrs: { cause: all(["holder", "last_factor_removed", "setup"]) }, counts: {}, detail: [], enabledInThisBuild: true },
  "account.password_disable": { actors: ["system"], sessions: [], refs: [subject], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "account.password_reenable": {
    actors: ["person", "local_operator", "provider_staff"],
    sessions: page,
    refs: [subject],
    attrs: {},
    counts: {},
    detail: ["request_ref"],
    enabledInThisBuild: true,
  },
  "factor.bind": { actors: ["person"], sessions: ["page", "recovery"], refs: [subject, factor], attrs: { kind: all(["totp", "passkey"]) }, counts: {}, detail: [], enabledInThisBuild: true },
  "factor.remove": { actors: ["person"], sessions: ["page", "recovery"], refs: [subject, factor], attrs: { kind: all(["totp", "passkey"]) }, counts: {}, detail: [], enabledInThisBuild: true },
  "factor.reset": {
    actors: ["person", "provider_staff", "local_operator"],
    sessions: page,
    refs: [subject],
    // Required for an admin and the local operator, never written for provider staff (REQ-AUD-070).
    attrs: { reason: { requiredFor: ["person", "local_operator"], values: FACTOR_RESET_REASONS } },
    rule: (e) => (e.actor.kind === "provider_staff" && e.attrs?.["reason"] !== undefined ? "attr_key:reason" : null),
    counts: { factors_removed: { required: false }, recovery_codes_removed: { required: false } },
    detail: ["request_ref"],
    enabledInThisBuild: true,
  },
  "factor.disable": { actors: ["system"], sessions: [], refs: [subject, factor], attrs: { kind: all(["totp"]) }, counts: {}, detail: [], enabledInThisBuild: true },
  "recovery_codes.issue": {
    actors: ["person"],
    sessions: ["page", "recovery"],
    recoveryNeeds: { attr: "cause", value: "after_recovery" },
    refs: [subject],
    attrs: { cause: all(["first_factor", "requested", "after_recovery"]) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  "account.recovery": { actors: ["person"], sessions: ["recovery"], refs: [subject], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "signing_key.rotate": {
    actors: ["person", "local_operator"],
    sessions: page,
    refs: [rd("signing_key", "retired"), rd("signing_key", "new", "?")],
    attrs: { reason: { requiredFor: ["person", "local_operator"], values: REASONS } },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  "signing_key.revoke": {
    actors: ["person", "local_operator"],
    sessions: page,
    refs: [rd("signing_key", "revoked"), rd("signing_key", "new", "?")],
    attrs: { was_current: all(["true", "false"]), private_part: all(["destroyed", "provider_disable_outstanding"]), reason: all(REASONS) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  "signing_key.provider_disable": {
    actors: ["provider_staff"],
    sessions: [],
    refs: [rd("signing_key", "revoked")],
    attrs: {},
    counts: {},
    detail: ["request_ref"],
    detailRequired: true,
    enabledInThisBuild: false,
  },
  "token.issue": { actors: ["person"], sessions: mcpOrPage, refs: [rd("signing_key", "")], attrs: { jti: all() }, counts: {}, detail: [], enabledInThisBuild: false },
  "setting.observation_window": {
    actors: ["person"],
    sessions: page,
    refs: [],
    attrs: { old: all(undefined, isWindow), new: all(undefined, isWindow) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  "version.approve": {
    actors: ["person"],
    sessions: mcpOrPage,
    refs: [rd("version", "published"), rd("version", "superseded", "?"), rd("scope", "target")],
    // REQ-WRT-014 item 2: written only when the confirming steward is the writer of the version.
    attrs: { self: opt(["true"]) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
  // `self` as on version.approve, for a declassification confirmed by the writer of the proposal (REQ-WRT-014 item 2).
  // `withheld`: for a hidden version that somebody asks back (REQ-SEC-053), in both actions of a source steward.
  "version.declassify": { actors: ["person"], sessions: mcpOrPage, refs: [rd("version", "pending", "?"), rd("version", "withheld", "?"), rd("scope", "source")], oneOf: [["version:pending", "version:withheld"]], attrs: { self: opt(["true"]) }, counts: {}, detail: [], enabledInThisBuild: true },
  "version.reject": { actors: ["person"], sessions: mcpOrPage, refs: [rd("version", "returned"), rd("scope", "target")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  // A source steward rejects a declassification (REQ-SEC-037, REQ-WRT-040): it never names the target scope (REQ-AUD-071, REQ-AUD-051).
  "version.declassify_reject": { actors: ["person"], sessions: mcpOrPage, refs: [rd("version", "returned", "?"), rd("version", "withheld", "?"), rd("scope", "source")], oneOf: [["version:returned", "version:withheld"]], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "version.withhold": { actors: ["system"], sessions: [], refs: [rd("version", "withheld", "+")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },

  // Slice 3, the admin page (REQ-AUD-070 and 071 as revised for BP-39). None names an account, group, scope or org by name (REQ-AUD-011).
  "account.setup_code": {
    actors: ["person", "system"],
    sessions: page,
    refs: [subject],
    attrs: { change: all(["issued", "replaced", "cancelled", "voided"]) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
    // The server itself only voids a code after failed attempts; an admin never voids one.
    rule: (e) => ((e.actor.kind === "system") === (e.attrs?.["change"] === "voided") ? null : "attr_value:change"),
  },
  "account.disable": { actors: ["person"], sessions: page, refs: [subject], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "account.enable": { actors: ["person"], sessions: page, refs: [subject], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "account.role": { actors: ["person"], sessions: page, refs: [subject], attrs: { change: all(["granted", "removed"]) }, counts: {}, detail: [], enabledInThisBuild: true },
  "account.sessions_revoke": { actors: ["person"], sessions: page, refs: [subject], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "steward.add": { actors: ["person"], sessions: page, refs: [subject, rd("scope", "")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "steward.remove": { actors: ["person"], sessions: page, refs: [subject, rd("scope", "")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "group.create": { actors: ["person"], sessions: page, refs: [rd("group", "subject")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "group.change": { actors: ["person"], sessions: page, refs: [rd("group", "subject")], attrs: { change: all(["renamed"]) }, counts: {}, detail: [], enabledInThisBuild: true },
  "group.delete": { actors: ["person"], sessions: page, refs: [rd("group", "subject")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "group.member_add": { actors: ["person"], sessions: page, refs: [rd("group", "subject"), rd("person", "member", "+")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "group.member_remove": { actors: ["person"], sessions: page, refs: [rd("group", "subject"), rd("person", "member", "+")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "scope.create": { actors: ["person"], sessions: page, refs: [rd("scope", "subject")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "scope.change": { actors: ["person"], sessions: page, refs: [rd("scope", "subject")], attrs: { change: all(["renamed", "description"]) }, counts: {}, detail: [], enabledInThisBuild: true },
  "scope.map": { actors: ["person"], sessions: page, refs: [rd("scope", "subject"), rd("group", "mapped")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "scope.unmap": { actors: ["person"], sessions: page, refs: [rd("scope", "subject"), rd("group", "mapped")], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  "agent.status": {
    actors: ["person", "system"],
    sessions: page,
    refs: [rd("agent", "subject")],
    attrs: {
      change: all(["approve", "block", "unblock", "reset"]),
      status: all(["approved", "blocked", "new"]),
      cause: { requiredFor: ["system"], values: ["metadata_changed"] },
    },
    counts: { grants_removed: { required: false } },
    detail: [],
    enabledInThisBuild: true,
    // The server only resets (REQ-PRIN-022), with its cause and count; an admin approves, blocks or unblocks, with neither.
    rule: (e) => {
      const system = e.actor.kind === "system";
      if (system !== (e.attrs?.["change"] === "reset")) return "attr_value:change";
      if (!system && e.attrs?.["cause"] !== undefined) return "attr_key:cause";
      if (!system && e.counts?.["grants_removed"] !== undefined) return "count_key:grants_removed";
      const expected: Record<string, string> = { approve: "approved", block: "blocked", unblock: "" };
      const change = e.attrs?.["change"] ?? "";
      if (expected[change] && e.attrs?.["status"] !== expected[change]) return "attr_value:status";
      // An unblock returns the entry to its status before the block (REQ-AUTHZ-044 item 5); a reset keeps a block and otherwise makes it new.
      if ((change === "unblock" || change === "reset") && e.attrs?.["status"] === (change === "unblock" ? "blocked" : "approved")) return "attr_value:status";
      return null;
    },
  },
  "agent.grant": {
    actors: ["person"],
    sessions: page,
    refs: [rd("agent", "subject"), rd("scope", "selector", "?")],
    attrs: {
      effect: all(["allow", "deny"]),
      change: all(["added", "removed"]),
      selector: all(["private", "groups", "org", "scope"]),
      actions: all(undefined, isGrantActions),
    },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
    // The scope reference is there exactly for the selector `scope`.
    rule: (e) => (((e.refs ?? []).some((r) => r.type === "scope") === (e.attrs?.["selector"] === "scope")) ? null : "ref_role:scope:selector"),
  },
  "setting.org_name": { actors: ["person"], sessions: page, refs: [], attrs: {}, counts: {}, detail: [], enabledInThisBuild: true },
  // The local operator registers a pre-registered client or changes one (REQ-PRIN-035). Names no display name, redirect URI or host (REQ-AUD-011).
  "client.register": {
    actors: ["local_operator"],
    sessions: [],
    refs: [rd("agent", "subject")],
    attrs: { change: all(["added", "changed"]), fields: opt(undefined, isClientFields), level: all(["A1", "A2", "A3", "A4"]) },
    counts: { redirect_uris: { required: true } },
    detail: [],
    enabledInThisBuild: true,
    // `fields` is written for a change, and for nothing else.
    rule: (e) => ((e.attrs?.["change"] === "changed") === (e.attrs?.["fields"] !== undefined) ? null : e.attrs?.["change"] === "changed" ? "attr_missing:fields" : "attr_key:fields"),
  },
  // The local operator reads the read audit (REQ-CRYPT-131): whose, when limited to one person, and the range, when limited to one; never how much it found.
  "read_audit.read": {
    actors: ["local_operator"],
    sessions: [],
    refs: [rd("person", "subject", "?")],
    attrs: { from: opt(undefined, isRfc3339), to: opt(undefined, isRfc3339) },
    counts: {},
    detail: [],
    enabledInThisBuild: true,
  },
};

/** What a caller hands to `append`: the action's whole entry, before any split over records. The actor is an `AuditActor` of `actor.ts`. */
export interface AuditEntry {
  /** The action's ID. Absent: `append` mints one. Caused records (a system return, `action.failed`) carry the causing action's ID. */
  actionId?: ActionId;
  action: string;
  actor: AuditActor;
  refs?: readonly AuditRef[];
  attrs?: Readonly<Record<string, string>>;
  counts?: Readonly<Record<string, number>>;
  /** Sealed into `detail`. This build writes none (call 8). */
  detail?: Readonly<Record<string, string>>;
}

export class AuditInputRefused extends Error {
  /** The rule and the key (never the value), for example `attr_value:kind`. */
  readonly reason: string;
  constructor(reason: string) {
    super(`audit entry refused: ${reason}`);
    this.reason = reason;
  }
}

export const ATTR_VALUE_PATTERN = /^[A-Za-z0-9._:+-]{1,128}$/;
const hasControl = (s: string): boolean => [...s].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f);
const MAX_ID = 2048;
const MAX_DETAIL_VALUE = 1000;

const refKey = (r: { type: string; role: string }): string => `${r.type}:${r.role}`;

/**
 * Throws `AuditInputRefused` on any action, actor kind, session kind, reference, role, cardinality, attribute key or value, count or detail key
 * the table does not list. Cardinality is checked over the whole action (a split over records happens after, in `append`).
 */
export function validateEntry(e: AuditEntry): void {
  const def = ACTIONS[e.action];
  if (!def) throw new AuditInputRefused("action_unknown");
  if (!def.enabledInThisBuild) throw new AuditInputRefused(`action_not_enabled:${e.action}`);
  const a = e.actor;
  if (!def.actors.includes(a.kind)) throw new AuditInputRefused(`actor_kind:${e.action}`);
  if (hasControl(a.actor) || a.actor.length > 256 || hasControl(a.agent) || a.agent.length > MAX_ID) throw new AuditInputRefused("actor_value");
  if (a.kind === "person" || a.kind === "provider_staff") {
    if (a.actor === "") throw new AuditInputRefused("actor_value");
  } else if (a.kind === "system") {
    if (a.actor !== "" || a.agent !== "") throw new AuditInputRefused("actor_value");
  } else if (a.localShape === "empty" ? a.actor !== "" : a.actor === "") {
    throw new AuditInputRefused("actor_value");
  }
  const attrs = e.attrs ?? {};
  if (a.kind === "person" && e.action !== "action.failed") {
    if (!def.sessions.includes(a.session)) throw new AuditInputRefused(`session:${e.action}`);
    if (a.session === "recovery" && def.recoveryNeeds && attrs[def.recoveryNeeds.attr] !== def.recoveryNeeds.value) throw new AuditInputRefused(`session:${e.action}`);
  }

  // References: type, role and cardinality.
  const refs = e.refs ?? [];
  const counted = new Map<string, number>();
  for (const r of refs) {
    if (typeof r.id !== "string" || r.id.length < 1 || r.id.length > MAX_ID || hasControl(r.id)) throw new AuditInputRefused("ref_id");
    if (r.type === "factor" && !FACTOR_REF_SHAPE.test(r.id)) throw new AuditInputRefused("ref_id");
    const k = refKey(r);
    if (!def.refs.some((d) => refKey(d) === k)) throw new AuditInputRefused(`ref_role:${k}`);
    counted.set(k, (counted.get(k) ?? 0) + 1);
  }
  for (const d of def.refs) {
    const n = counted.get(refKey(d)) ?? 0;
    const grouped = def.oneOf?.some((g) => g.includes(refKey(d))) ?? false;
    if (!grouped && (d.card === "1" || d.card === "+") && n === 0) throw new AuditInputRefused(`ref_missing:${refKey(d)}`);
    if ((d.card === "1" || d.card === "?") && n > 1) throw new AuditInputRefused(`ref_count:${refKey(d)}`);
  }
  for (const g of def.oneOf ?? []) {
    const n = g.reduce((s, k) => s + (counted.get(k) ?? 0), 0);
    if (n === 0) throw new AuditInputRefused(`ref_missing:${g.join("|")}`);
    if (n > 1) throw new AuditInputRefused(`ref_count:${g.join("|")}`);
  }

  // Attributes: keys, class, closed set or strict pattern.
  for (const [k, v] of Object.entries(attrs)) {
    const d = def.attrs[k];
    if (!d) throw new AuditInputRefused(`attr_key:${k.slice(0, 32)}`);
    if (typeof v !== "string" || !ATTR_VALUE_PATTERN.test(v)) throw new AuditInputRefused(`attr_value:${k}`);
    if (d.values && !d.values.includes(v)) throw new AuditInputRefused(`attr_value:${k}`);
    if (d.check && !d.check(v)) throw new AuditInputRefused(`attr_value:${k}`);
  }
  for (const [k, d] of Object.entries(def.attrs)) {
    const required = d.requiredFor === "all" || (Array.isArray(d.requiredFor) && d.requiredFor.includes(a.kind));
    if (required && !(k in attrs)) throw new AuditInputRefused(`attr_missing:${k}`);
  }
  if (e.action === "action.failed") {
    const f = attrs.failed_action;
    if (f === undefined || f === "action.failed" || f === "audit.start" || !(f in ACTIONS)) throw new AuditInputRefused("attr_value:failed_action");
  }

  // Counts.
  const counts = e.counts ?? {};
  for (const [k, v] of Object.entries(counts)) {
    if (!def.counts[k]) throw new AuditInputRefused(`count_key:${k.slice(0, 32)}`);
    if (!Number.isSafeInteger(v) || v < 0) throw new AuditInputRefused(`count_value:${k}`);
  }
  for (const [k, d] of Object.entries(def.counts)) if (d.required && !(k in counts)) throw new AuditInputRefused(`count_missing:${k}`);

  // Detail keys (this build writes none; the shape is checked so the hosted profile can).
  const detail = e.detail ?? {};
  for (const [k, v] of Object.entries(detail)) {
    if (!def.detail.includes(k)) throw new AuditInputRefused(`detail_key:${k.slice(0, 32)}`);
    if (typeof v !== "string" || v.length < 1 || v.length > MAX_DETAIL_VALUE) throw new AuditInputRefused(`detail_value:${k}`);
  }
  if (def.detailRequired) for (const k of def.detail) if (!(k in detail)) throw new AuditInputRefused(`detail_missing:${k}`);

  const broken = def.rule?.(e);
  if (broken) throw new AuditInputRefused(broken);
}
