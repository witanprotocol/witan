// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin services contract of slice 3 (plan Task 0). The admin pages (src/web/admin/) call only this interface, so they can be built against fakes;
// the services of Tasks 5 to 14 implement it. Only closed keys cross it, never free text the page would show (Uma B2, #277 item 2). Changing this file
// needs the agreement of the tracks that build on it.
import type { ChainHead, VerifyResult } from "../audit/schema-types.js";
import type { PersonHandle } from "../directory/types.js";

export type { PersonHandle };

/** A group ID, a scope ID, an agent registry entry's random reference and a signing key ID: the identifiers REQ-ADM-004 lets a path or form carry. */
export type GroupId = string & { readonly __brand: "GroupId" };
export type ScopeId = string & { readonly __brand: "ScopeId" };
export type AgentRef = string & { readonly __brand: "AgentRef" };
export type SigningKeyId = string & { readonly __brand: "SigningKeyId" };
/** A single-use admin form token (REQ-SEC-049, REQ-ADM-003). The page puts it in a hidden field; the server stores only its hash. */
export type FormToken = string & { readonly __brand: "FormToken" };
/** The key of a server-side draft kept across a step-up (REQ-ADM-005). */
export type DraftKey = string & { readonly __brand: "DraftKey" };
/** An integrity alert row's ID (REQ-ADM-051). */
export type AlertId = string & { readonly __brand: "AlertId" };

declare const adminActorBrand: unique symbol;
/** The signed-in admin of a request. Built only by the route wrapper's real resolver (`src/admin/actor.ts`, Task 2); every action checks it again. */
export interface AdminActor {
  readonly [adminActorBrand]: true;
  readonly handle: PersonHandle;
  /** The stored row ID of the page session (never the cookie value): forms and drafts are bound to it. */
  readonly pageSessionId: string;
}

// ---- Closed keys ---------------------------------------------------------------------------------------------------------------------------------

/** Done lines (Uma's copy deck section 7.2, without the two form lines below, and `display_name_removed`). */
export const DONE_KEYS = [
  "setup_cancelled",
  "factors_reset",
  "password_reenabled",
  "signed_out",
  "account_off",
  "account_on",
  "roles_saved",
  "admin_role_changed",
  "display_name_saved",
  "display_name_removed",
  "group_created",
  "group_renamed",
  "members_added",
  "member_removed",
  "group_deleted",
  "scope_created",
  "scope_saved",
  "group_mapped",
  "group_unmapped",
  "steward_added",
  "steward_removed",
  "agent_approved",
  "access_saved",
  "access_unchanged",
  "agent_blocked",
  "agent_unblocked",
  "alert_seen",
  "org_renamed",
  "window_raised",
  "window_lowered",
  "key_rotated",
  "key_revoked",
  "key_revoked_rotate_org",
] as const;
export type DoneKey = (typeof DONE_KEYS)[number];

/** Status lines of a form page, not results of an action (REQ-ADM-005). */
export const FORM_LINE_KEYS = ["stepped", "draft_expired"] as const;
export type FormLineKey = (typeof FORM_LINE_KEYS)[number];

/** Page-level refusals; each page renders them ending "Nothing was changed." */
export const REFUSAL_KEYS = [
  "last_admin",
  "role_before_setup",
  "steward_not_member",
  "setup_code_set_up",
  "erasing",
  "group_in_use",
  "preset_not_allowed",
  "blocked_widening",
  "blocked_new",
  "conflicting_choices",
  "unknown_option",
  "check_running",
  "self_disable",
  "not_readable",
] as const;
export type RefusalKey = (typeof REFUSAL_KEYS)[number];

/** Field errors, shown in the error summary and next to the field, with the input kept. */
export const FIELD_ERROR_KEYS = [
  "name_empty",
  "name_bad_char",
  "name_too_long",
  "name_taken",
  "group_name_taken",
  "group_gone",
  "scope_name_taken",
  "name_reserved",
  "window_range",
  "reason_missing",
  "reset_tick_missing",
  "heads_invalid",
  "heads_too_many",
  "people_none",
] as const;
export type FieldErrorKey = (typeof FIELD_ERROR_KEYS)[number];

/** A warning step before a save (REQ-ADM-042 for `a3_a4_widening`, REQ-PRIN-031 item 4 for `no_admin_factor`, REQ-PRIN-026 item 5 for `display_name_shared`). */
export const WARNING_KEYS = ["a3_a4_widening", "no_admin_factor", "display_name_shared"] as const;
export type WarningKey = (typeof WARNING_KEYS)[number];
/** What a save opens on shared scopes, from the stored access and the result of the save: every new allow, and every deny it removes. */
export interface SharedWidening {
  allowed: GrantCell[];
  noLongerDenied: GrantCell[];
}
/** What a new display name is also: this person's own sign-in name, another person's (which one), the display name of others (how many, and one of them). */
export interface NameClash {
  ownSignIn: boolean;
  signInOf?: string;
  others?: { count: number; first: string };
}
/** A warning with what its page must list. */
export type Warned = { warning: "no_admin_factor" } | { warning: "display_name_shared"; clash: NameClash } | { warning: "a3_a4_widening"; shared: SharedWidening };

/** The fields a field error can name. */
export const FIELD_NAMES = ["name", "display_name", "group_name", "description", "reason", "reset_tick", "window_hours", "heads", "term", "people"] as const;
export type FieldName = (typeof FIELD_NAMES)[number];

/**
 * The choices of a form a step-up keeps with its text (REQ-ADM-005 item 1, Quinn Q1): the groups ticked at account creation, the roles, the access mode
 * of an approval, the grant cells (each deny and unset too), the earlier grants to give again and the people ticked to join a group.
 */
export interface KeptChoices {
  readonly groups?: readonly string[];
  /** The handles ticked in the add-people form of a group (with the search `term`, a text field). */
  readonly members?: readonly string[];
  readonly admin?: boolean;
  readonly stewardOf?: readonly string[];
  readonly access?: AccessOption;
  readonly cells?: readonly GrantSetting[];
  readonly giveAgain?: readonly GrantCell[];
}

/** The admin's own entries, given back to the page after a field error or a step-up so it can show them again. Never a secret (REQ-ADM-005 item 2). */
export type KeptInput = Readonly<Partial<Record<FieldName, string>>> & KeptChoices;

/**
 * The kind of every admin form. A form token is bound to its kind and object (REQ-SEC-049), and the freshness table of Task 2 (REQ-SEC-048) is keyed by
 * the action this kind performs.
 */
export const FORM_KINDS = [
  "account.create",
  "account.setup_code",
  "account.setup_code_cancel",
  "account.disable",
  "account.enable",
  "account.roles",
  "account.display_name",
  "account.sessions_revoke",
  "account.password_reenable",
  "account.reset",
  "group.create",
  "group.rename",
  "group.delete",
  "group.member_add",
  "group.member_remove",
  "scope.create",
  "scope.rename",
  "scope.describe",
  "scope.map",
  "scope.unmap",
  "steward.add",
  "steward.remove",
  "agent.approve",
  "agent.grants",
  "agent.give_again",
  "agent.block",
  "agent.unblock",
  "setting.window",
  "setting.org_name",
  "key.rotate",
  "key.revoke",
] as const;
export type FormKind = (typeof FORM_KINDS)[number];

/** Reason list of `factor.reset` (REQ-AUD-070). */
export const FACTOR_RESET_REASONS = ["factors_lost", "factors_compromised", "other"] as const;
export type FactorResetReason = (typeof FACTOR_RESET_REASONS)[number];
/** Reason list of `signing_key.rotate` and `signing_key.revoke` (REQ-AUD-070). */
export const SIGNING_KEY_REASONS = ["key_exposed", "host_compromised", "staff_change", "precaution", "other"] as const;
export type SigningKeyReason = (typeof SIGNING_KEY_REASONS)[number];

// ---- Results -------------------------------------------------------------------------------------------------------------------------------------

/** The result of every admin action (Uma B2, #277 item 2). */
export type AdminResult<T = undefined> =
  | { kind: "done"; line: DoneKey; value?: T }
  /** Not fresh: the page sends the admin to step-up; the form stays unused and the input is kept under `draftKey` (REQ-ADM-005). */
  | { kind: "stepup"; draftKey: DraftKey }
  /** Every factor is held (REQ-SEC-077 item 4): refused at once, never sent to step-up. `until` is an ISO 8601 time. */
  | { kind: "held"; until: string }
  /** No active second factor: the fixed "Add a second factor first" page. */
  | { kind: "no_factor" }
  /** A warning step; the second POST uses the new single-use token and everything is computed again at commit (Kai M9). `draftKey` keeps the input for the way back to the form. */
  | ({ kind: "confirm"; token: FormToken; draftKey: DraftKey } & Warned)
  | { kind: "invalid"; fields: Partial<Record<FieldName, FieldErrorKey>>; input: KeptInput }
  /** The object changed since the form was shown, or the form was already sent (REQ-SEC-049). The page shows the object's current state. */
  | { kind: "stale"; why: "changed" | "used"; current?: unknown }
  /** A token of another session, kind or object: the existing forbidden page. */
  | { kind: "forbidden" }
  /** The actor is no longer an enabled admin when the action commits (REQ-SEC-082 item 1): the one fixed not-an-admin page, nothing changed. */
  | { kind: "not_admin" }
  | { kind: "refused"; reason: RefusalKey }
  /** The key service or the database is not serving. */
  | { kind: "unavailable" };

/** The class of a request to an admin path (REQ-SEC-082 items 2 and 3), decided before any lookup: one fixed answer per class that is not `admin`. */
export type AdminAccess =
  | { kind: "admin"; actor: AdminActor }
  | { kind: "signed_out" }
  | { kind: "binding" }
  | { kind: "recovery" }
  | { kind: "not_admin" }
  | { kind: "unavailable" };

// ---- Shared shapes of the read models ------------------------------------------------------------------------------------------------------------

/** An account as other screens name it. `name` is opened from the person record at render; an unreadable record shows only its handle. */
export type AccountRef = { handle: PersonHandle; name: string; unreadable?: undefined } | { handle: PersonHandle; unreadable: true };

/** A group as every screen names it (REQ-ADM-020, 021): `name` null for a group whose name fails to open (shown as unknown). */
export interface GroupRef {
  id: GroupId;
  name: string | null;
  /** Lower-case Crockford base32, at least 4 characters, computed at render (REQ-ADM-021). */
  shortRef: string;
  members: number;
  /** Another group of the org has a name with the same key form (REQ-ADM-020, last sentence). */
  sameName: boolean;
}

/** A scope by name (null when its sealed name fails to open). */
export interface ScopeRef {
  id: ScopeId;
  name: string | null;
  kind: "org" | "group";
}

/** The forms a read model offers, each with its own single-use token bound to the generation shown. A missing kind is an action not offered. */
export type Forms<K extends FormKind> = Partial<Record<K, FormToken>>;

// ---- Shell ----------------------------------------------------------------------------------------------------------------------------------------

/** Banners of every admin screen (REQ-ADM-006). */
export interface Banners {
  testBuild: boolean;
  /** ISO 8601 time the write pause ends, while one is in force (REQ-SEC-071 item 8). */
  writePauseUntil?: string;
}

/** The change status under the navigation (Uma section 3.3), worked out at render from the page session and the record. */
export type ChangeStatus =
  | { state: "fresh"; until: string }
  | { state: "not_fresh" }
  | { state: "held"; until: string }
  | { state: "no_factor" }
  | { state: "factor_off" };

/** What the shell shows of the signed-in admin: the name for "Signed in as" and the change status. Both come from one open of the actor's record. */
export interface ShellStatus {
  name: string;
  status: ChangeStatus;
}

// ---- Overview (REQ-ADM-007, 016; Uma section 4) ---------------------------------------------------------------------------------------------------

/** One entry of the overview, in Uma's order 1 to 15. Entry 10 (a configured channel that cannot reach accounts) is not built: no channel exists. */
export type OverviewEntry =
  | { kind: "unseen_alerts"; count: number }
  | { kind: "unreadable_account"; handle: PersonHandle }
  | { kind: "broken_scope"; scope: ScopeRef }
  | { kind: "revoked_key_waiting"; keyId: SigningKeyId }
  | { kind: "new_agents"; count: number }
  | { kind: "reset_agents"; count: number }
  | { kind: "no_steward_pending"; scope: ScopeRef; count: number }
  | { kind: "no_factor"; account: AccountRef; role: "admin" | "steward" }
  | { kind: "no_channel" }
  | { kind: "sole_admin"; operatorCommand: boolean }
  | { kind: "password_disabled"; account: AccountRef }
  | { kind: "failures"; account: AccountRef; count: number }
  | { kind: "setup_code_ended"; account: AccountRef }
  | { kind: "window_pending"; hours: number; at: string };

export const CHECKLIST_STEPS = ["own_factor", "accounts", "second_admin", "groups_scopes", "agents"] as const;
export type ChecklistStep = (typeof CHECKLIST_STEPS)[number];

export interface Overview {
  entries: OverviewEntry[];
  /** Present only on a fresh install (one account, no groups, no scopes; Uma 4.3). */
  checklist?: { step: ChecklistStep; done: boolean }[];
}

// ---- Accounts (REQ-ADM-010 to 016) ----------------------------------------------------------------------------------------------------------------

/** What the list and the account screen may show (REQ-ADM-010): never the length flag, credential names, bind times, recovery code count or last sign-in. */
export type AccountSummary =
  | {
      readable: true;
      handle: PersonHandle;
      name: string;
      /** The name colleagues see (REQ-PRIN-026); absent when the account has none. */
      displayName?: string;
      admin: boolean;
      stewardOf: ScopeRef[];
      status: "enabled" | "disabled";
      awaitingSetup: boolean;
      passwordDisabled: boolean;
      factors: { totp: number; passkey: number };
      totpDisabled: boolean;
      /** End of a hold of REQ-SEC-077 item 4 or REQ-SEC-080 items 4 and 5. */
      holdUntil?: string;
      /** REQ-ADM-012: present only at 10 or more. */
      failures?: number;
    }
  | { readable: false; handle: PersonHandle; admin: boolean; stewardOf: ScopeRef[]; status: "enabled" | "disabled" | "unknown" };

export interface AccountList {
  accounts: AccountSummary[];
  /** 1-based page of 50 (plan open question 6). */
  page: number;
  pages: number;
  forms: Forms<"account.create">;
}

export interface AccountSearch {
  /** At most 20; `more` when the term matched more. */
  matches: AccountSummary[];
  more: boolean;
}

export type AccountActionKind = Extract<
  FormKind,
  | "account.setup_code"
  | "account.setup_code_cancel"
  | "account.disable"
  | "account.enable"
  | "account.roles"
  | "account.display_name"
  | "account.sessions_revoke"
  | "account.password_reenable"
  | "account.reset"
>;

export interface AccountDetail {
  account: AccountSummary;
  /** The viewing admin's own account. */
  own: boolean;
  /** Setup state of an account awaiting setup (REQ-PRIN-029): a live code with its expiry, or none (ended, voided or cancelled). */
  setup?: { code: "live"; expires: string } | { code: "none" };
  groups: GroupRef[];
  /** The only enabled admin whose record opens (REQ-PRIN-031 item 3): its admin role and turn-off are not offered. */
  lastAdmin: boolean;
  /** The REQ-SEC-079 command exists in this build (Uma N3). */
  operatorCommand: boolean;
  /** Offered actions with their tokens (REQ-ADM-013); the server refuses the others if posted. */
  forms: Forms<AccountActionKind>;
}

/** The setup code, returned once in the creating or reissuing POST's response (REQ-ADM-014). Never stored outside its sealed hash. */
export interface SetupCodeIssued {
  handle: PersonHandle;
  /** 16 Crockford base32 characters in four groups. */
  code: string;
  expires: string;
}

// ---- Groups and scopes (REQ-ADM-020 to 022, 030, 031) --------------------------------------------------------------------------------------------

export interface GroupList {
  groups: (GroupRef & { mappedTo: ScopeRef[] })[];
  forms: Forms<"group.create">;
}

export interface GroupDetail {
  group: GroupRef;
  members: AccountRef[];
  mappedTo: ScopeRef[];
  forms: Forms<"group.rename" | "group.delete" | "group.member_add">;
  /** One removal form per member (act at once, Uma 8.3). */
  removeForms: Partial<Record<PersonHandle, FormToken>>;
}

export interface StewardView {
  account: AccountRef;
  /** A steward role whose holder is not a current member (REQ-PRIN-032 item 3). */
  inactive?: "not_member" | "disabled" | "unreadable";
}

export interface ScopeSummary {
  scope: ScopeRef;
  groups: GroupRef[];
  stewards: StewardView[];
  /** A mapped group cannot be evaluated (REQ-SEC-012). */
  broken: boolean;
  /** Pending versions, only where the scope has no effective steward (REQ-WRT-050, REQ-AUTHZ-031 exception 1). */
  pendingWithoutSteward?: number;
}

export interface ScopeList {
  scopes: ScopeSummary[];
  forms: Forms<"scope.create">;
}

export interface ScopeDetail extends ScopeSummary {
  description: string | null;
  /** The groups the map form offers (those that do not read the scope yet), by name; read with the generations the form binds. */
  mapChoices: GroupRef[];
  forms: Forms<"scope.rename" | "scope.describe" | "scope.map" | "steward.add">;
  unmapForms: Partial<Record<GroupId, FormToken>>;
  stewardRemoveForms: Partial<Record<PersonHandle, FormToken>>;
}

/** A new group scope, optionally with a group: an existing one or a new one created under the same `action_id` (REQ-ADM-022). */
export interface ScopeCreateInput {
  name: string;
  description?: string;
  group?: { existing: GroupId } | { newName: string };
}

// ---- Agents (REQ-ADM-040 to 043) ------------------------------------------------------------------------------------------------------------------

/** The grantable actions of `agent_grants.actions` (REQ-AUTHZ-010). */
export const GRANT_ACTIONS = ["read", "write_private", "propose", "supersede", "reject", "delete"] as const;
export type GrantAction = (typeof GRANT_ACTIONS)[number];
export type GrantSelector = { kind: "private" } | { kind: "groups" } | { kind: "org" } | { kind: "scope"; scopeId: ScopeId };
export interface GrantCell {
  selector: GrantSelector;
  action: GrantAction;
  effect: "allow" | "deny";
}
/** One cell of a save: `unset` removes the cell's grant. */
export interface GrantSetting {
  selector: GrantSelector;
  action: GrantAction;
  effect: "allow" | "deny" | "unset";
}

export type AgentLevel = "A1" | "A2" | "A3" | "A4";
/** What gives A3 or A4 (REQ-ADM-040, REQ-PRIN-012). */
export type AgentLevelReason = "dynamic_registration" | "loopback_only" | "redirect_other_origin" | "loopback_and_other";
export type AgentMethod = "private_key_jwt" | "none" | "secret";
export type AgentRegistration = "cimd" | "preregistered" | "dcr";

export interface AgentSummary {
  ref: AgentRef;
  /**
   * The client ID: for a client ID metadata document client, the document's full address, which tells two agents of one host apart (Uma M1). Shown as
   * text, never inside an attribute (REQ-ADM-002 item 4).
   */
  address: string;
  registration: AgentRegistration;
  /** Shown as text, never inside an attribute (REQ-ADM-002 item 4). */
  clientHost: string;
  /** Hosts with their port where not the scheme's default. */
  redirectHosts: string[];
  /** Chosen by the agent, marked as such (REQ-PRIN-013): its metadata document's `client_name`, or a pre-registered client's name. */
  displayName?: string;
  status: "new" | "approved" | "blocked";
  /** Reset under REQ-PRIN-022, not yet approved again. */
  reset: boolean;
  level: AgentLevel;
  levelReason?: AgentLevelReason;
}

export interface AgentDetail {
  agent: AgentSummary;
  /** The entry's generation, which its forms are bound to (REQ-SEC-049): a step-up draft of the approval is shown again only at this generation (REQ-ADM-005 item 6). */
  generation: number;
  method: AgentMethod;
  registration: AgentRegistration;
  /** The client ID metadata document URL, as text only. */
  metadataUrl?: string;
  /** For a reset entry: the earlier and the new method and hosts (REQ-ADM-041). */
  before?: { method: AgentMethod; redirectHosts: string[] };
  now?: { method: AgentMethod; redirectHosts: string[] };
  /** Grants held before the reset, offered as "Give again" (REQ-ADM-041). */
  earlierGrants: GrantCell[];
  grants: GrantCell[];
  /** Selectors of the access matrix: private, groups, org and each group scope. */
  selectors: { selector: GrantSelector; scope?: ScopeRef }[];
  /** A blocked entry: the status an unblock returns it to (REQ-AUTHZ-044 item 5). */
  returnsTo?: "new" | "approved";
  presetAllowed: boolean;
  forms: Forms<"agent.approve" | "agent.grants" | "agent.give_again" | "agent.block" | "agent.unblock">;
}

/** How the approval form sets access (REQ-ADM-042): the new-agent defaults only, the preset, or every cell one by one. */
export type AccessOption = "personal" | "preset" | "choose";
export const ACCESS_OPTIONS: readonly AccessOption[] = ["personal", "preset", "choose"];

/** What an approval form submits (REQ-AUTHZ-044 item 6.6): the option it names, every cell it shows, and the earlier grants ticked to give again. */
export interface AgentApproveInput {
  /** The option named; null for one the page does not offer, which the server refuses (`unknown_option`) only after the stale checks of item 6.7. */
  access: AccessOption | null;
  cells: GrantSetting[];
  giveAgain: GrantCell[];
}

// ---- Alerts (REQ-ADM-051, REQ-CRYPT-130) ----------------------------------------------------------------------------------------------------------

/** A subject only where REQ-CRYPT-130 item 1 allows one; an alert about an item version has none. */
export type AlertSubject =
  | { type: "person"; account: AccountRef | null }
  | { type: "group"; group: GroupRef }
  | { type: "signing_key"; keyId: SigningKeyId }
  | { type: "audit_seq"; seq: number };

export interface AlertView {
  id: AlertId;
  /** A kind of the closed list of Task 5. */
  kind: string;
  firstAt: string;
  lastAt: string;
  count: number;
  subject?: AlertSubject;
  /** For an alert derived from a live condition (REQ-CRYPT-130 item 6). */
  live?: "holds" | "cleared";
  seen: boolean;
}

// ---- Audit (REQ-ADM-060, 061, REQ-AUD-051) --------------------------------------------------------------------------------------------------------

export const AUDIT_ACTION_GROUPS = ["accounts", "factors", "groups_scopes", "agents", "versions", "settings_keys", "server"] as const;
export type AuditActionGroup = (typeof AUDIT_ACTION_GROUPS)[number];

export interface AuditFilters {
  group?: AuditActionGroup;
  /** An exact person handle, actor or subject (REQ-ADM-011). */
  handle?: string;
  /** ISO 8601 dates. */
  from?: string;
  to?: string;
}

export interface AuditPageQuery {
  /** A sealed cursor bound to the page session and the filters (REQ-AUD-051 item 1). */
  cursor?: string;
  filters: AuditFilters;
}

export type AuditRefView =
  | { type: "person"; role: string; account: AccountRef }
  | { type: "scope"; role: string; scope: ScopeRef }
  | { type: "group"; role: string; group: GroupRef }
  | { type: "version"; role: string; scope: ScopeRef }
  /**
   * A registry entry: its client ID and, when there is one, its name, read at render (Uma M1). `given` marks a name an administrator gave when
   * registering the client, not one the agent chose (Uma N1). `ref` is the entry's reference in its agent page's path, absent when the client is no longer
   * registered (Remy I-2).
   */
  | { type: "agent"; role: string; address: string; name?: string; given?: true; ref?: string }
  | { type: "other"; refType: string; role: string; id: string };

export interface AuditEntryView {
  time: string;
  actionId: string;
  /**
   * `scope` is the place of an `agent.grant` on a scope, so each grant of an approval is shown with its own place (Quinn Q2). `refs` are the references of
   * the action's own records, of those in the entry's `refs`: its sentence names these.
   */
  actions: { action: string; actorKind: string; actor?: AccountRef; agent?: string; attrs: Record<string, string[]>; scope?: ScopeRef; refs: AuditRefView[] }[];
  /** References the viewer may read, with names opened at render; the hidden ones are the single marker (REQ-AUD-051 item 3). */
  refs: AuditRefView[];
  hasHidden: boolean;
  counts?: Record<string, number>;
}

export type AuditPage =
  | { kind: "page"; entries: AuditEntryView[]; newer?: string; older?: string }
  /** A cursor of another session, kind or filters, or expired: "This page of the list is out of date." */
  | { kind: "invalid_cursor" };

// ---- Settings and keys (REQ-ADM-070, 071) ---------------------------------------------------------------------------------------------------------

export interface SettingsView {
  window: { hours: number; pending?: { hours: number; at: string } };
  orgName: string | null;
  facts: {
    keyOwnership: string;
    erasureBound: string;
    outOfBandChannel: boolean;
    accessTokenMinutes: number;
    sessionHours: number;
    confirmationLinkMinutes: number;
    dynamicRegistration: boolean;
    keyServiceServing: boolean;
  };
  forms: Forms<"setting.window" | "setting.org_name">;
}

export interface SigningKeyView {
  keyId: SigningKeyId;
  state: "current" | "retired";
}

export interface KeyList {
  keys: SigningKeyView[];
  forms: Forms<"key.rotate">;
  revokeForms: Partial<Record<SigningKeyId, FormToken>>;
}

// ---- The services ---------------------------------------------------------------------------------------------------------------------------------

export interface AdminServices {
  /** Sorts a request into its class before any lookup of the path's identifier (REQ-SEC-082 items 2 and 3). */
  access(sessionCookie: string): Promise<AdminAccess>;
  banners(): Promise<Banners>;
  changeStatus(actor: AdminActor): Promise<ShellStatus>;
  overview(actor: AdminActor): Promise<Overview>;
  accounts: {
    list(actor: AdminActor, q: { page: number }): Promise<AccountList>;
    /** A POST: the term is carried only in the body (REQ-ADM-004). */
    search(actor: AdminActor, term: string): Promise<AccountSearch>;
    /** Exact full handle, spaces and case ignored, no prefix (REQ-ADM-011). */
    byHandle(actor: AdminActor, text: string): Promise<PersonHandle | null>;
    detail(actor: AdminActor, handle: PersonHandle): Promise<AccountDetail | null>;
    /** `displayName` is absent when the field was left empty; one that another account shows, or that is a sign-in name, is asked about first (REQ-PRIN-026 item 5). */
    create(actor: AdminActor, token: FormToken, input: { name: string; displayName?: string; groups: GroupId[] }): Promise<AdminResult<SetupCodeIssued>>;
    issueSetupCode(actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult<SetupCodeIssued>>;
    cancelSetupCode(actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult>;
    disable(actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult>;
    enable(actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult>;
    saveRoles(actor: AdminActor, token: FormToken, handle: PersonHandle, input: { admin: boolean; stewardOf: ScopeId[] }): Promise<AdminResult>;
    /** Sets or changes the name colleagues see (REQ-PRIN-026); an empty one is a field error: removing it is `removeDisplayName`. */
    setDisplayName(actor: AdminActor, token: FormToken, handle: PersonHandle, input: { name: string }): Promise<AdminResult>;
    removeDisplayName(actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult>;
    revokeSessions(actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult>;
    reenablePassword(actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult>;
    /** The reset tick is checked by the server as a field (REQ-ADM-015) and never drafted. */
    reset(actor: AdminActor, token: FormToken, handle: PersonHandle, input: { reason: FactorResetReason | null; tick: boolean }): Promise<AdminResult>;
  };
  groups: {
    list(actor: AdminActor): Promise<GroupList>;
    detail(actor: AdminActor, id: GroupId): Promise<GroupDetail | null>;
    create(actor: AdminActor, token: FormToken, input: { name: string }): Promise<AdminResult<{ id: GroupId }>>;
    rename(actor: AdminActor, token: FormToken, id: GroupId, input: { name: string }): Promise<AdminResult>;
    delete(actor: AdminActor, token: FormToken, id: GroupId): Promise<AdminResult>;
    addMembers(actor: AdminActor, token: FormToken, id: GroupId, input: { handles: PersonHandle[]; term?: string }): Promise<AdminResult>;
    removeMember(actor: AdminActor, token: FormToken, id: GroupId, handle: PersonHandle): Promise<AdminResult>;
  };
  scopes: {
    list(actor: AdminActor): Promise<ScopeList>;
    detail(actor: AdminActor, id: ScopeId): Promise<ScopeDetail | null>;
    create(actor: AdminActor, token: FormToken, input: ScopeCreateInput): Promise<AdminResult<{ id: ScopeId }>>;
    rename(actor: AdminActor, token: FormToken, id: ScopeId, input: { name: string }): Promise<AdminResult>;
    describe(actor: AdminActor, token: FormToken, id: ScopeId, input: { description: string }): Promise<AdminResult>;
    map(actor: AdminActor, token: FormToken, id: ScopeId, group: GroupId): Promise<AdminResult>;
    unmap(actor: AdminActor, token: FormToken, id: ScopeId, group: GroupId): Promise<AdminResult>;
    addSteward(actor: AdminActor, token: FormToken, id: ScopeId, handle: PersonHandle): Promise<AdminResult>;
    removeSteward(actor: AdminActor, token: FormToken, id: ScopeId, handle: PersonHandle): Promise<AdminResult>;
  };
  agents: {
    list(actor: AdminActor): Promise<AgentSummary[]>;
    detail(actor: AdminActor, ref: AgentRef): Promise<AgentDetail | null>;
    approve(actor: AdminActor, token: FormToken, ref: AgentRef, input: AgentApproveInput): Promise<AdminResult>;
    saveGrants(actor: AdminActor, token: FormToken, ref: AgentRef, input: { cells: GrantSetting[] }): Promise<AdminResult>;
    giveAgain(actor: AdminActor, token: FormToken, ref: AgentRef, cell: GrantCell): Promise<AdminResult>;
    block(actor: AdminActor, token: FormToken, ref: AgentRef): Promise<AdminResult>;
    unblock(actor: AdminActor, token: FormToken, ref: AgentRef): Promise<AdminResult>;
  };
  alerts: {
    list(actor: AdminActor): Promise<AlertView[]>;
    /** No freshness and no audit (REQ-ADM-003, 051); the route checks its CSRF token. */
    markSeen(actor: AdminActor, id: AlertId): Promise<AdminResult>;
  };
  audit: {
    page(actor: AdminActor, q: AuditPageQuery): Promise<AuditPage>;
    /** Kept heads as posted in the textarea; `invalid` with `heads_invalid` or `heads_too_many`, `refused` `check_running`. */
    check(actor: AdminActor, input: { heads: string }): Promise<AdminResult<VerifyResult>>;
    head(actor: AdminActor): Promise<ChainHead | null>;
  };
  settings: {
    view(actor: AdminActor): Promise<SettingsView>;
    /** The hours as typed; the server answers `window_range` outside 1 to 24. */
    setWindow(actor: AdminActor, token: FormToken, input: { hours: string }): Promise<AdminResult>;
    setOrgName(actor: AdminActor, token: FormToken, input: { name: string }): Promise<AdminResult>;
  };
  keys: {
    list(actor: AdminActor): Promise<KeyList>;
    rotate(actor: AdminActor, token: FormToken, input: { reason: SigningKeyReason | null }): Promise<AdminResult>;
    revoke(actor: AdminActor, token: FormToken, keyId: SigningKeyId, input: { reason: SigningKeyReason | null }): Promise<AdminResult>;
  };
  /**
   * The values a step-up kept for this form (its kind and object), or null when none, expired or kept for another form (REQ-ADM-005, Task 3). `changed`: the
   * object is no longer in the state they were submitted in, by what `token`, the form token the page is about to show, is bound to (item 6).
   */
  draft(actor: AdminActor, key: DraftKey, form: { kind: FormKind; objectRef: string; token: FormToken | undefined }): Promise<KeptInput | "changed" | null>;
  /**
   * Whether the object of a form shown again with a field error changed since `posted`, the token it was submitted with, was issued: by what that one and
   * `token`, the one the page would show, are bound to; the submission is then stale (REQ-SEC-049). True too when `posted` is no token of this form, unless the form is bound to nothing.
   */
  moved(actor: AdminActor, form: { kind: FormKind; objectRef: string; token: FormToken; posted: FormToken }): Promise<boolean>;
}

// ---- The setup page service (Task 7; the page is track B) ---------------------------------------------------------------------------------------

/** What the public setup page posts (REQ-PRIN-029 item 4). `malformed`: a field sent twice or not as one string; the one response, nothing read. */
export type SetupRequest = { kind: "form"; name: string; code: string; password: string; repeat: string; source: string } | { kind: "malformed" };

export type SetupOutcome =
  | { kind: "done" }
  /** The one response of REQ-PRIN-029 item 4.1: every failure before the code verifies, and a lost race. */
  | { kind: "failed" }
  /** The three below only after the code verified. */
  | { kind: "mismatch" }
  | { kind: "password_short" }
  | { kind: "password_blocklisted" }
  | { kind: "unavailable" };

export interface SetupPageService {
  complete(req: SetupRequest): Promise<SetupOutcome>;
}

// ---- Not built yet -------------------------------------------------------------------------------------------------------------------------------

export class NotBuiltYet extends Error {
  constructor(what: string) {
    super(`not built yet: ${what}`);
    this.name = "NotBuiltYet";
  }
}

/** Every method of `AdminServices`, as `group.method` or `method`. The shape test checks it against the interface both ways. */
export const ADMIN_METHODS = [
  "access",
  "banners",
  "changeStatus",
  "overview",
  "accounts.list",
  "accounts.search",
  "accounts.byHandle",
  "accounts.detail",
  "accounts.create",
  "accounts.issueSetupCode",
  "accounts.cancelSetupCode",
  "accounts.disable",
  "accounts.enable",
  "accounts.saveRoles",
  "accounts.setDisplayName",
  "accounts.removeDisplayName",
  "accounts.revokeSessions",
  "accounts.reenablePassword",
  "accounts.reset",
  "groups.list",
  "groups.detail",
  "groups.create",
  "groups.rename",
  "groups.delete",
  "groups.addMembers",
  "groups.removeMember",
  "scopes.list",
  "scopes.detail",
  "scopes.create",
  "scopes.rename",
  "scopes.describe",
  "scopes.map",
  "scopes.unmap",
  "scopes.addSteward",
  "scopes.removeSteward",
  "agents.list",
  "agents.detail",
  "agents.approve",
  "agents.saveGrants",
  "agents.giveAgain",
  "agents.block",
  "agents.unblock",
  "alerts.list",
  "alerts.markSeen",
  "audit.page",
  "audit.check",
  "audit.head",
  "settings.view",
  "settings.setWindow",
  "settings.setOrgName",
  "keys.list",
  "keys.rotate",
  "keys.revoke",
  "draft",
  "moved",
] as const;

/** The dotted method paths of `AdminServices`, computed from the type, so `ADMIN_METHODS` cannot drift from it. */
export type AdminMethodPath = {
  [K in keyof AdminServices & string]: AdminServices[K] extends (...args: never[]) => unknown ? K : `${K}.${keyof AdminServices[K] & string}`;
}[keyof AdminServices & string];

function rejecting(what: string): () => Promise<never> {
  return () => Promise.reject(new NotBuiltYet(what));
}

/** A services object whose every method rejects with `NotBuiltYet` (#122: not built is never a skip or a pass). */
export function notBuiltServices(): AdminServices {
  const root: Record<string, unknown> = {};
  for (const path of ADMIN_METHODS) {
    const [group, method] = path.split(".") as [string, string | undefined];
    if (method === undefined) root[group] = rejecting(path);
    else root[group] = { ...((root[group] as Record<string, unknown> | undefined) ?? {}), [method]: rejecting(path) };
  }
  return root as unknown as AdminServices;
}
