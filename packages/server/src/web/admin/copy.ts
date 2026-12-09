// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The copy deck of the admin page (Uma's ux-design.md sections 6 and 7, with the changes of her plan review I5, I8, I9 and I10). One place for every string, keyed
// by the closed keys of `src/admin/api.ts` and by screen, so a copy test can walk them all. No pronoun is used for an account: the name is repeated or the
// text says "they" (I8). Plain text only: a value a person or an agent supplied is passed in and escaped by the `html` tag at the page.
import type { DoneKey, FieldErrorKey, FormLineKey, RefusalKey, WarningKey } from "../../admin/api.js";

// ---- Shell (7.1) ---------------------------------------------------------------------------------------------------------------------------------

export const SHELL = {
  skip: "Skip to main content",
  header: "Witan administration",
  signedInAs: (name: string): string => `Signed in as ${name}`,
  navLabel: "Administration",
  menu: (current: string): string => `Menu: ${current}`,
  testBuildLead: "Test build.",
  testBuild: "Parts that exist only for testing are switched on. Do not keep real company knowledge here.",
  pauseLead: (time: string): string => `Agents cannot save notes until ${time}.`,
  pause: "Witan was restored from a backup. Reading, approving and the changes on this page work as normal. Nobody can end the pause early.",
  title: (h1: string): string => `${h1} - Witan administration`,
} as const;

export const NAV = [
  ["overview", "Overview", "/admin"],
  ["accounts", "Accounts", "/admin/accounts"],
  ["groups", "Groups", "/admin/groups"],
  ["scopes", "Scopes", "/admin/scopes"],
  ["agents", "Agents", "/admin/agents"],
  ["alerts", "Alerts", "/admin/alerts"],
  ["audit", "Audit log", "/admin/audit"],
  ["settings", "Settings", "/admin/settings"],
  ["home", "Home", "/"],
] as const;
export type NavKey = (typeof NAV)[number][0];

export const STATUS = {
  fresh: (time: string): string => `You can make changes until ${time}.`,
  notFresh: "To make most changes, first confirm it is you. This lasts 10 minutes. Blocking agents, removing access, and signing out or turning off people who are not administrators work without it.",
  confirmLink: "Confirm it is you",
  held: (time: string): string =>
    `You cannot make most changes until ${time}, because your second factor was added after a recovery or a reset. You can still block agents, remove access, and sign out or turn off people who are not administrators.`,
  whyLink: "Why is this?",
  noFactor: "You need a second factor before you can make most changes.",
  addFactorLink: "Add a second factor",
  factorOff: "Your authenticator app is turned off after too many wrong codes. Sign in with a recovery code to replace it.",
} as const;

export const PAGER = {
  prev: "Previous page",
  next: "Next page",
  page: (n: number, total: number): string => `Page ${n} of ${total}`,
  last: "This is the last page.",
  newer: "Newer entries",
  older: "Older entries",
  oldest: "These are the oldest entries.",
} as const;

export const COMMON = {
  back: "Back to the start",
  backToOverview: "Back to the overview",
  doesNotApply: "Does not apply",
  notSet: "Not set",
  cancelKeep: "Cancel, keep it",
  cancel: "Cancel",
  errorLead: "Error:",
  summaryTitle: "Check these fields",
  unknown: "Unknown",
  you: "(you)",
  none: "None",
} as const;

// ---- Fixed pages ---------------------------------------------------------------------------------------------------------------------------------

export const FIXED = {
  notAdmin: { h1: "This page is for administrators", text: "Ask an administrator if you need something changed." },
  held: (time: string): { h1: string; text: string } => ({
    h1: "You cannot make this change yet",
    text: `Your second factor was added after a recovery or a reset, so it cannot make this change until ${time}. You can still block agents, remove access, and sign out or turn off people who are not administrators. Another administrator can make this change for you.`,
  }),
  noFactor: { h1: "Add a second factor first", text: "This change needs a second factor. Add an authenticator app or a passkey, then come back." },
  unavailable: {
    h1: "Administration is unavailable",
    text: "Witan cannot reach its key service, so it cannot open account records. Try again in a few minutes. If this continues, tell the person who runs the server.",
  },
  notFound: { h1: "Not found", text: "There is nothing at this address, or you may not see it." },
  unreadableForm: { h1: "This form could not be read", text: "Nothing was changed. Go back, reload the page and use its form." },
  afterSignin: "Administration opens after you sign in normally.",
} as const;

// ---- Results (7.2, 7.3) --------------------------------------------------------------------------------------------------------------------------

export const DONE: Record<DoneKey, string> = {
  setup_cancelled: "Setup code cancelled. It no longer works.",
  factors_reset: "Second factors reset. This person is signed out everywhere, and they and every administrator have been told.",
  password_reenabled: "Password sign-in turned back on. This person and every administrator have been told.",
  signed_out: "Signed out everywhere. This person has been told.",
  account_off: "Account turned off. This person is signed out everywhere.",
  account_on: "Account turned back on. This person and every administrator have been told.",
  roles_saved: "Roles saved.",
  admin_role_changed: "Roles saved. This person and every administrator have been told.",
  group_created: "Group created.",
  group_renamed: "Group renamed.",
  members_added: "People added to the group.",
  member_removed: "Removed from the group.",
  group_deleted: "Group deleted.",
  scope_created: "Scope created.",
  scope_saved: "Scope saved.",
  group_mapped: "Group added to the scope.",
  group_unmapped: "Group removed from the scope.",
  steward_added: "Steward added.",
  steward_removed: "Steward removed.",
  agent_approved: "Agent approved.",
  access_saved: "Access saved.",
  agent_blocked: "Agent blocked. Its sessions have ended.",
  agent_unblocked: "Agent unblocked.",
  alert_seen: "Marked as seen. Other administrators still see it.",
  org_renamed: "Organisation name changed.",
  window_raised: "Observation window changed.",
  window_lowered: "Observation window will change at the time shown.",
  key_rotated: "Signing key replaced.",
  key_revoked: "Signing key revoked.",
  key_revoked_rotate_org: "Signing key revoked. Ask the person who runs the server to replace the organisation key too.",
};

export const FORM_LINE: Record<FormLineKey, string> = {
  stepped: "You confirmed it is you. Check your entries and save again.",
  draft_expired: "Your entries were not kept. This happens after 30 minutes, or when Witan restarts. Enter them again.",
};

/** What a refusal names: the page that refuses fills in what it knows. */
export interface RefusalNames {
  name?: string;
  scope?: string;
  group?: string;
  agent?: string;
}

const NOTHING = "Nothing was changed.";
const nm = (v: string | undefined, fallback: string): string => v ?? fallback;

/** A refusal page: heading and text. Every text ends "Nothing was changed." except the running check, which says when to try again. */
export const REFUSAL: Record<RefusalKey, (n: RefusalNames) => { h1: string; text: string }> = {
  last_admin: (n) => ({ h1: `${nm(n.name, "This account")} is the only administrator who can sign in`, text: `Make someone else an administrator first. ${NOTHING}` }),
  role_before_setup: (n) => ({ h1: "This account is not set up yet", text: `${nm(n.name, "This account")} has not set up the account yet. You can give a role after that. ${NOTHING}` }),
  steward_not_member: (n) => ({
    h1: "Not a member of the scope",
    text: `${nm(n.name, "This account")} is not a member of ${nm(n.scope, "the scope")}, so cannot be its steward. Add ${nm(n.name, "the account")} to one of its groups first. ${NOTHING}`,
  }),
  setup_code_set_up: (n) => ({
    h1: "No setup code can be made",
    text: `${nm(n.name, "This account")} has already set up the account, so a setup code cannot be made. To help with signing in, reset second factors or turn password sign-in back on. ${NOTHING}`,
  }),
  erasing: () => ({ h1: "This account is being erased", text: `This account is being erased, so it cannot be turned back on. ${NOTHING}` }),
  group_in_use: (n) => ({ h1: "The group is in use", text: `${nm(n.group, "The group")} is used by ${nm(n.scope, "a scope")}. Remove it from that scope first. ${NOTHING}` }),
  preset_not_allowed: () => ({ h1: "That option is not available", text: `This agent's identity is not checked well enough for that option. Choose specific scopes instead. ${NOTHING}` }),
  blocked_widening: (n) => ({ h1: "The agent is blocked", text: `${nm(n.agent, "This agent")} is blocked. Unblock it before you give it more access. ${NOTHING}` }),
  check_running: () => ({ h1: "A check is already running", text: "A check is already running. Try again when it has finished." }),
  self_disable: () => ({ h1: "Your own account cannot be turned off", text: `You cannot turn off your own account. ${NOTHING}` }),
  not_readable: () => ({ h1: "The record cannot be opened", text: `This account's record cannot be opened, so this cannot be done. ${NOTHING}` }),
};

export const STALE = {
  changed: (subject: string): string => `${subject} changed while you were looking at it. Nothing was changed. Check the current details below and try again.`,
  used: "This form was already sent. Nothing more was changed. Check the current details below.",
} as const;

/** The nouns a name error is about. */
export type NameKind = "account" | "group" | "scope" | "org";

export function fieldError(key: FieldErrorKey, kind: NameKind | "other" = "other", name = ""): string {
  switch (key) {
    case "name_empty":
      return kind === "group" ? "Enter a group name." : kind === "scope" ? "Enter a scope name." : kind === "org" ? "Enter an organisation name." : "Enter an account name.";
    case "name_bad_char":
      return kind === "account"
        ? "Account names cannot contain spaces or control characters. Use letters, digits and ASCII punctuation."
        : "Names cannot contain control or invisible characters.";
    case "name_taken":
      return "This name is already taken. Names that differ only in capital letters count as the same name.";
    case "group_name_taken":
      return "A group with this name already exists. Names that differ only in capital letters count as the same name.";
    case "scope_name_taken":
      return "A scope with this name already exists. Names that differ only in capital letters count as the same name.";
    case "name_reserved":
      return "This name is reserved. A scope cannot be called Private.";
    case "window_range":
      return "Choose a number of hours from 1 to 24.";
    case "reason_missing":
      return name ? `Choose why you are resetting ${name}'s second factors.` : "Choose a reason.";
    case "reset_tick_missing":
      return `Check with ${name || "the person"} first, then tick the box.`;
    case "heads_invalid":
      return "This is not a chain head downloaded from Witan. Paste or choose another.";
    case "heads_too_many":
      return "Choose at most 10 chain heads.";
  }
}

export const WARNING: Record<WarningKey, (agent: string) => { h1: string; lead: string; text: string; save: string; back: string }> = {
  a3_a4_widening: (agent) => ({
    h1: `Give ${agent} access to every shared scope?`,
    lead: "Warning:",
    text: "Anything it reads there, any other program that claims to be it can read too.",
    save: "Save access",
    back: "Go back and change it",
  }),
  no_admin_factor: () => ({
    h1: "No administrator would have a working second factor",
    lead: "Warning:",
    text: "After this change no administrator has a working second factor, so nobody can make most changes or reset a second factor from this page until one is added. The person who runs the server can still help.",
    save: "Save roles anyway",
    back: "Cancel",
  }),
};

// ---- Overview (Task 15; Uma section 4) -----------------------------------------------------------------------------------------------------------

const plural = (n: number, one: string, other: string): string => (n === 1 ? one : other);

export const OVERVIEW = {
  h1: "Overview",
  intro: "What needs your attention, most urgent first.",
  empty: "Nothing needs your attention.",
  shortcuts: [
    ["Create an account", "/admin/accounts/new"],
    ["Review agents", "/admin/agents"],
    ["Create a scope", "/admin/scopes"],
  ] as const,
  unseenAlerts: (n: number): string =>
    `${n} ${plural(n, "integrity alert you have not seen", "integrity alerts you have not seen")}. Witan found data it could not open or check. This can mean the database was changed outside Witan.`,
  unseenAlertsLink: "Review alerts",
  unreadableAccount: (ref: string): string => `An account cannot be opened (reference ${ref}). It cannot sign in. Restoring from a backup is the way back.`,
  openAccount: "Open the account",
  brokenScope: (scope: string): string => `Nobody can read ${scope}: Witan cannot read the members of one of its groups.`,
  openScope: (scope: string): string => `Open ${scope}`,
  revokedKey: (keyId: string): string => `A revoked signing key (${keyId}) is not yet turned off in the key service. The key service operator must turn it off.`,
  openSettings: "Open settings",
  newAgents: (n: number): string => `${n} ${plural(n, "new agent is", "new agents are")} waiting for review. Until you approve one, it can use only each person's private notes.`,
  reviewAgents: "Review agents",
  resetAgents: (n: number): string => `${n} ${plural(n, "agent changed", "agents changed")} how it signs in, so it was set back to New and its access was removed.`,
  noSteward: (scope: string, n: number): string => `${scope} has ${n} ${plural(n, "proposal", "proposals")} waiting and no steward who can approve them.`,
  chooseSteward: "Choose a steward",
  noFactorSteward: (name: string): string => `${name} is a steward but has no working second factor, so cannot approve.`,
  noFactorAdmin: (name: string): string => `${name} is an administrator but has no working second factor, so cannot make changes.`,
  openAccountOf: (name: string): string => `Open ${name}'s account`,
  noChannel: "Security notices reach people only when they next sign in. No email channel is set up.",
  whatThisMeans: "What this means",
  soleAdmin: "You are the only administrator. A second administrator is the only way back from this page if you lose access.",
  soleAdminCommand: "If you lose your second factor and your recovery codes, the person who runs the server can remove them with a command.",
  makeAdmin: "Make someone an administrator",
  passwordOff: (name: string): string => `Password sign-in is turned off for ${name}, after too many wrong passwords.`,
  failures: (name: string, n: number): string => `${name} has had ${n} wrong passwords in a row since the last successful sign-in.`,
  setupEnded: (name: string): string => `${name} has not set up the account, and the setup code has ended.`,
  newSetupCode: "Make a new setup code",
  windowPending: (hours: number, at: string): string => `The observation window changes to ${hours} ${plural(hours, "hour", "hours")} on ${at}.`,
  checklistTitle: "Get started",
  checklistDone: "Done",
  checklistTodo: "Not done yet",
  checklist: {
    own_factor: ["Add a second factor to your own account", "/account/factors"],
    accounts: ["Create accounts for your colleagues", "/admin/accounts"],
    second_admin: ["Make a second administrator, once a colleague has set up their account", "/admin/accounts"],
    groups_scopes: ["Create groups and scopes for the teams that share knowledge", "/admin/groups"],
    agents: ["Approve the AI apps people use", "/admin/agents"],
  } as const,
  whyTitle: "Why can I not make changes sometimes?",
  why: "Most changes need you to confirm it is you within the last 10 minutes. After a recovery or a reset, a new second factor waits 24 hours before it can make those changes, so that a stolen recovery code cannot be used at once. Blocking agents, removing access, and signing out or turning off people who are not administrators always work, so you can stop a problem straight away. Actions against another administrator always need you to confirm it is you, so that a stolen session cannot lock the other administrators out.",
} as const;
