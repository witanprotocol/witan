// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The copy deck of the admin page (Uma's ux-design.md sections 6 and 7, with the changes of her plan review I5, I8, I9 and I10). One place for every string, keyed
// by the closed keys of `src/admin/api.ts` and by screen, so a copy test can walk them all. No pronoun is used for an account: the name is repeated or the
// text says "they" (I8). Plain text only: a value a person or an agent supplied is passed in and escaped by the `html` tag at the page.
import type { DoneKey, FieldErrorKey, FormLineKey, NameClash, RefusalKey, WarningKey } from "../../admin/api.js";

// ---- Shell (7.1) ---------------------------------------------------------------------------------------------------------------------------------

export const SHELL = {
  navLabel: "Administration",
  menu: (current: string): string => `Menu: ${current}`,
  testBuildLead: "Test build.",
  testBuild: "Parts that exist only for testing are switched on. Do not keep real company knowledge here.",
  pauseLead: (time: string): string => `Agents cannot save notes until ${time}.`,
  pause: "Witan was restored from a backup. Reading, approving and the changes on this page work as normal. Nobody can end the pause early.",
  /** The name the document title ends with: the band says Witan and the section row says where in it. */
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
  summaryTitle: "There is a problem",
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
  display_name_saved: "Name saved. Colleagues see it on every note this person wrote.",
  display_name_removed: "Name removed. Colleagues no longer see a name for this person.",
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
  access_unchanged: "Nothing to save: the access is as it was.",
  agent_blocked: "Agent blocked. Its sessions have ended.",
  agent_unblocked: "Agent unblocked.",
  alert_seen: "Marked as seen. Other administrators still see it.",
  org_renamed: "Organisation name changed.",
  window_raised: "Observation window changed.",
  window_lowered: "Observation window will change at the time shown.",
  key_rotated: "Signing key replaced.",
  key_revoked: "Signing key revoked.",
  key_revoked_rotate_org: "Signing key revoked. Tokens it signed no longer work. Tell the person who runs the server, so they can check the server itself.",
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
  blocked_new: (n) => ({ h1: "The agent is blocked", text: `${nm(n.agent, "This agent")} is blocked and has not been approved. Its access cannot be changed until you unblock it and approve it. ${NOTHING}` }),
  conflicting_choices: () => ({ h1: "The choices disagree", text: `Two of your choices give the same access different settings. Check the choices and send the form again. ${NOTHING}` }),
  unknown_option: () => ({ h1: "That way of setting access is not offered", text: `The form named a way of setting access that this page does not offer. Open the approval page again and send the form from there. ${NOTHING}` }),
  check_running: () => ({ h1: "A check is already running", text: "A check is already running. Try again when it has finished." }),
  self_disable: () => ({ h1: "Your own account cannot be turned off", text: `You cannot turn off your own account. ${NOTHING}` }),
  not_readable: () => ({ h1: "The record cannot be opened", text: `This account's record cannot be opened, so this cannot be done. ${NOTHING}` }),
};

export const STALE = {
  changed: (subject: string): string => `${subject} changed while you were looking at it. Nothing was changed. Check the current details below and try again.`,
  used: "This form was already sent. Nothing more was changed. Check the current details below.",
  /** A reload of the setup code page (Uma N3): the account exists and its code is gone; "Accounts" is a link. */
  created: { before: "This form was already sent, so the account was created. Its setup code was shown only once. If you did not note it, open the account from ", link: "Accounts", after: " and make a new setup code." },
} as const;

/** The nouns a name error is about. */
export type NameKind = "account" | "display" | "group" | "scope" | "org";

export function fieldError(key: FieldErrorKey, kind: NameKind | "other" = "other", name = ""): string {
  switch (key) {
    case "name_empty":
      return kind === "group" ? "Enter a group name." : kind === "scope" ? "Enter a scope name." : kind === "org" ? "Enter an organisation name." : kind === "display" ? "Enter a name. It cannot be only spaces or invisible characters." : "Enter an account name.";
    case "name_bad_char":
      return kind === "account"
        ? "Account names cannot contain spaces or control characters. Use letters, digits and ASCII punctuation."
        : "Names cannot contain control or invisible characters.";
    case "name_too_long":
      return kind === "account"
        ? "Account names can be at most 256 characters."
        : kind === "group"
          ? "Group names can be at most 200 characters."
          : kind === "scope"
            ? "Scope names can be at most 200 characters."
            : kind === "org"
              ? "The organisation name can be at most 200 characters."
              : "Names can be at most 200 characters.";
    case "name_taken":
      return "This name is already taken. Names that differ only in capital letters count as the same name.";
    case "group_name_taken":
      return "A group with this name already exists. Names that differ only in capital letters count as the same name.";
    case "group_gone":
      return kind === "account"
        ? 'A group you ticked no longer exists and is not in the list any more. Check the groups, then choose "Create account" again.'
        : "The group you chose no longer exists. Choose another one.";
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
    case "people_none":
      return "Choose at least one person to add.";
  }
}

export const WARNING: Record<Exclude<WarningKey, "display_name_shared">, (agent: string) => { h1: string; lead: string; text: string; save: string; back: string }> = {
  a3_a4_widening: (agent) => ({
    h1: `Give ${agent} access to shared scopes?`,
    lead: "Warning:",
    text: "another program that pretends to be this agent could do the same, with the rights of any person who signs in through it.",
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

/** The question before a name that is taken or a sign-in name (decision #386, Uma U2): one page, with every reason that applies. `person` is the sign-in name. */
export const NAME_WARNING = {
  h1: (shown: string, person: string): string => `Use the name "${shown}" for ${person}?`,
  lead: "Warning:",
  text: "check this name before you use it.",
  reasons: (c: NameClash, person: string): string[] => [
    ...(c.ownSignIn
      ? [`This is the name ${person} signs in with. Everyone who can read ${person}'s notes would see it, and so would their AI apps. It is safer to keep sign-in names private. A full name, such as Alice Smith, is better.`]
      : []),
    ...(c.signInOf !== undefined
      ? [`Another person signs in with this name: ${c.signInOf}. Colleagues could think that ${c.signInOf} wrote ${person}'s notes, and they would see a sign-in name that is safer kept private.`]
      : []),
    ...(c.others === undefined
      ? []
      : c.others.count === 1
        ? [`Another person already has this name: the account ${c.others.first}. Colleagues will not be able to tell the two apart.`]
        : [`${c.others.count} other people already have this name, among them the account ${c.others.first}. Colleagues will not be able to tell them apart.`]),
  ],
  save: "Use this name anyway",
  back: "Go back and change it",
} as const;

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
  noFactorAdmin: (name: string): string => `${name} is an administrator but has no working second factor, so cannot make most changes.`,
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
  why: "Most changes need you to confirm it is you within the last 10 minutes. For 24 hours after a recovery or a reset, a new second factor cannot make those changes, so that a stolen recovery code cannot be used at once. Blocking agents, removing access, and signing out or turning off people who are not administrators always work, so you can stop a problem straight away. Actions against another administrator always need you to confirm it is you, so that a stolen session cannot lock the other administrators out.",
} as const;

// ---- Accounts (Task 16; Uma F1 to F6, I5, I8, I9, N1, N2) ------------------------------------------------------------------------------------------

export const ACCOUNTS = {
  h1: "Accounts",
  intro: "Everyone who can sign in to Witan. Administrators are listed first.",
  create: "Create an account",
  onlyOne: "You are the only person who can sign in. Create accounts for your colleagues.",
  searchLabel: "Search by name",
  searchButton: "Search",
  findLabel: "Reference from a notice",
  findHelp: "Paste the whole reference from a notice. Spaces and capital letters do not matter.",
  findButton: "Find account",
  findNone: "No account has this reference. Check that you copied the whole reference from the notice.",
  captionList: "Accounts, administrators first",
  captionResults: "Accounts that match",
  noMatch: (term: string): string => `No account matches "${term}". Check the spelling, or clear the search.`,
  clearSearch: "Clear search",
  firstMatches: "Showing the first 20 matches. Type more of the name to narrow the search.",
  cols: { name: "Name", roles: "Roles", status: "Status", factors: "Second factors" },
  unreadableName: "Unreadable account",
  unknown: "Unknown",
  roleAdmin: "Administrator",
  roleMember: "Member",
  steward: (scopes: string): string => `Steward of ${scopes}`,
  stewardInactive: (scope: string): string => `Steward of ${scope} (inactive: not a member)`,
  statusActive: "Active",
  statusOff: "Turned off",
  statusWaiting: "Waiting for setup",
  passwordOff: "Password sign-in turned off",
  failures: (n: number): string => `${n} wrong passwords in a row`,
  factorNone: "None",
  factorApp: "Authenticator app",
  factorAppOff: "Authenticator app (turned off)",
  passkeys: (n: number): string => `${n} ${n === 1 ? "passkey" : "passkeys"}`,
  holdFrom: (time: string): string => `Can make changes from ${time}`,
  // One account
  accountSection: "Account",
  activeText: "Active.",
  offText: (name: string): string => `Turned off. ${name} cannot sign in.`,
  turnOff: "Turn off account",
  turnOn: "Turn account back on",
  lastAdminOff: (name: string): string => `${name} is the only administrator who can sign in. Make someone else an administrator first.`,
  ownOff: "Your own account cannot be turned off here.",
  displaySection: "Name shown to colleagues",
  displayNone: "None. Colleagues see \"a colleague\" instead. People who approve notes see the sign-in name.",
  displayAdd: "Add a name",
  displayChange: "Change the name",
  displayH1: (name: string): string => `Name shown to colleagues for ${name}`,
  displayHelp: "For example Alice Smith. Do not use the sign-in name. Colleagues see this on the notes this person writes, and so do their AI apps.",
  displayEmpty: "Enter a name. To show no name, use \"Remove the name\" below.",
  displayEverywhere: (name: string): string => `A change shows on every note ${name} ever wrote, not only on new ones.`,
  displaySave: "Save the name",
  displayRemove: "Remove the name",
  displayRemoveHelp: "Colleagues will see \"a colleague\" on this person's notes. People who approve notes will still see the sign-in name.",
  rolesSection: "Roles",
  rolesValue: (admin: boolean): string => (admin ? "Administrator" : "Member"),
  stewardOfLabel: "Steward of",
  changeRoles: "Change roles",
  rolesAfterSetup: (name: string): string => `${name} can be made an administrator or a steward after setting up the account.`,
  groupsSection: "Groups",
  noGroups: "Not in any group.",
  groupsHelp: "Group membership is changed on the group's own page.",
  signinSection: "Sign-in and second factors",
  passwordLabel: "Password sign-in",
  passwordNormal: "Normal",
  passwordOffLong: "Turned off after too many wrong passwords.",
  factorsLabel: "Second factors",
  holdLine: (time: string): string => `A new second factor was added after a reset. It can approve and make changes from ${time}.`,
  failuresLine: (n: number): string => `${n} wrong passwords in a row since the last successful sign-in.`,
  reset: "Reset second factors",
  signOutEverywhere: "Sign out everywhere",
  reenable: "Turn password sign-in back on",
  adminTarget: (name: string): string => `${name} is an administrator, so you need to confirm it is you first.`,
  ownReset: "To reset your own second factors, sign in with a recovery code, or ask another administrator.",
  ownResetCommand: "If you have lost your recovery codes too, the person who runs the server can remove your second factors with a command.",
  ownPasswordOff: "Ask another administrator, or the person who runs the server, to turn it back on.",
  activitySection: "Activity",
  activityLink: "See this person in the audit log",
  setupLive: (name: string, time: string): string => `Waiting for ${name} to set up the account. The setup code ends on ${time}.`,
  setupNone: (name: string): string => `Waiting for ${name} to set up the account. No setup code is waiting: it ended, or it was cancelled.`,
  newCode: "Make a new setup code",
  cancelCode: "Cancel the setup code",
  noReset: "Nothing to reset: this account has not been set up.",
  unreadableH1: "Unreadable account",
  unreadableBody: "This account's record cannot be opened, so its name and sign-in details cannot be shown, and it cannot sign in. An integrity alert was raised. This usually means the database was changed outside Witan, or only part of a backup was restored. Tell the person who runs the server. Restoring from a backup is the way back.",
  unreadableNot: "Because the record cannot be opened, you cannot reset its second factors, turn password sign-in back on, turn the account back on, or give it a role or a group.",
  removeAdmin: "Remove administrator role",
  reference: "Reference",
  // Create
  createH1: "Create an account",
  nameLabel: "Account name",
  nameHelp: "This is the sign-in name: people type it to sign in. Use letters and digits; you may also use . _ - and other ASCII punctuation. No spaces. Names are compared without regard to capital letters, so Carol and carol are the same name.",
  displayLabel: "Name shown to colleagues (optional)",
  displayCreateHelp: "For example Alice Smith. Do not use the sign-in name. Colleagues see this on the notes this person writes, and so do their AI apps. If you leave it empty, they see \"a colleague\". You can change it later.",
  groupsLegend: "Groups (optional)",
  noGroupsYet: "No groups yet. You can add this person to groups later.",
  groupChoice: (name: string, ref: string, n: number): string => `${name} (ref ${ref}, ${n} ${n === 1 ? "person" : "people"})`,
  startsAsMember: "Every new account starts as a member. After the person has set up the account, you can make them an administrator or a steward.",
  createButton: "Create account",
  /** Shown where the public address is a loopback one, before a code is handed out (#155). */
  localOnly: (origin: string): string =>
    `${origin} works only on this computer, so a colleague cannot reach it. Before you invite colleagues, give Witan a web address: see "Opening it to the network" in docs/operators.md.`,
  // Setup code page
  codeH1: (name: string): string => `Setup code for ${name}`,
  newCodeH1: (name: string): string => `New setup code for ${name}`,
  earlierStopped: "The earlier code no longer works.",
  giveCode: (name: string): string => `Give this code to ${name} in person, by phone or on paper. Do not send it by email or chat.`,
  worksOnce: (time: string): string => `It works once and ends on ${time}.`,
  goesTo: (name: string, address: string): string => `${name} goes to ${address}, types the account name ${name} and this code, and chooses a password. You and every other administrator are told when that is done.`,
  onlyOnce: "This is the only time the code is shown. If you lose it, make a new one from the account page; the old one then stops working.",
  print: "To print the code, use your browser's Print command before you leave this page.",
  handedOver: "Done, I have handed it over",
  // Confirmations
  turnOffH1: (name: string): string => `Turn off ${name}'s account?`,
  turnOffBody: (name: string): string => `${name} is signed out at once, on every device and in every AI app, and cannot sign in until an administrator turns the account back on.`,
  turnOffStays: (name: string): string => `${name}'s notes, groups and roles stay as they are. ${name} is not told now, because they cannot sign in; they see a notice when the account is turned back on.`,
  turnOffCancel: "Cancel, keep it on",
  turnOnH1: (name: string): string => `Turn ${name}'s account back on?`,
  turnOnBody: (name: string): string => `${name} can sign in again with their password, and with their second factor if they have one. ${name} and every administrator are told.`,
  turnOnButton: "Turn account back on",
  signOutH1: (name: string): string => `Sign ${name} out everywhere?`,
  signOutBody: (name: string): string => `${name} is signed out at once, on every device and in every AI app, including apps that stay signed in in the background. ${name} can sign in again straight away, and is told.`,
  reenableH1: (name: string): string => `Turn password sign-in back on for ${name}?`,
  reenableBody: (name: string): string => `Password sign-in for ${name} was turned off after too many wrong passwords in a row. Someone may have been guessing the password.`,
  reenableBody2: (name: string): string => `Turning it back on does not change the password. Until ${name} signs in successfully, every wrong password makes ${name} wait an hour before the next try.`,
  reenableTold: (name: string): string => `${name} and every administrator get a notice.`,
  reenableAdvice: (name: string): string => `If ${name} did not make those attempts, ask ${name} to change the password after signing in.`,
  resetH1: (name: string): string => `Reset ${name}'s second factors?`,
  resetBody: (name: string): string => `This removes ${name}'s authenticator app, passkeys and recovery codes. It does not change ${name}'s password, and you cannot see or set it.`,
  resetWhy: "Why are you resetting them?",
  resetReasons: {
    factors_lost: (name: string): string => `${name} lost every second factor and every recovery code`,
    factors_compromised: (name: string): string => `A second factor or recovery code of ${name} was or may have been taken by someone else`,
    other: (): string => "Another reason",
  },
  resetNext: "What happens next:",
  resetNextSignedOut: (name: string): string => `${name} is signed out everywhere, on every device and in every AI app.`,
  resetNextNotice: (name: string): string => `${name} and every administrator get a notice.`,
  resetNextPrivileged: (name: string): string => `If the password of ${name} is shorter than 15 characters, ${name} must add a new second factor at the next sign-in before doing anything else. Otherwise ${name} is asked to add one at every sign-in, but can skip it. In that case the password alone opens the account until one is added: anyone who knows it can read what ${name} can read, and connect an AI app.`,
  resetNextMember: (name: string): string => `If the password of ${name} is shorter than 15 characters, ${name} must add a new second factor at the next sign-in. Otherwise ${name} signs in with the password alone until a second factor is added.`,
  resetHold: "For 24 hours from this reset, a new second factor cannot approve or make most admin changes. After that it can, even if it was only just added. Another steward or administrator can approve in the meantime.",
  resetTaken: (name: string): string => `If someone else may know the password, turn off the account first. Reset the second factors, and turn the account back on only when ${name} is ready to sign in and add a second factor straight away. After adding it, ${name} should sign out once: that ends every other session.`,
  resetTick: (name: string): string => `I have checked with ${name}, in person or by phone, that they asked for this.`,
  resetButton: "Reset second factors",
  resetCancel: "Cancel, keep them",
  resetNone: (name: string): string => `${name} has no second factor to reset.`,
  notOffered: "This action is not offered for this account. Nothing was changed.",
  resetChanged: (name: string): string => `${name}'s second factors`,
  // Roles
  rolesH1: (name: string): string => `Roles for ${name}`,
  adminLabel: "Administrator",
  adminHelp: (name: string): string => `Administrators manage accounts, groups, scopes and agents, and are stewards of the organisation scope. ${name} and every administrator are told when this changes.`,
  lastAdminReason: (name: string): string => `${name} is the only administrator who can sign in. Make someone else an administrator before you remove this role.`,
  stewardLegend: "Steward of",
  notMember: "Not a member",
  orgSteward: "All administrators are stewards of the organisation scope.",
  stewardInactive2: (name: string, scope: string): string => `Inactive: ${name} is no longer a member of ${scope}. Untick to remove the role.`,
  noFactorHelper: (name: string): string => `${name} has no second factor. Until they add one, they cannot make most changes as an administrator. They are asked to add one at every sign-in.`,
  saveRoles: "Save roles",
  // Setup page
  setupH1: "Set up your account",
  setupLead: "Your administrator gave you an account name and a setup code. Use them once to choose your password.",
  setupName: "Account name",
  setupCode: "Setup code",
  setupCodeHelp: "16 letters and digits, for example H7QK-2M9D-XW4R-P3TN. Dashes, spaces and capital letters do not matter.",
  setupPassword: "New password",
  setupPasswordHelp: "At least 15 characters. A few unrelated words make a strong password that is easy to type.",
  setupRepeat: "Repeat new password",
  setupButton: "Set password",
  setupFailed: "This account name and setup code do not work together. Wait a minute, then check both and try again. A setup code works once and ends after a few days. If yours still does not work, ask your administrator for a new one.",
  setupShort: "Choose a password with at least 15 characters.",
  setupBlocklisted: "This password is on the list of common or guessable passwords. Choose another.",
  setupMismatch: "The two entries of the new password are not the same. Nothing was changed.",
  setupDoneH1: "Your password is set",
  setupDone: "Sign in with your account name and your new password.",
  setupSignin: "Sign in",
  setupHaveAccount: "Already set up?",
  setupUnavailable: "Setup is unavailable. Try again in a few minutes.",
  // Added while building the pages
  signinWaiting: (name: string): string => `Nothing to show until ${name} has set up the account.`,
  manageOwnFactors: "Manage your second factors",
  removeStewardRole: (scope: string): string => `Remove steward role: ${scope}`,
  removeFromGroup: (group: string): string => `Remove from ${group}`,
  backTo: (name: string): string => `Back to ${name}`,
  resultsCaption: (term: string, n: number): string => `Accounts matching "${term}": ${n}`,
  groupRef: (name: string, ref: string): string => `${name} (ref ${ref})`,
  newCodeConfirmH1: (name: string): string => `Make a new setup code for ${name}?`,
  newCodeConfirmBody: "The earlier code stops working at once. The new code is shown once, on the next page.",
  rolesWarningFor: (name: string): string => `Roles for ${name}`,
  stewardNoScopes: "There are no group scopes yet. Create a scope first.",
  stewardNotMember: (name: string): string => `${name} is not a member of a group that reads a scope. Add them to a group first.`,
  unreadableRolesOnly: "Because the record cannot be opened, you can only remove roles here.",
  rolesNotOffered: "Roles cannot be changed for this account now. Nothing was changed.",
} as const;

// ---- Groups and scopes (Task 17; Uma F7, F8, I9: the exact-name rule only) ----------------------------------------------------------------------------

export const GROUPS = {
  h1: "Groups",
  intro: "A group is a list of people. A group gives no access until you connect it to a scope.",
  create: "Create a group",
  caption: "Groups",
  cols: { name: "Name", ref: "Reference", people: "People", usedBy: "Used by" },
  notUsed: "Not used by a scope",
  unknownName: "Unknown group (name cannot be read)",
  sameName: (ref: string): string => `Same name as another group (ref ${ref})`,
  empty: "No groups yet. Create a group for each team that shares knowledge, then connect it to a scope.",
  createH1: "Create a group",
  nameLabel: "Group name",
  nameHelp: "Spaces are allowed. Names that differ only in capital letters count as the same name.",
  createButton: "Create group",
  refUsed: (ref: string): string => `Reference ${ref}.`,
  usedBy: (scopes: string): string => `Used by: ${scopes}.`,
  rename: "Rename group",
  renameH1: (name: string): string => `Rename ${name}`,
  renameButton: "Save name",
  renameUsed: (scopes: string): string => `The scope ${scopes} uses this group. Renaming does not change who has access.`,
  unknownBody: "This group's name cannot be read. Its members and access are not affected. An integrity alert was raised. You can give it a name again.",
  people: (n: number): string => `People (${n})`,
  /** The name of the member table: it does not repeat the count of the heading above it, so a screen reader announces "People (n)" once. */
  peopleCaption: (group: string): string => `Members of ${group}`,
  noPeople: "Nobody is in this group yet.",
  personCols: { name: "Name", role: "Role", action: "Action" },
  remove: "Remove",
  removeLabel: (person: string, group: string): string => `Remove ${person} from ${group}`,
  addH: "Add people",
  searchLabel: "Search by name",
  searchButton: "Search",
  noResults: (term: string): string => `No account matches "${term}", or everyone who matches is already in the group. Check the spelling.`,
  addButton: "Add to group",
  deleteLead: (scopes: string): string => `To delete this group, first remove it from ${scopes}.`,
  delete: "Delete group",
  deleteCancel: "Cancel",
  deleteH1: (name: string): string => `Delete the group ${name}?`,
  deleteBody: (n: number): string => `The ${n} ${n === 1 ? "person" : "people"} in it keep their accounts. No scope uses this group, so nobody loses access.`,
  back: (name: string): string => `Back to ${name}`,
  membersLabel: "People to add",
} as const;

export const SCOPES = {
  h1: "Scopes",
  intro:
    "A scope is a shared area of the brain. People can read what is published in a scope when they belong to one of its groups. A steward decides what gets published there. As an administrator you manage scopes, but you can read their contents only if you belong to them.",
  create: "Create a scope",
  orgLine: "Everyone in the organisation. Stewards: all administrators.",
  groupScopesH: "Group scopes",
  caption: "Group scopes",
  cols: { scope: "Scope", groups: "Groups that can read it", stewards: "Stewards" },
  none: "None",
  withoutGroup: (scope: string): string => `Without a group, nobody can read ${scope}.`,
  inactive: { not_member: "inactive: not a member", disabled: "inactive: account turned off", unreadable: "inactive: account cannot be read" } as const,
  pending: (n: number): string => `${n} ${n === 1 ? "proposal" : "proposals"} waiting, no steward who can approve ${n === 1 ? "it" : "them"}`,
  empty: "No group scopes yet. Everything published so far is shared with the whole organisation. Create a scope for a team that needs its own shared area.",
  unknownScope: "Unknown scope",
  unknownBody: "This scope's name cannot be read. Its groups and stewards are not affected. Give it its name again with Rename scope.",
  createH1: "Create a scope",
  nameLabel: "Scope name",
  nameHelp: "People and agents see this name. Choose a name that says who it is for, such as Sales or Finance. Spaces are allowed. Names that differ only in capital letters count as the same name.",
  descLabel: "Description (optional)",
  descHelp: "Say what belongs in this scope. Agents may show it when people choose where to share a note.",
  groupLabel: "Group that can read this scope",
  groupHelp: "You can add more groups, and the stewards, on the scope page after the scope exists.",
  noGroupOption: "No group yet",
  newGroupOption: "Create a new group with the same name",
  createButton: "Create scope",
  rename: "Rename scope",
  renameH1: (scope: string): string => `Rename ${scope}`,
  renameButton: "Save name",
  describeH1: (scope: string): string => `Change the description of ${scope}`,
  describeButton: "Save description",
  /** The label before a scope's description, which is the writer's own words and so is set in its own element after it (Kai, DESIGN-B). */
  descriptionLabel: "Description:",
  noDescription: "No description.",
  changeDescription: "Change description",
  groupsH: (scope: string): string => `Groups that can read ${scope}`,
  noGroupsHere: (scope: string): string => `No group yet, so nobody can read ${scope}.`,
  addGroupLabel: "Add a group",
  addGroup: "Add group",
  noGroupsToAdd: "Every group already reads this scope.",
  removeGroupLabel: (group: string, scope: string): string => `Remove ${group} from ${scope}`,
  lastGroupWarn: (scope: string): string => `Without a group, nobody can read ${scope}, including its stewards.`,
  stewardsH: "Stewards",
  noStewards: "No steward yet.",
  addStewardLabel: "Add a steward",
  addSteward: "Add steward",
  noStewardCandidates: "Nobody who can be a steward: stewards must be members of one of the groups above and have set up their account.",
  removeStewardLabel: (name: string, scope: string): string => `Remove ${name} as steward of ${scope}`,
  stewardFresh: "You need to confirm it is you to add or remove a steward.",
  lastStewardWarn: (scope: string): string => `Without a steward, new proposals for ${scope} wait until you choose one. You will see how many are waiting.`,
  pendingLine: (n: number): string => `Proposals waiting with no steward who can approve them: ${n}. Choose a steward. The proposals then appear in that steward's queue.`,
  inactiveNotMember: (scope: string): string => `Inactive: no longer a member of ${scope}`,
  broken: (scope: string): string => `Nobody can read ${scope}: Witan cannot read the members of one of its groups.`,
  orgBody: "Everyone in the organisation can read what is published here.",
  orgStewards: "All administrators are stewards here. To add a steward, make the person an administrator.",
  orgName: "Change the organisation name in Settings",
  back: (name: string): string => `Back to ${name}`,
} as const;

// ---- Agents (Task 18; Uma F9, wireframes 12 to 15) ------------------------------------------------------------------------------------------------

/** The legend of the earlier grants on the approval form, also named by the note on cells denied before. */
const EARLIER_H = "Access it had before";
const MODE_CHOOSE = "Choose scopes and actions";

/** The words of a warning that hold no host: the declared texts of conformance section 1 (served by the test build) are these, so a case can find the warning whatever hosts it shows. */
const LOOPBACK_TAIL = "Any other program on that computer could claim to be it.";
const OTHER_ORIGIN_TAIL = "Witan cannot tell whether that address belongs to the same app.";
const LOOPBACK_AND_OTHER = "this agent returns both to the person's own computer and to a website. Any other program on that computer could claim to be it, and Witan cannot tie it to one website.";
const REGISTERED_TAIL = "Witan cannot tell which app answers at that address.";
const DYNAMIC_REGISTRATION = "this agent registered itself with Witan. Nobody has checked its name or website.";
export const AGENT_WARNING_TEXTS = { A3: [LOOPBACK_TAIL], A4: [OTHER_ORIGIN_TAIL, REGISTERED_TAIL, LOOPBACK_AND_OTHER, DYNAMIC_REGISTRATION] } as const;

export const AGENTS = {
  h1: "Agents",
  intro: "An agent is an AI app that people use with Witan. An agent can never see more than the person using it. Here you decide how much of that it may use.",
  empty: "No agent has signed in yet. Agents appear here after someone connects an AI app to Witan and signs in. Until you approve one, it can use only that person's private notes.",
  sections: { new: "New", approved: "Approved", blocked: "Blocked" } as const,
  website: "Website",
  clientId: "Client ID",
  description: "Its own description",
  /**
   * An accessible name: the address that tells two agents apart (Uma M1), then the name the agent chose, last, after "calls itself" in quotes, so it cannot read as
   * part of the label (Kai, DESIGN-B). A name an administrator gave when registering the client is the server's own and stays first, with its qualifier.
   */
  /** `identity`: what the server knows, the host before the client-chosen address (Kai L1); the name the agent chose comes last. */
  labelOf: (name: string | undefined, address: string, given: boolean, identity: string): string =>
    name === undefined ? identity : given ? `${name}, name given when it was registered, ${address}` : `${identity}, calls itself "${name}"`,
  returnsTo: "Returns to",
  identityCheck: "Identity check",
  level: { A1: "A1: it proves its identity with a key", A2: "A2: its identity is tied to its own website", A3: "A3", A4: "A4" } as const,
  warningLead: "Warning:",
  reason: {
    loopback_only: (hosts: string): string => `this agent returns only to the person's own computer (${hosts}). ${LOOPBACK_TAIL}`,
    /** A pre-registered client published no description, and its client ID is no site (#150). */
    redirect_other_registered: (returns: string): string => `this agent sends people back to ${returns} and does not prove its identity with a key. ${REGISTERED_TAIL}`,
    redirect_other_origin: (returns: string, site: string): string => `this agent sends people back to ${returns}, which is not where it published its description (${site}). ${OTHER_ORIGIN_TAIL}`,
    loopback_and_other: LOOPBACK_AND_OTHER,
    dynamic_registration: DYNAMIC_REGISTRATION,
  } as const,
  resetNote: "It changed how it signs in, so it was set back to New and its access was removed.",
  seeChanged: "See what changed",
  approve: "Approve and set access",
  approveLabel: (name: string): string => `Approve and set access: ${name}`,
  block: "Block",
  blockLabel: (name: string): string => `Block ${name}`,
  unblock: "Unblock",
  unblockLabel: (name: string): string => `Unblock ${name}`,
  changeAccess: "Change access",
  changeAccessLabel: (name: string): string => `Change access: ${name}`,
  details: "Details",
  detailsLabel: (name: string): string => `Details: ${name}`,
  // One agent
  identityH: "Identity",
  nameGivenNote: "(given when it was registered)",
  method: { private_key_jwt: "Proves its identity with a key", none: "Public app, no secret", secret: "Uses a shared secret" } as const,
  signInMethod: "Sign-in method",
  registration: "Registration",
  published: (host: string, url: string): string => `Published its own description at ${host} (${url})`,
  preregistered: "Registered by an administrator",
  dcr: "Registered itself with Witan",
  changedH: "What changed",
  before: "Before",
  now: "Now",
  becauseReset: "Because of this, it was set back to New and its access was removed.",
  earlierAccess: "Access it had before (not given back):",
  giveBackHint: "You can give these back one by one when you approve it again, if you still trust this agent.",
  /** A reset removes the denies on shared scopes too, so they are listed on their own, never as access the agent had (#165). */
  earlierDenied: "Denied to it before (no longer in force):",
  denyBackHint: "You can deny these again when you approve it.",
  earlierOverridden: "Allowed before, but a Deny overrode it, so it did not have it:",
  /** After an allow that a deny on a narrower place limited, in the list of access it had. The denied places can be all there were, so it may have had none (#174). */
  limitedMark: "(limited by a Deny, so it had less than this, possibly none of it)",
  /** Beside an "Allow again" box on the approval form, for an allow that an earlier deny overrode or limited. */
  deniedPartHelp: { overridden: "Overridden by a Deny, so it did not have it.", limited: "Limited by a Deny, so it had less than this, possibly none of it." } as const,
  /** Only when a listed allow was overridden or limited by a deny (#174). */
  withoutDenies: "Giving access back without its denies can give more than it had before.",
  statusH: "Status",
  statusNew: "New. It can use only each person's private notes.",
  statusApproved: "Approved.",
  statusBlocked: "Blocked. Its sessions were ended. It cannot read or write anything.",
  blockedNewNote: "It goes back to New when you unblock it. Choose its access when you approve it.",
  blockedNarrow: (name: string): string => `While ${name} is blocked you can only remove access or add a Deny. Unblock it to give it more.`,
  accessH: "Access",
  accessNone: "Can use only each person's private notes.",
  accessNothing: "It has no access to any notes.",
  accessAllowed: "Allowed",
  accessDenied: "Denied",
  // After an approval or a save, on the result line (#153). No scope is named and no tool answer changes. Proposing also needs writing private notes, and
  // proposing a saved note needs reading them (REQ-AUTHZ-042).
  reach: (r: { propose: boolean; write: boolean; read: boolean; shared: boolean; correct: boolean }): string => {
    if (r.propose && r.write) {
      return r.read
        ? "It can propose to a shared scope when the person belongs to it."
        : "It can propose a new note to a shared scope as it writes it, when the person belongs to it. It cannot propose a saved note, because it cannot read private notes.";
    }
    if (r.correct) return "It can propose corrections of shared notes when the person belongs to the scope. It cannot propose new notes.";
    const uses = r.shared ? "" : r.read || r.write ? "It can use private notes only. " : "It cannot use any notes. ";
    return `${uses}It cannot propose to any shared scope yet${r.propose ? ", because it may not write personal notes" : ""}.`;
  },
  reachChange: "Change its access",
  // Matrix
  actions: { read: "Read", write_private: "Write personal notes", propose: "Propose for sharing", supersede: "Propose corrections", reject: "Reject proposals", delete: "Delete" } as const,
  actionShort: { read: "Read", write_private: "Write", propose: "Propose", supersede: "Correct", reject: "Reject", delete: "Delete" } as const,
  rowPrivate: "Each person's private notes",
  rowGroups: "Every group scope",
  rowOrg: "Organisation",
  matrixCaption: "Access by scope",
  notSet: "Not set",
  allow: "Allow",
  deny: "Deny",
  doesNotApply: "Does not apply",
  denyWins: "Deny wins over Allow. An agent is never allowed to approve or declassify proposals, restore or roll back versions, erase personal data, or manage Witan. People do those on these pages.",
  cellLabel: (action: string, row: string): string => `${action} in ${row}`,
  // Approve
  approveH1: (name: string): string => `Approve ${name} and set its access`,
  /** Never names the agent: the page heading above it does, by what the server knows (decision #348). */
  howMuch: "How much may this agent do?",
  modePersonal: "Personal notes only",
  // True whatever the table holds, since the table counts under every option (Uma U-3, Quinn Q-5), and with "Allow again" ticked (Rex round 5 issue 4). It names
  // "Allow again" only where the form has such a box (Uma DB-4 S1).
  modePersonalHelp: (allowAgain: boolean): string =>
    `It reads, writes and deletes each person's own private notes, unless the table below says otherwise. Shared scopes stay closed unless you allow them there${allowAgain ? ` or tick "Allow again" for them under "${EARLIER_H}"` : ""}. These are saved as access you can change later.`,
  modePreset: "Read, propose and propose corrections in every shared scope the person belongs to",
  modePresetHelp: "Rejecting and deleting are not included; add them for a scope below if you need them.",
  modePresetOff: "Not available for this agent, because its identity is not checked well enough. Choose specific scopes below.",
  modeChoose: MODE_CHOOSE,
  modeChooseHelp: "Set each cell of the table below.",
  // Before the table and outside the choice of option, so it holds under every option (REQ-ADM-042, Uma U-1).
  prefillNote:
    "The cells for each person's private notes start at Allow for reading, writing and deleting, as a new agent has them, unless the agent already had a setting for one. What you set in the table is saved under whichever option you choose. Change a cell to Not set or Deny if the agent should not have it.",
  /**
   * The private cells that start at Not set because of an earlier deny, named in the table's words, what Not set gives under one by one, and that under any
   * other option it gives Allow (REQ-ADM-042; Uma round 5: one sentence whatever options are offered).
   */
  deniedBeforeNote: (cells: readonly string[]): string => {
    const one = cells.length === 1;
    const all = [...cells];
    const last = all.pop() ?? "";
    const it = one ? "it" : "them";
    return `${all.length === 0 ? last : `${all.join(", ")} and ${last}`} ${one ? "was" : "were"} denied before, so ${one ? "it starts" : "they start"} at Not set. Under "${MODE_CHOOSE}", Not set gives no access there. With any other option, a cell left at Not set is given Allow. To keep ${it} out, set ${it} to Deny, or tick "Deny again" for ${it} under "${EARLIER_H}".`;
  },
  /** The mark under the control of a cell denied before, which the note above the table names (Ivy round 5). */
  deniedBeforeMark: "Denied before",
  giveAgain: (effect: "allow" | "deny", cell: string): string => `${effect === "allow" ? "Allow again" : "Deny again"}: ${cell}`,
  earlierH: EARLIER_H,
  approveButton: "Approve and save access",
  // The warning page before a save (Uma, with Kai's words).
  sharedAllowH: "On shared scopes, this will allow:",
  noLongerDenied: (cell: string): string => `No longer denied: ${cell}`,
  nothingSaved: "Nothing is saved yet.",
  saveAccess: "Save access",
  changeH1: (name: string): string => `Change the access of ${name}`,
  changeNote: "Removing access and adding a Deny save straight away. Giving more access asks you to confirm it is you.",
  // Block
  blockH1: (name: string): string => `Block ${name}?`,
  blockBody: (name: string): string => `${name} is cut off for everyone at once: every session through it ends, and it can no longer read or write anything. Proposals it already made stay, but stewards cannot publish them while it is blocked. You can unblock it later.`,
  blockButton: "Block agent",
  unblockH1: (name: string): string => `Unblock ${name}?`,
  unblockApproved: (name: string): string => `${name} goes back to Approved with the access it had before it was blocked.`,
  unblockNew: (name: string): string => `${name} goes back to New. It can use only each person's private notes until you approve it.`,
  unblockButton: "Unblock agent",
  cancel: "Cancel",
  back: (name: string): string => `Back to ${name}`,
  agentFallback: "This agent",
  notOffered: "This action is not offered for this agent. Nothing was changed.",
  approvedMeanwhile: (name: string): string => `${name} was approved while you were confirming it is you, so your approval was not saved. Check the access it has now and change it if needed.`,
  blockedMeanwhile: (name: string): string => `${name} was blocked while you were confirming it is you, so your approval was not saved.`,
  cannotApprove: "This agent cannot be approved now. Nothing was changed.",
  checkAccess: "Check its access",
} as const;

// ---- Alerts and named notices (Task 19; Uma F10, wireframes 16 and 17) ---------------------------------------------------------------------------

export const ALERTS = {
  h1: "Integrity alerts",
  intro: "Witan raises an alert when it finds data it could not open or check. Alerts never contain the content of notes, and alerts about notes never say which note, because you may not be allowed to read it.",
  empty: "No integrity alerts in the last 90 days.",
  unseenH: "Not seen by you",
  seenH: "Seen by you",
  noneUnseen: "You have seen every alert.",
  footer: "Marking an alert as seen moves it here for you only. Other administrators still see it as not seen. Alerts stay listed for 90 days after they last happened.",
  stillCase: "Still the case.",
  noLonger: "No longer the case.",
  once: "Happened once, on",
  times: (n: number): string => `Happened ${n} times.`,
  first: "First on",
  last: "last on",
  markSeen: "Mark as seen",
  markLabel: (short: string): string => `Mark as seen: ${short}`,
  openAccount: "Open the account",
  openGroup: "Open the group",
  openScopes: "Open scopes",
  openAudit: "Open the audit log",
  openSettings: "Open the settings",
  unknown: "Witan raised an integrity alert that this page has no description for. Tell the person who runs the server.",
  unknownShort: "alert",
} as const;

/** One alert kind: its text (a function of the subject text) and the short name a screen reader hears on its button. */
export const ALERT_KIND: Record<string, { short: string; text: (subject: string, inner: string) => string }> = {
  person_record: {
    short: "account record could not be opened",
    text: (s) => `An account record could not be opened${s}. The account cannot sign in. Tell the person who runs the server; restoring from a backup is the way back.`,
  },
  item: {
    short: "stored note could not be opened",
    text: () => "A stored note could not be opened. It is hidden from everyone until this is fixed. The person who runs the server can find out which note it is with the command \"witan alerts\".",
  },
  item_row_mismatch: {
    short: "note does not match its record",
    text: () =>
      "The stored data of a note does not match what Witan recorded about it, so nobody can see that note. If somebody deleted it, the delete is not finished: its key still exists, and Witan tries again every hour. This can mean the database was changed outside Witan. Tell the person who runs the server.",
  },
  status_scope: {
    short: "note in a state that is not allowed",
    text: () => "Witan found a note in a state that only a change outside Witan can cause. Nobody can see it. Tell the person who runs the server.",
  },
  audit_chain: {
    short: "audit log failed its check",
    text: (s) => `The audit log failed its check${s}. Records may have been changed or removed outside Witan.`,
  },
  group_name: {
    short: "group name could not be opened",
    text: (s) => `A group name could not be opened${s}. Its members and access are not affected. You can give it a name again.`,
  },
  scope_name: {
    short: "scope name could not be opened",
    text: () =>
      "A scope name could not be opened, so notes that need to show it are hidden. On the Scopes page it is listed as Unknown scope: open it and give it its name again. This can mean the database was changed outside Witan, so also tell the person who runs the server.",
  },
  passkey_counter: {
    short: "passkey reported an older use count",
    text: (s, inner) => (s === "" ? "A passkey reported an older use count than before. It may have been copied." : `A passkey of the account ${inner} reported an older use count than before. It may have been copied.`),
  },
  directory_plaintext: {
    short: "account data still stored without encryption",
    text: () =>
      "After the last upgrade, some account data was still found stored without encryption. Tell the person who runs the server: the upgrade has to finish, and backups made before it still hold that data.",
  },
  read_audit: {
    short: "record of who opened which notes could not be opened",
    text: () => "A record of who opened which notes could not be opened. It may have been changed. Ask the person who runs the server to look at it.",
  },
  erasure_log_behind: {
    short: "list of deleted notes not saved outside the database",
    text: () =>
      "Witan keeps a list of deleted notes in a file outside the database. That file is missing, or it has not been up to date for more than an hour. The deletes themselves are done. But if the database is lost and a backup is put back, those notes can be read again. Tell the person who runs the server.",
  },
  erasure_log_ahead: {
    short: "deleted notes may be readable again",
    text: () =>
      "The file with the list of deleted notes has a delete that the database does not know. The database was probably put back from an older backup, so a note that somebody deleted may be readable again. Tell the person who runs the server now. A restore with that file puts it right. Until then, nobody should delete a note, because that makes the restore harder.",
  },
  erasure_log_replaced: {
    short: "list of deleted notes was damaged or not ours",
    text: () =>
      "The file with the list of deleted notes was damaged, or it belongs to another Witan server. Witan kept it under another name and wrote a new one from the database. Tell the person who runs the server. If the database was put back from an older backup, a note that somebody deleted may be readable again. If two servers use the same folder, each needs its own.",
  },
  keyring: {
    short: "organisation key could not be opened",
    text: () => "Witan could not open the key that protects this organisation's data. Tell the person who runs the server now.",
  },
};

// Notices read by an administrator (REQ-PRIN-026 exception 2; Uma I8: no pronoun for an account). `name` is the account's name, or null when its record does not open.
const who = (name: string | null): string => (name === null ? "an account whose record cannot be opened" : name);
const poss = (name: string | null): string => (name === null ? "an account whose record cannot be opened" : `${name}'s account`);

export const NOTICE_ADMIN: Record<string, (name: string | null) => string> = {
  password_reenabled: (n) => `Password sign-in was turned back on for ${who(n)}`,
  factor_bound: (n) => `A second factor was added to ${poss(n)}`,
  factor_removed: (n) => `A second factor was removed from ${poss(n)}`,
  factor_disabled: (n) => `An authenticator app of ${poss(n)} was turned off after too many wrong codes`,
  factors_reset: (n) => `All second factors of ${poss(n)} were reset`,
  recovery_used: (n) => `A recovery code was used to sign in to ${poss(n)}`,
  recovery_codes_reissued: (n) => `A new set of recovery codes was issued for ${poss(n)}`,
  first_factor_privileged: (n) => `A second factor was added to ${poss(n)}, which holds extra access`,
  password_changed: (n) => `The password of ${poss(n)} was changed`,
  setup_completed: (n) => `${who(n)} set up the account`,
  setup_code_stopped: (n) => `The setup code of ${poss(n)} was stopped after too many wrong tries`,
  admin_granted: (n) => `${who(n)} was made an administrator`,
  admin_removed: (n) => `${who(n)} is no longer an administrator`,
  account_enabled: (n) => `${poss(n)} was turned back on`,
  account_disabled: (n) => `${poss(n)} was turned off`,
};

/** What an administrator does about it, for the kinds where there is something to do (wireframe 16). */
export const NOTICE_ADVICE: Record<string, string> = {
  recovery_used: "If the person did not expect this, someone else may know the password. Turn the account off first, then reset its second factors.",
  factor_disabled: "Someone may know the password.",
};

/** Notices about the reader's own account (slice 3 kinds; the existing nine stay with `web/notices.ts`). */
export const NOTICE_HOLDER: Record<string, string> = {
  signed_out_everywhere: "You were signed out everywhere by an administrator",
  account_enabled: "Your account was turned back on by an administrator",
  account_disabled: "Your account was turned off by an administrator",
  admin_granted: "You were made an administrator",
  admin_removed: "You are no longer an administrator",
};
export const NOTICE_OPEN_ACCOUNT = "Open the account";
export const NOTICE_OPEN_NAMED = (name: string): string => `Open ${name}'s account`;

// ---- Audit log (Task 20; Uma wireframes 19 and 20) -----------------------------------------------------------------------------------------------

export const AUDIT = {
  h1: "Audit log",
  intro: 'Every change to accounts, second factors, groups, scopes, agents, shared notes and keys is recorded here, and the record cannot be changed. Notes are never named here. Where an entry involves notes or scopes you are not a member of, it says "versions or scopes you cannot see".',
  checkH: "Check the audit log",
  checkHelp: "This reads every record. On a large log it can take a minute.",
  headsLabel: "Chain heads you kept (optional)",
  headsHelp: "Paste the content of each file you kept.",
  headsOr: "Or paste the chain heads",
  headsPickHelp: "Choose the files you downloaded earlier. Up to 10 files.",
  checkButton: "Check the audit log",
  entriesH: "Entries",
  what: "What",
  person: "Person",
  personHelp: "Person: paste the whole reference. Spaces and capital letters do not matter.",
  from: "From",
  to: "To",
  datesUtc: "Dates and times are in UTC.",
  show: "Show",
  everything: "Everything",
  groups: { accounts: "Accounts", factors: "Second factors", groups_scopes: "Groups and scopes", agents: "Agents", versions: "Shared notes", settings_keys: "Settings and keys", server: "The server" } as const,
  colTime: "Time",
  colWho: "Who",
  colWhat: "What",
  tableCaption: "Audit log entries",
  none: "No entries match these filters.",
  clear: "Clear filters",
  newer: "Newer entries",
  older: "Older entries",
  oldest: "These are the oldest entries.",
  outOfDate: "This page of the list is out of date.",
  firstPage: "Go to the newest entries",
  badDate: "A date was not understood and was left out. Use the date picker or year-month-day.",
  noPerson: "No account has this reference.",
  hidden: "versions or scopes you cannot see",
  // Check results (wireframe 20)
  intact: (n: number, newest: number, when: string): string => `The audit log is intact. ${n.toLocaleString("en-US")} records checked. Newest record: number ${newest.toLocaleString("en-US")}, written on ${when}.`,
  intactKept: (n: number, kept: number): string => `The audit log is intact. ${n.toLocaleString("en-US")} records checked. ${kept === 1 ? "The chain head you chose is" : `The ${kept} chain heads you chose are`} in the log.`,
  downloadHead: "Download the chain head",
  keepFile: "Keep this file somewhere outside this server. A later check can then show whether records were removed.",
  broken: (seq: number, reason: string): string => `The audit log failed its check. The first problem is at record ${seq}: ${reason}. This means records were changed or removed outside Witan. Tell the person who runs the server.`,
  keyDown: "The audit log cannot be checked now, because Witan cannot reach its key service. Try again in a few minutes.",
  checked: (n: number): string => `${n.toLocaleString("en-US")} records checked.`,
  keptHead: (seq: number, found: boolean): string => `Chain head at record ${seq.toLocaleString("en-US")}: ${found ? "in the log" : "not in the log"}.`,
  warningLead: "Warning:",
  reasons: {
    missing_start: "the first record is missing",
    sequence_gap: "a record is missing",
    sequence_duplicate: "a record appears twice",
    epoch_order: "a record is signed with the wrong key",
    unknown_epoch: "a record is signed with the wrong key",
    mac_mismatch: "a record was changed",
    head_mismatch: "the newest record does not match the saved head",
    floor_invalid: "the saved starting point is damaged",
    below_floor: "records before the saved starting point are missing",
    kept_head_missing: "a chain head you kept is not in the log",
  } as const,
  // Entry sentences (the "What" column)
  unknownPerson: (ref: string): string => `Unknown person (${ref})`,
  localOperator: "Local operator",
  server: "Witan",
  provider: "The hosting provider's staff",
  anAgent: "An agent",
  /** An agent named on an entry: its client ID in the sentence, and the name an administrator gave when registering it. A name the agent chose is not in the sentence: it follows in a block of its own (Kai, DESIGN-B). */
  theAgent: "the agent",
  clientIdLead: "Client ID:",
  somebody: "Someone",
  reasonWords: { factors_lost: "lost every factor", factors_compromised: "a factor may have been taken", other: "other", key_exposed: "the key may have been exposed", host_compromised: "the server may have been broken into", staff_change: "someone left or changed role", precaution: "a precaution" } as const,
} as const;

// ---- Settings (Task 20; Uma wireframe 21) --------------------------------------------------------------------------------------------------------

export const SETTINGS = {
  h1: "Settings",
  orgH: "Organisation name",
  orgUnset: "No name set",
  orgChange: "Change the organisation name",
  orgH1: "Change the organisation name",
  orgLabel: "Organisation name",
  orgHelp: "People see this name where Witan shows the organisation.",
  orgSave: "Save name",
  windowH: "Observation window",
  windowText: (h: number): string =>
    `When someone asks an agent to write a note, Witan checks what that person read in the last ${h} ${h === 1 ? "hour" : "hours"}. If they read something from another scope, that scope's steward must agree before the note is shared more widely. A longer window catches more; a shorter one asks stewards less often.`,
  windowLabel: "Hours",
  windowRange: "1 to 24",
  windowSave: "Save window",
  windowNote: "A shorter window takes effect after the current window has passed. A longer window takes effect at once.",
  windowPending: (hours: number, at: string, current: number): string => `The observation window changes to ${hours} ${hours === 1 ? "hour" : "hours"} on ${at}. Until then ${current} ${current === 1 ? "hour" : "hours"} stays in force.`,
  factsH: "How this server is set up",
  factsIntro: "These are set by the person who runs the server.",
  keyOwnership: "Key ownership",
  keyFile: "Your organisation holds the main key. It is in a file on this server, so anyone who can read this server's files can read the data.",
  keyProvider: "The main key is in a key service run for your organisation alone.",
  keyByok: "The main key is in your organisation's own key service.",
  keyUnknown: "Witan could not say where the main key is held. Ask the person who runs the server.",
  erasure: "Erasure bound",
  erasureText: (days: number): string =>
    `${days} days. After an erasure, the person's private notes in Witan's backups can no longer be opened once ${days} days have passed. Shared notes they wrote stay. Copies made outside Witan's backup procedure are not covered. Erasing a person is not built yet.`,
  erasureUnknown: "Not stated by this server.",
  notices: "Security notices",
  noChannel: "No email channel is set up. Notices are shown at each person's next sign-in.",
  channel: "Email is set up.",
  channelLink: "See which accounts it cannot reach",
  lifetimes: (tokenMinutes: number, sessionHours: number, linkMinutes: number): string =>
    `Agents' access tokens last ${tokenMinutes} ${tokenMinutes === 1 ? "minute" : "minutes"}. A sign-in on these pages lasts ${sessionHours} ${sessionHours === 1 ? "hour" : "hours"}. Approval links last ${linkMinutes >= 60 && linkMinutes % 60 === 0 ? `${linkMinutes / 60} ${linkMinutes === 60 ? "hour" : "hours"}` : `${linkMinutes} minutes`}.`,
  dcr: (on: boolean): string => `Agents can register themselves: ${on ? "yes" : "no"}.`,
  keyServiceDown: "Witan cannot reach its key service now. Changes that need a key are paused.",
  keysH: "Signing keys",
  keysIntro: "Signing keys are what Witan uses to sign the tokens it gives to agents.",
  keysCaption: "Signing keys",
  colKey: "Key",
  colState: "State",
  stateCurrent: "In use",
  stateRetired: "Retired",
  revoke: "Revoke",
  revokeLabel: (id: string): string => `Revoke signing key ${id}`,
  rotate: "Replace the signing key",
  noKeys: "No signing key is listed.",
  rotateH1: "Replace the signing key?",
  rotateBody: "Witan makes a new signing key and uses it from now on. Tokens signed with the current key keep working until they end.",
  rotateButton: "Replace signing key",
  revokeH1: (id: string): string => `Revoke signing key ${id}?`,
  revokeCurrent: "This is the key in use. Revoking it makes a new key at once. The access tokens it signed stop working; agents get new ones on their own, and nobody has to sign in again.",
  revokeRetired: "This key is no longer used to sign. Tokens signed with it stop working.",
  revokeButton: "Revoke signing key",
  why: "Why?",
  reasons: {
    key_exposed: { label: "The key or a backup holding it may have been copied", advice: true },
    host_compromised: { label: "The server may have been broken into", advice: true },
    staff_change: { label: "Someone with access left or changed role", advice: false },
    precaution: { label: "No known exposure, as a precaution", advice: false },
    other: { label: "Other", advice: false },
  } as const,
  orgKeyAdvice: "If you choose this, also tell the person who runs the server, so they can check the server itself.",
  rotateExposed: "If the key may have been copied, revoke it instead: replacing it keeps tokens signed with it working until they end.",
  cancel: "Cancel",
  back: "Back to settings",
  notOffered: "This action is not offered now. Nothing was changed.",
} as const;
