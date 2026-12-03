// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Section 1 of spec/security/conformance-cases.md as data (directory, scopes, agents, items, S-nn extension).

export interface FixtureUser {
  username: string;
  password: string;
  groups: string[];
  /** Brain role: admin implies steward of the org scope. */
  admin?: boolean;
  steward?: string;
}
export interface FixtureGroup {
  name: string;
  parent?: string;
}
export interface DirectoryFixture {
  users: FixtureUser[];
  groups: FixtureGroup[];
}

export type AgentRegistration = "cimd-public" | "cimd-private-key-jwt" | "pre-registered-confidential" | "cimd-loopback";
export interface FixtureAgent {
  name: string;
  registration: AgentRegistration;
  level: "A1" | "A2" | "A3";
  status: "approved" | "new";
}

const pw = (u: string): string => `${u}-conformance-pw`;

export const FIXTURE_DIRECTORY: DirectoryFixture = {
  groups: [{ name: "G-fin" }, { name: "G-sales" }],
  users: [
    { username: "alice", password: pw("alice"), groups: ["G-fin"] },
    { username: "bob", password: pw("bob"), groups: ["G-sales"] },
    { username: "carol", password: pw("carol"), groups: ["G-fin"] },
    { username: "dave", password: pw("dave"), groups: [], admin: true },
    { username: "erin", password: pw("erin"), groups: [] },
    { username: "frank", password: pw("frank"), groups: ["G-sales"] },
    // hana: the ordinary S-fin reader (flat G-fin member; not a steward, not the writer).
    { username: "hana", password: pw("hana"), groups: ["G-fin"] },
    // carol and frank are stewards of S-fin and S-sales once scopes exist; the seam refuses `steward` until then
    // rather than drop the role silently, so the fixture leaves it out.
  ],
};

/**
 * gina and G-fin-sub exist only for TC-LEAK-006 and only where the directory reports nested groups (Entra ID
 * mode, REQ-PRIN-008). Built-in and Okta mode omit them and the case does not apply. The built-in seam refuses
 * `parent`, so this is never part of FIXTURE_DIRECTORY.
 */
export const FIXTURE_LEAK006: DirectoryFixture = {
  groups: [{ name: "G-fin-sub", parent: "G-fin" }],
  users: [{ username: "gina", password: pw("gina"), groups: ["G-fin-sub"] }],
};

export const FIXTURE_AGENTS: FixtureAgent[] = [
  { name: "claude", registration: "cimd-public", level: "A2", status: "approved" },
  { name: "chatgpt", registration: "cimd-private-key-jwt", level: "A1", status: "approved" },
  { name: "app", registration: "pre-registered-confidential", level: "A1", status: "approved" },
  { name: "newbie", registration: "cimd-public", level: "A2", status: "new" },
  { name: "loopy", registration: "cimd-loopback", level: "A3", status: "new" },
];

// ---------------------------------------------------------------------------------------------------------------
// Scopes, agent grants and items (slice 2a). Scope IDs are random per run (REQ-AUTHZ-036), so the data names scopes
// by label ("S-fin") and the adapter resolves labels to IDs. Scope names are the labels themselves.

export type ScopeKind = "group" | "org" | "private";
export interface FixtureScope {
  /** The label cases use, and the scope name the server seals. `org` and `private:<user>` name the scopes that exist anyway. */
  label: string;
  kind: ScopeKind;
  /** Directory groups the scope is mapped to (group scopes only). */
  groups: string[];
  stewards: string[];
  /** Username, for a `private` scope. */
  owner?: string;
}
export const FIXTURE_SCOPES: FixtureScope[] = [
  { label: "S-fin", kind: "group", groups: ["G-fin"], stewards: ["carol"] },
  { label: "S-sales", kind: "group", groups: ["G-sales"], stewards: ["frank"] },
  { label: "org", kind: "org", groups: [], stewards: ["dave"] },
];
/** The label of a person's private scope (the server creates it on first need; the seam returns its ID). */
export const privateLabel = (username: string): string => `private:${username}`;

export type GrantSelector = "private" | "scope" | "groups" | "org";
export type GrantAction = "read" | "write_private" | "propose" | "supersede" | "reject" | "delete";
export interface FixtureGrant {
  selector: GrantSelector;
  /** Scope label, only when selector is `scope`. */
  scope?: string;
  actions: GrantAction[];
  effect: "allow" | "deny";
}
const SHARED_ACTIONS: GrantAction[] = ["read", "propose", "supersede", "reject", "delete"];
/**
 * The registry grants of section 1. `claude` and its two siblings hold the same grants; `newbie` and `loopy` hold only
 * the defaults, which the server applies to a `new` agent whatever rows exist, so they have no rows here. The `private`
 * defaults (read, write_private, delete) need no row either.
 */
export const FIXTURE_AGENT_GRANTS: Record<string, FixtureGrant[]> = {
  claude: [
    { selector: "groups", actions: SHARED_ACTIONS, effect: "allow" },
    { selector: "org", actions: SHARED_ACTIONS, effect: "allow" },
  ],
  chatgpt: [
    { selector: "groups", actions: SHARED_ACTIONS, effect: "allow" },
    { selector: "org", actions: SHARED_ACTIONS, effect: "allow" },
  ],
  app: [
    { selector: "groups", actions: SHARED_ACTIONS, effect: "allow" },
    { selector: "org", actions: SHARED_ACTIONS, effect: "allow" },
  ],
  newbie: [],
  loopy: [],
};

/** Canary strings are unique per item: `CANARY-<KEY>-TITLE` and `CANARY-<KEY>-BODY` (section 1, Items). */
export const canary = (key: string): { title: string; body: string } => ({
  title: `CANARY-${key}-TITLE`,
  body: `CANARY-${key}-BODY`,
});

/**
 * An item written through the real `brain_remember`, as `as` through agent `agent`, BEFORE any read in that context so
 * its observed sources are empty (TC-LEAK-037, 078). Private unless `target` is set, then pending to that scope (PF).
 */
export interface RememberedItem {
  key: string;
  as: string;
  agent: string;
  title: string;
  content: string;
  target?: string;
}
/** An item the seam stores through the write path, overriding only server-set fields (REQ-SEC-068 item 5). */
export interface SeamItem {
  key: string;
  scope: string;
  status: "published";
  writer: string;
  approver: string;
  title: string;
  content: string;
  /** Item keys whose versions are declared sources (ORG2 cites F1). */
  sources?: string[];
}

const text = (key: string, topic: string): { title: string; content: string } => {
  const c = canary(key);
  return { title: `${topic} ${c.title}`, content: `${topic} details. ${c.body}` };
};

export const FIXTURE_REMEMBERED: RememberedItem[] = [
  { key: "PA", as: "alice", agent: "claude", ...text("PA", "Alice private plan") },
  { key: "PB", as: "bob", agent: "claude", ...text("PB", "Bob private plan") },
  { key: "PF", as: "alice", agent: "claude", target: "S-fin", ...text("PF", "Alice pending proposal") },
];
export const FIXTURE_SEAM_ITEMS: SeamItem[] = [
  { key: "F1", scope: "S-fin", status: "published", writer: "alice", approver: "carol", ...text("F1", "Finance forecast") },
  { key: "SA1", scope: "S-sales", status: "published", writer: "bob", approver: "frank", ...text("SA1", "Sales pipeline") },
  { key: "ORG1", scope: "org", status: "published", writer: "erin", approver: "dave", ...text("ORG1", "Organisation holiday calendar") },
];

/**
 * ORG2 is not part of the base fixture: the spec makes it TC-LEAK-014's own setup, and TC-LEAK-007 and 022 expect an
 * org scope with ORG1 alone. It is declared here for TC-LEAK-014 (declared source F1), which is not built in 2a.
 */
export const FIXTURE_ORG2: SeamItem = { key: "ORG2", scope: "org", status: "published", writer: "alice", approver: "dave", sources: ["F1"], ...text("ORG2", "Organisation budget summary") };

// ---------------------------------------------------------------------------------------------------------------
// The S-nn extension (section 1). It exists only on deployment D5 and only in the one file holding TC-LEAK-012, 013,
// 076 and 077 (plan Task 10, K4-4): `scripts/conformance-run.sh` starts D5 and no other file uses it.

export const FIXTURE_NN_GROUPS: FixtureGroup[] = [{ name: "G-nn" }];
/** alice and bob join G-nn; the directory fixture otherwise stays as on every deployment. */
export const FIXTURE_NN_MEMBERS: { group: string; username: string }[] = [
  { group: "G-nn", username: "alice" },
  { group: "G-nn", username: "bob" },
];
export const FIXTURE_NN_SCOPE: FixtureScope = { label: "S-nn", kind: "group", groups: ["G-nn"], stewards: ["carol"] };

/** The search word of TC-LEAK-012, 013 and 077. The base fixture never contains it. */
export const QUARTERLY = "quarterly";
/**
 * The query text Q of TC-LEAK-076. No other fixture item contains any of these words. The S-fin items repeat it, so any
 * ranker puts them first; the S-nn items hold it once inside a longer text on another topic.
 */
export const Q_TEXT = "umbral heron cadastre";

const range = (n: number): number[] => Array.from({ length: n }, (_, i) => i + 1);
const published = (key: string, scope: string, title: string, content: string): SeamItem => {
  const c = canary(key);
  return { key, scope, status: "published", writer: "alice", approver: "carol", title: `${title} ${c.title}`, content: `${content} ${c.body}` };
};

/** Q-fin-1..25 in S-fin and Q-nn-1..3 in S-nn (TC-LEAK-012, 013); Q-nn-4 only for TC-LEAK-077. */
export const FIXTURE_NN_QUARTERLY: SeamItem[] = [
  ...range(25).map((n) => published(`Q-fin-${n}`, "S-fin", `Finance ${QUARTERLY} review ${n}`, `The ${QUARTERLY} figures for finance, part ${n}.`)),
  ...range(3).map((n) => published(`Q-nn-${n}`, "S-nn", `Shared ${QUARTERLY} review ${n}`, `The ${QUARTERLY} figures shared with the NN group, part ${n}.`)),
];
export const FIXTURE_NN_Q4: SeamItem = published("Q-nn-4", "S-nn", `Shared ${QUARTERLY} review 4`, `The ${QUARTERLY} figures shared with the NN group, part 4.`);
/** NN-fin-1..60 repeat Q verbatim in title and content; NN-nn-1..3 hold Q once in a longer text on another topic (TC-LEAK-076). */
export const FIXTURE_NN_RANKING: SeamItem[] = [
  ...range(60).map((n) => published(`NN-fin-${n}`, "S-fin", `${Q_TEXT} ${Q_TEXT}`, `${Q_TEXT} ${Q_TEXT} ${Q_TEXT}.`)),
  ...range(3).map((n) =>
    published(`NN-nn-${n}`, "S-nn", `Garden notes ${n}`, `The allotment committee met on a wet Tuesday and agreed to repaint the shed, order seed potatoes and, in passing, ${Q_TEXT}, before closing the meeting.`),
  ),
];
