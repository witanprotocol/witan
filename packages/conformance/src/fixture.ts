// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Section 1 of spec/security/conformance-cases.md as data. Items come in slice 2.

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
