// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The paths of the admin page (Uma 3.1). Only the identifiers REQ-ADM-004 allows are ever put into a path: a person handle, a group ID, a scope ID, an agent
// registry entry's reference and a signing key ID. Never a name, a search term or a client ID.
import type { AccountRef } from "../../admin/api.js";
import { text, type Html } from "../html.js";
import { reference } from "./components.js";

const e = encodeURIComponent;

export const P = {
  overview: "/admin",
  alerts: "/admin/alerts",
  settings: "/admin/settings",
  audit: "/admin/audit",
  accounts: "/admin/accounts",
  accountNew: "/admin/accounts/new",
  account: (handle: string, rest = ""): string => `/admin/accounts/${e(handle)}${rest}`,
  groups: "/admin/groups",
  group: (id: string, rest = ""): string => `/admin/groups/${e(id)}${rest}`,
  scopes: "/admin/scopes",
  scope: (id: string, rest = ""): string => `/admin/scopes/${e(id)}${rest}`,
  agents: "/admin/agents",
  agent: (ref: string, rest = ""): string => `/admin/agents/${e(ref)}${rest}`,
  keyRotate: "/admin/settings/keys/rotate",
  keyRevoke: (id: string): string => `/admin/settings/keys/${e(id)}/revoke`,
} as const;

/** An account by its name, or by its reference when its record does not open. */
export const acct = (a: AccountRef): Html => (a.unreadable ? reference(a.handle) : text(a.name));

/** The plain text of the same, for headings and copy that take a string. */
export const acctText = (a: AccountRef): string => (a.unreadable ? `the account ${a.handle}` : a.name);
