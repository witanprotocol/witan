// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Shared fixtures of the admin page tests: typed values of the read models, and a helper to find a form token in a page.
import type {
  AccountDetail, AccountRef, AccountSummary, AgentDetail, AgentRef, AgentSummary, FormToken, GroupId, GroupRef, PersonHandle, ScopeId, ScopeRef,
} from "../../../src/admin/api.js";

export const H = {
  sam: "7K3M9QXA2BHD4TRW6YJC" as PersonHandle,
  carol: "CAROL9QXA2BHD4TRW6YJ" as PersonHandle,
  erin: "ERIN29QXA2BHD4TRW6YJ" as PersonHandle,
  ghost: "GHOST9QXA2BHD4TRW6YJ" as PersonHandle,
};
export const tok = (kind: string): FormToken => `tok-${kind}` as FormToken;
export const ref = (handle: PersonHandle, name: string): AccountRef => ({ handle, name });
export const unreadable = (handle: PersonHandle): AccountRef => ({ handle, unreadable: true });
export const group = (id: string, name: string | null, members = 3, over: Partial<GroupRef> = {}): GroupRef => ({ id: id as GroupId, name, shortRef: id.slice(0, 4).toLowerCase(), members, sameName: false, ...over });
export const scope = (id: string, name: string | null, kind: ScopeRef["kind"] = "group"): ScopeRef => ({ id: id as ScopeId, name, kind });

export const summary = (handle: PersonHandle, name: string, over: Partial<Extract<AccountSummary, { readable: true }>> = {}): AccountSummary => ({
  readable: true, handle, name, admin: false, stewardOf: [], status: "enabled", awaitingSetup: false, passwordDisabled: false, factors: { totp: 1, passkey: 0 }, totpDisabled: false, ...over,
});

export const detail = (account: AccountSummary, over: Partial<AccountDetail> = {}): AccountDetail => ({
  account, own: false, groups: [], lastAdmin: false, operatorCommand: false, forms: {}, ...over,
});

export const agent = (ref: string, over: Partial<AgentSummary> = {}): AgentSummary => ({ ref: ref as AgentRef, address: "https://notes.example.com/client.json", registration: "cimd", clientHost: "notes.example.com", redirectHosts: ["notes.example.com"], status: "new", reset: false, level: "A2", ...over });
export const agentDetail = (a: AgentSummary, over: Partial<AgentDetail> = {}): AgentDetail => ({
  agent: a, generation: 7, method: "private_key_jwt", registration: "cimd", earlierGrants: [], grants: [], selectors: [{ selector: { kind: "private" } }, { selector: { kind: "groups" } }, { selector: { kind: "org" }, scope: scope("org", "Example Ltd", "org") }],
  presetAllowed: true, forms: {}, ...over,
});

/** The value of a hidden field in the first form of a page whose action matches. */
export function hiddenOf(body: string, action: string, name: string): string | undefined {
  const form = body.split("<form ").find((f) => f.includes(`action="${action}"`));
  return form ? new RegExp(`name="${name}" value="([^"]*)"`).exec(form)?.[1] : undefined;
}

/** True when `needle` is inside a tag attribute anywhere in the page. */
export const inAttribute = (body: string, needle: string): boolean => [...body.matchAll(/<[^>]+>/g)].some((m) => m[0].includes(needle));
