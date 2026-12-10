// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Helpers the passkey sign-in case files share (passkey-signin.ts, crypt-033.ts, crypt-034.ts, crypt-040.ts; REQ-SEC-074 item 8, REQ-CRYPT-111 item 2): a credential the server
// does not hold, a response as TC-AUTH-030 (e) compares it, the lookup entries of the keyring read as a set (so a case finds the entry a binding added by comparing before and
// after, as the spec's informative note for TC-CRYPT-033 (b) and TC-CRYPT-034 (e) says), and a person's guard counters.
import { randomBytes } from "node:crypto";
import { SoftwareAuthenticator } from "../authenticator.js";
import type { ServerAdapter } from "../adapter.js";

/** A response as TC-AUTH-030 (e) compares it: status and body, without whitespace, request IDs and dates. */
export const answer = (r: { status: number; text: string }): string => `${String(r.status)} ${r.text.replace(/\s+/g, "").replace(/"(request_?id|date|time|at)":"[^"]*"/gi, "")}`;

/** An authenticator holding a credential the server never saw: what "a credential the server does not hold" is. */
export function strangerAuthenticator(origin: string): SoftwareAuthenticator {
  const s = new SoftwareAuthenticator(origin);
  s.register({ challenge: "Y2g", rp: { id: new URL(origin).hostname }, user: { id: randomBytes(32).toString("base64url"), name: "stranger" } });
  return s;
}

export interface LookupEntry {
  /** The MAC, lower-case hex. */
  mac: string;
  handle: string;
}
/** Every lookup entry of the keyring (names and credentials alike; the harness cannot tell them apart and needs not to). */
export async function lookupEntries(a: Pick<ServerAdapter, "sql">): Promise<LookupEntry[]> {
  const out = await a.sql("keyring", "select encode(mac, 'hex') || ' ' || person_handle from builtin_lookup order by 1");
  return out
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "")
    .map((l) => {
      const [mac = "", handle = ""] = l.split(" ");
      return { mac, handle };
    });
}
/** The entries `after` holds that `before` did not (compared by MAC). */
export const addedEntries = (before: LookupEntry[], after: LookupEntry[]): LookupEntry[] => {
  const had = new Set(before.map((e) => e.mac));
  return after.filter((e) => !had.has(e.mac));
};
/** The number of bound WebAuthn credentials, from the class M table that holds one row per bound passkey (`passkey_state`, which the factor audit records already show). */
export async function boundCredentials(a: Pick<ServerAdapter, "sql">): Promise<number> {
  return Number((await a.sql("item", "select count(*) from passkey_state")).trim());
}
/** The failure counters the server holds against one person: the password and the factor counters (REQ-SEC-062 item 3, REQ-SEC-075 item 1), as one comparable string. */
export async function guardCounters(a: Pick<ServerAdapter, "sql">, handle: string): Promise<string> {
  return (await a.sql("item", `select coalesce(string_agg(concat_ws('|', kind, pw_failures, factor_failures, pw_disabled, totp_disabled), ';' order by kind), 'none') from account_guard where subject = '${handle.replace(/'/g, "''")}'`)).trim();
}
