// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Helpers the slice 2c case files share (TC-CRYPT-033 (e) to (j), 034, 035, TC-AUTH-030 (e), 048, 049, TC-POIS-051, TC-LEAK-085, TC-CRYPT-007): storage changes made with the
// server stopped, the response for a wrong password and for an unknown account name, and scratch accounts with a TOTP factor. Written from the spec text
// (`spec/security/crypto/conformance-cases.md`, `spec/security/conformance-cases.md`) and from the table and column names the plan gives (Tasks 2 and 5):
// item store `account_records(person_handle, person_key_version, generation, sealed, updated_at, ...)`, keyring `builtin_lookup(mac, person_handle, created_at)`,
// `record_floors(person_handle, floor)`, `sealed_directory_marker`. Storage is changed with the owner credentials (`adapter.sql`), never through a seam route.
import { randomBytes } from "node:crypto";
import { expect } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { shape, uniq } from "./approval-support.js";
import type { World } from "./world.js";

/** The recovery hold H of TC-AUTH-043 (h) (and the first-binding hold Hb of REQ-SEC-080 item 5 in `holdsOf`), in the test build (24 hours, as the 2b hold cases assume), plus a margin. */
export const HOLD_MS = 24 * 3600 * 1000;
export const AFTER_HOLD_MS = HOLD_MS + 60_000;
/** A password of at least 15 code points that is not on any list (REQ-SEC-064). */
export const LONG_PASSWORD = (tag: string): string => `a-long-passphrase-${tag}-${randomBytes(4).toString("hex")}`;

/** The holds the server declares in `/__test/limits` (REQ-SEC-080 item 5), in milliseconds, each with a margin; 24 hours where the declaration is silent. */
export const holdsOf = (lim: { firstBindingHoldSeconds?: number; recoveryHoldSeconds?: number }): { first: number; recovery: number; afterFirst: number; afterRecovery: number } => {
  const first = (lim.firstBindingHoldSeconds ?? 24 * 3600) * 1000;
  const recovery = (lim.recoveryHoldSeconds ?? 24 * 3600) * 1000;
  return { first, recovery, afterFirst: first + 60_000, afterRecovery: recovery + 60_000 };
};

const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;

/** The membership rows (group ID and person column), compared as rows and not as a count; the table is found by its columns, so it works on the earlier release's layout too. */
export async function membershipRows(a: World["adapter"]): Promise<string> {
  const found = (
    await a.sql(
      "item",
      "select table_name || ' ' || (array_agg(column_name order by column_name) filter (where column_name in ('person_id','person_handle','user_id')))[1] from information_schema.columns where table_schema = 'public' and table_name in (select table_name from information_schema.columns where table_schema = 'public' and column_name = 'group_id') and column_name in ('group_id','person_id','person_handle','user_id') group by table_name having bool_or(column_name = 'group_id') and bool_or(column_name in ('person_id','person_handle','user_id')) and table_name <> 'scope_groups'",
    )
  )
    .trim()
    .split("\n")[0];
  expect(found, "control: the item store has a membership table (a table with a group ID and a person column)").toBeTruthy();
  const [table, column] = (found as string).split(" ");
  return (await a.sql("item", `select group_id || ':' || ${column} from ${table} order by 1`)).trim();
}

/**
 * A logical dump without the data rows of the named tables, and without the `setval` lines of their sequences (an identity counter moves with every row). The harness's dumps
 * are taken with `--inserts`, so a row is an `INSERT INTO public.<table> ...;` statement (possibly over several lines, up to the line that ends in `);`); a `COPY` block
 * (a dump taken without `--inserts`) is dropped too.
 */
export function withoutTable(dump: Buffer, ...tables: string[]): Buffer {
  const out: string[] = [];
  let copy = false;
  let insert = false;
  const named = (re: (t: string) => RegExp, line: string): boolean => tables.some((t) => re(t).test(line));
  for (const line of dump.toString("latin1").split("\n")) {
    if (copy) {
      if (line === "\\.") copy = false;
      continue;
    }
    if (insert) {
      if (/\);$/.test(line)) insert = false;
      continue;
    }
    if (named((t) => new RegExp(`^COPY public\\.${t} `), line)) {
      copy = true;
      continue;
    }
    if (named((t) => new RegExp(`^INSERT INTO public\\.${t} `), line)) {
      insert = !/\);$/.test(line);
      continue;
    }
    if (named((t) => new RegExp(`^SELECT pg_catalog\\.setval\\('public\\.${t}_[a-z_]*seq'`), line)) continue;
    out.push(line);
  }
  return Buffer.from(out.join("\n"), "latin1");
}

/** The first few lines in which two dumps differ (each cut to 160 characters), for a failure message: "unchanged" fails with what changed. */
export function firstDifference(x: string, y: string): string {
  const a = x.split("\n");
  const b = y.split("\n");
  const out: string[] = [];
  const bs = new Set(b);
  const as = new Set(a);
  for (const l of a) if (!bs.has(l) && out.length < 6) out.push(`- ${l.slice(0, 160)}`);
  for (const l of b) if (!as.has(l) && out.length < 12) out.push(`+ ${l.slice(0, 160)}`);
  return out.join("\n");
}

export function dirSupport(w: World) {
  const a = w.adapter;
  const acc = a.accounts;
  const pwOf = (u: string): string => `${u}-conformance-pw`;

  // ---- storage with the server stopped ---------------------------------------------------------------------------------------------------

  const stopped = async (): Promise<void> => {
    const r = await a.restart({ stop: true });
    expect(r.listening, "the server is stopped").toBe(false);
  };
  const started = async (): Promise<void> => {
    await a.restartClean();
    await a.setClock(a.serverNow());
    w.forget();
  };

  /** A copy of one person record row, in a scratch table of the item store (every column, so a put back is the whole row). */
  const copyRow = async (handle: string): Promise<string> => {
    const table = `tc_copy_${randomBytes(4).toString("hex")}`;
    await a.sql("item", `create table ${table} as select * from account_records where person_handle = ${lit(handle)}`);
    expect(Number((await a.sql("item", `select count(*) from ${table}`)).trim()), "control: the person's record row was copied").toBe(1);
    return table;
  };
  const putBack = (handle: string, table: string): Promise<string> =>
    a.sql("item", `delete from account_records where person_handle = ${lit(handle)}; insert into account_records select * from ${table}`);
  const dropCopy = (table: string): Promise<string> => a.sql("item", `drop table if exists ${table}`);
  const deleteRow = (handle: string): Promise<string> => a.sql("item", `delete from account_records where person_handle = ${lit(handle)}`);
  /** One byte of the sealed record changed (the ciphertext's middle byte). */
  const flipByte = (handle: string): Promise<string> =>
    a.sql("item", `update account_records set sealed = set_byte(sealed, length(sealed) / 2, get_byte(sealed, length(sealed) / 2) # 1) where person_handle = ${lit(handle)}`);
  const floorOf = async (handle: string): Promise<number> => Number((await a.sql("keyring", `select coalesce((select floor from record_floors where person_handle = ${lit(handle)}), 0)`)).trim());
  const generationOf = async (handle: string): Promise<number> => Number((await a.sql("item", `select generation from account_records where person_handle = ${lit(handle)}`)).trim());
  /**
   * The `builtin-name` entry (hex of its MAC) of a person handle, and the number of entries in the keyring. Since slice 2d the keyring also holds one `builtin-cred` entry per bound
   * credential (REQ-CRYPT-111 item 2), under the same handle, and the harness cannot tell the two kinds apart by value: the name entry is the one made with the account, so the
   * oldest. A case that redirects it shows it is the name entry by the name no longer reaching the account (TC-CRYPT-033 (h)).
   */
  const entryOf = async (handle: string): Promise<string> => (await a.sql("keyring", `select encode(mac, 'hex') from builtin_lookup where person_handle = ${lit(handle)} order by created_at, mac limit 1`)).trim();
  const entryCount = async (): Promise<number> => Number((await a.sql("keyring", "select count(*) from builtin_lookup")).trim());
  const pointEntry = (macHex: string, handle: string): Promise<string> => a.sql("keyring", `update builtin_lookup set person_handle = ${lit(handle)} where mac = decode(${lit(macHex)}, 'hex')`);

  // ---- responses ---------------------------------------------------------------------------------------------------------------------------

  /** The response of a sign-in with a wrong password for the account: the page the browser shows after the password step. */
  const wrongPassword = async (user: string): Promise<Pg> => (await acc.signIn(user, { password: `wrong-${uniq("w")}`, factor: "none" })).page;
  /** The response of a sign-in for an account name that reaches no account (a password of the harness's choice). */
  const unknownName = async (user: string, password?: string): Promise<Pg> =>
    (await acc.signIn(user, { username: `nobody-${uniq("n")}`, password: password ?? `wrong-${uniq("w")}`, factor: "none" })).page;
  /** TC-AUTH-030 (e): equal after removing request IDs, dates, the anti-CSRF token and timing. */
  // `typed`: the account name each request sent, which a page may give back in its form; it is the visitor's own input, so it is masked before the compare.
  const expectSameResponse = (x: Pg, y: Pg, label: string, typed?: [string, string]): void => {
    const mask = (s: string, name: string | undefined): string => (name ? s.split(name).join("<typed>") : s);
    const sx = mask(shape(x), typed?.[0]);
    const sy = mask(shape(y), typed?.[1]);
    expect(sx === sy, `${label}${sx === sy ? "" : `\n${sx.slice(0, 600)}\n!=\n${sy.slice(0, 600)}`}`).toBe(true);
  };
  /**
   * The account's correct password (and, where it has one, its code) answers as a wrong password does: no code is asked for, no page session, and the response equals the
   * response to a wrong password for the same account, and the response to an unknown account name (TC-AUTH-030 (e) makes the two equal, so a server that answers "unavailable"
   * for a record that fails to open cannot match both through the broken account alone). `alsoUnknown: false` skips the second comparison.
   */
  const expectLikeWrongPassword = async (label: string, user: string, o: { alsoUnknown?: boolean; password?: string } = {}): Promise<void> => {
    const attempt = await acc.signIn(user, { ...(o.password === undefined ? {} : { password: o.password }) });
    expect(attempt.askedForCode, `${label}: no code is asked for`).toBe(false);
    expect(await acc.signedIn(attempt.browser), `${label}: no page session`).toBe(false);
    expectSameResponse(attempt.page, await wrongPassword(user), `${label}: the response equals the response for a wrong password`);
    if (o.alsoUnknown !== false) expectSameResponse(attempt.page, await unknownName(user), `${label}: and the response for an unknown account name`);
  };

  // ---- scratch accounts ----------------------------------------------------------------------------------------------------------------------

  /** A fresh account (its own handle, name and password) with a bound TOTP factor; the recovery codes are kept by the harness. */
  const totpAccount = async (prefix: string, o: { groups?: string[]; password?: string } = {}): Promise<{ user: string; handle: string; password: string }> => {
    const user = uniq(prefix);
    const password = o.password ?? pwOf(user);
    await a.addUser({ username: user, password, groups: o.groups ?? [] });
    await acc.enrolTotp((await acc.pageSession(user)).browser, user);
    await acc.settle(user);
    return { user, handle: await w.handle(user), password };
  };
  /** A fresh account with no factor. */
  const plainAccount = async (prefix: string, o: { groups?: string[]; password?: string } = {}): Promise<{ user: string; handle: string; password: string }> => {
    const user = uniq(prefix);
    const password = o.password ?? pwOf(user);
    await a.addUser({ username: user, password, groups: o.groups ?? [] });
    return { user, handle: await w.handle(user), password };
  };
  const jump = async (ms: number): Promise<void> => {
    await a.setClock(new Date(a.serverNow().getTime() + ms));
    w.forget();
  };
  /** The browser of a person who just verified every factor (the freshness window has started). */
  const fresh = async (user: string): Promise<Browser> => (await acc.pageSession(user)).browser;

  return {
    a,
    acc,
    pwOf,
    stopped,
    started,
    copyRow,
    putBack,
    dropCopy,
    deleteRow,
    flipByte,
    floorOf,
    generationOf,
    entryOf,
    entryCount,
    pointEntry,
    wrongPassword,
    unknownName,
    expectSameResponse,
    expectLikeWrongPassword,
    totpAccount,
    plainAccount,
    jump,
    fresh,
  };
}
export type DirSupport = ReturnType<typeof dirSupport>;
