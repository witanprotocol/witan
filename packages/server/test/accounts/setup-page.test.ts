// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The setup page service (plan Task 7; REQ-PRIN-029 items 4 and 5, REQ-CRYPT-111 items 2, 5 and 12, REQ-SEC-062 items 1, 2 and 5). TC-AUTH-052 (c) to (g),
// TC-CRYPT-036 (a), (d), (e), (g). The page markup and its equal bodies are track B's; here the one outcome, the order and the work behind it.
import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { keyForm } from "../../src/accounts/name.js";
import { SETUP_CODE_LIFETIME_MS } from "../../src/accounts/setup-code.js";
import { createSetupPage, type SetupPageDeps } from "../../src/accounts/setup-page.js";
import { cancelAccountSetupCode, createAccount, CREATE_FORM_REF, reissueSetupCode, type AccountAdminDeps } from "../../src/admin/accounts-create.js";
import type { AdminActor, SetupOutcome, SetupPageService } from "../../src/admin/api.js";
import { issueForm } from "../../src/admin/forms.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { withErasureBlock } from "../../src/directory/erasure-block.js";
import type { Directory, PersonHandle } from "../../src/directory/types.js";
import { BASE_THROTTLE, NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;
const NEW_PASSWORD = "a new long enough passphrase";

describe("the setup page service", () => {
  let w: FactorWorld;
  let admin: AdminActor;
  let adminDeps: AccountAdminDeps;
  let directory: Directory;
  /** Each hash check the directory ran: "dummy" against the dummy hash, "real" against a record's own. */
  const verified: Array<"dummy" | "real"> = [];
  let source = 0;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    const inner = new BuiltinDirectory(w.k.db.app, {
      keys: w.k.keys,
      ring: w.ring,
      accounts: w.store,
      verify: async (h) => {
        verified.push(h.startsWith("h:") ? "real" : "dummy");
        return false;
      },
    });
    // The production composition (bootstrap.ts): the erasure block around the built-in directory.
    directory = withErasureBlock(inner, w.k.db.app);
    adminDeps = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: async () => false };
    const handle = await w.mkUser(uniq("admin"), { admin: true });
    const s = await w.sessions.createPageSession(handle, { secondFactorAt: w.clock.now() });
    admin = { handle, pageSessionId: s.id } as AdminActor;
  });
  afterAll(async () => {
    await w?.app?.close();
    await w?.audit.stop();
    await w?.k.stop();
  });

  interface Built {
    page: SetupPageService;
    later: Array<() => Promise<void>>;
    keysUp: { v: boolean };
  }
  const build = (over: Partial<SetupPageDeps> = {}): Built => {
    const later: Array<() => Promise<void>> = [];
    const keysUp = { v: true };
    const page = createSetupPage({
      keysServing: () => keysUp.v && w.k.keys.serving(),
      guard: w.guard,
      directory,
      accounts: w.store,
      hashGate: { acquire: async () => () => undefined },
      hash: async (p) => `h:${p}`,
      orgName: async () => null,
      audit: w.audit.audit,
      clock: w.clock,
      afterResponse: (work) => later.push(work),
      ...over,
    });
    return { page, later, keysUp };
  };
  const runLater = async (b: Built): Promise<void> => {
    for (const work of b.later.splice(0)) await work();
  };
  const post = (b: Built, name: string, code: string, password = NEW_PASSWORD, repeat = password): Promise<SetupOutcome> =>
    b.page.complete({ kind: "form", name, code, password, repeat, source: `10.9.${Math.floor(++source / 250)}.${source % 250}` });
  /** The test clock moves (an expired code), so the admin's step-up is renewed before each admin action. */
  const fresh = (): Promise<unknown> => w.k.db.pool.query("update page_sessions set second_factor_at = $2 where id = $1", [admin.pageSessionId, w.clock.now()]);
  const created = async (name = uniq("Paul")): Promise<{ name: string; handle: PersonHandle; code: string }> => {
    await fresh();
    const r = await createAccount(adminDeps, admin, await issueForm(w.k.db.app, admin.pageSessionId, "account.create", CREATE_FORM_REF, {}), { name, groups: [] });
    if (r.kind !== "done" || !r.value) throw new Error(`not created: ${r.kind}`);
    return { name, handle: r.value.handle, code: r.value.code };
  };
  const reissue = async (h: PersonHandle): Promise<string> => {
    await fresh();
    const r = await reissueSetupCode(adminDeps, admin, await issueForm(w.k.db.app, admin.pageSessionId, "account.setup_code", h, {}), h);
    if (r.kind !== "done" || !r.value) throw new Error(`not issued: ${r.kind}`);
    return r.value.code;
  };
  const open = async (h: PersonHandle) => {
    const o = await w.store.openRecord(h);
    if (o.kind !== "ok") throw new Error(o.kind);
    return o.record;
  };
  const disable = (h: PersonHandle): Promise<unknown> => w.k.db.pool.query("update users u set status = 'disabled' from persons p where p.id = u.person_id and p.person_handle = $1", [h]);
  const guardRow = async (subject: string) =>
    (
      await w.k.db.pool.query<{ pw_failures: number; pw_wait_until: Date | null; setup_failures: number; su_failures: number; su_wait_until: Date | null }>(
        "select pw_failures, pw_wait_until, setup_failures, su_failures, su_wait_until from account_guard where subject = $1",
        [subject],
      )
    ).rows[0] ?? { pw_failures: 0, pw_wait_until: null, setup_failures: 0, su_failures: 0, su_wait_until: null };
  const setupFailures = async (h: PersonHandle): Promise<number> => Number((await w.k.db.pool.query<{ n: number }>("select setup_failures as n from account_guard where subject = $1", [h])).rows[0]?.n ?? 0);
  const noticesOf = async (h: PersonHandle, kind: string): Promise<string[]> =>
    (await w.k.db.pool.query<{ person_handle: string }>("select person_handle from notices where subject_handle = $1 and kind = $2 order by 1", [h, kind])).rows.map((r) => r.person_handle);
  const admins = async (): Promise<string[]> =>
    (await w.k.db.pool.query<{ h: string }>("select p.person_handle as h from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active' order by 1")).rows.map((r) => r.h);
  const actionsOf = async (h: PersonHandle): Promise<Array<{ action: string; attrs: Record<string, unknown> }>> =>
    (await w.k.db.pool.query<{ action: string; attrs: Record<string, unknown> }>("select action, attrs from audit_records where refs::text like '%' || $1 || '%' order by seq", [h])).rows;

  it("the right code sets the password once, removes the code, records the setup and tells every admin; the code is refused afterwards", async () => {
    const b = build();
    const a = await created();
    expect(await post(b, a.name.toUpperCase(), a.code.toLowerCase().replace(/-/g, ""))).toEqual({ kind: "done" });
    const rec = await open(a.handle);
    expect(rec.passwordHash).toBe(`h:${NEW_PASSWORD}`);
    expect(rec.passwordLong).toBe(true);
    expect(rec.passwordEpoch).toBe(1);
    expect(rec.setupCodeHash).toBeUndefined();
    expect(rec.setupCodeExpiry).toBeUndefined();
    const change = (await actionsOf(a.handle)).filter((x) => x.action === "account.password_change");
    expect(change).toHaveLength(1);
    expect(change[0]?.attrs).toMatchObject({ cause: "setup" });
    expect(await noticesOf(a.handle, "setup_completed")).toEqual(await admins());
    // A used code posted again: the one answer, and nothing changes.
    expect(await post(b, a.name, a.code, "another long passphrase here")).toEqual({ kind: "failed" });
    expect((await open(a.handle)).generation).toBe(rec.generation);
  });

  it("unknown name, no code, wrong, expired, cancelled and used code, and a disabled account with the right code all get the one answer, with one dummy hash each", async () => {
    const b = build();
    const wrong = await created();
    const expired = await created();
    w.clock.advance(SETUP_CODE_LIFETIME_MS / 1000 + 1);
    const cancelled = await created();
    await fresh();
    const r = await cancelAccountSetupCode(adminDeps, admin, await issueForm(w.k.db.app, admin.pageSessionId, "account.setup_code_cancel", cancelled.handle, {}), cancelled.handle);
    expect(r.kind).toBe("done");
    const used = await created();
    expect(await post(b, used.name, used.code)).toEqual({ kind: "done" });
    const disabled = await created();
    await disable(disabled.handle);
    const withPassword = uniq("Has");
    await w.mkUser(withPassword);
    const cases: Array<[string, string, string?]> = [
      [uniq("Nobody"), wrong.code],
      [withPassword, wrong.code],
      [wrong.name, "0000-0000-0000-0000"],
      // a wrong code with a password equal to a context word: the password rules never run
      [wrong.name, "0000-0000-0000-0001", wrong.name],
      [expired.name, expired.code],
      [cancelled.name, cancelled.code],
      [used.name, used.code],
      [disabled.name, disabled.code],
    ];
    for (const [name, code, password] of cases) {
      verified.length = 0;
      expect(await post(b, name, code, password ?? NEW_PASSWORD, "not the same"), name).toEqual({ kind: "failed" });
      expect(verified, `${name}: one dummy hash`).toEqual(["dummy"]);
    }
    expect((await open(disabled.handle)).passwordHash).toBeUndefined();
  });

  it("a hit and a miss on the checked path send the same statements, a disabled account among the hits (REQ-SEC-062 item 5, REQ-CRYPT-111 item 12.5)", async () => {
    const b = build();
    const hit = await created();
    const off = await created();
    await disable(off.handle);
    const statementsOf = async (name: string, code: string): Promise<string[]> => {
      const seen: string[] = [];
      const original = pg.Client.prototype.query;
      const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: pg.Client, ...args: unknown[]) {
        const first = args[0] as string | { text?: string };
        seen.push((typeof first === "string" ? first : (first.text ?? "")).replace(/\s+/g, " ").trim());
        return (original as (...a: unknown[]) => unknown).apply(this, args);
      } as never);
      try {
        expect(await post(b, name, code)).toEqual({ kind: "failed" });
        return seen.sort();
      } finally {
        spy.mockRestore();
      }
    };
    const known = await statementsOf(hit.name, "0000-0000-0000-0000");
    const disabled = await statementsOf(off.name, off.code);
    const miss = await statementsOf(uniq("Nobody"), "0000-0000-0000-0000");
    expect(known.some((s) => /from account_records .* for share/.test(s)), "the record is read").toBe(true);
    expect(disabled).toEqual(known);
    expect(miss).toEqual(known);
  });

  it("only after the code verifies: the repeat and the password rules; a refused password does not use the code", async () => {
    const b = build();
    const a = await created();
    expect(await post(b, a.name, "0000-0000-0000-0000", NEW_PASSWORD, "different")).toEqual({ kind: "failed" });
    expect(await post(b, a.name, a.code, NEW_PASSWORD, "different")).toEqual({ kind: "mismatch" });
    expect(await post(b, a.name, a.code, "short")).toEqual({ kind: "password_short" });
    expect(await post(b, a.name, a.code, "password123456789")).toEqual({ kind: "password_blocklisted" });
    expect((await open(a.handle)).setupCodeHash).toBeDefined();
    // The verified attempts gave their count back: only the wrong code counted.
    expect(await setupFailures(a.handle)).toBe(1);
    expect(await post(b, a.name, a.code)).toEqual({ kind: "done" });
  });

  it("with the key service down every request is unavailable before any lookup; a malformed form is the one answer and reads nothing", async () => {
    const b = build();
    const lookup = vi.spyOn(directory, "lookupAccount");
    try {
      b.keysUp.v = false;
      expect(await post(b, uniq("Any"), "0000-0000-0000-0000")).toEqual({ kind: "unavailable" });
      b.keysUp.v = true;
      expect(await b.page.complete({ kind: "malformed", source: "10.9.255.1" } as never)).toEqual({ kind: "failed" });
      expect(lookup).not.toHaveBeenCalled();
    } finally {
      vi.restoreAllMocks();
    }
  });

  it("the key service stopping between the reservation and the record: unavailable, and the account's setup counts are given back", async () => {
    const b = build();
    const a = await created();
    expect(await post(b, a.name, "0000-0000-0000-0000")).toEqual({ kind: "failed" });
    const before = await guardRow(a.handle);
    const original = directory.openForSetup?.bind(directory);
    const lapse = vi.spyOn(directory, "openForSetup").mockImplementation(async (h, n) => (h === a.handle ? { kind: "unavailable" } : (original as NonNullable<typeof original>)(h, n)));
    try {
      expect(await post(b, a.name, a.code)).toEqual({ kind: "unavailable" });
    } finally {
      lapse.mockRestore();
    }
    // The wait is checked before the record (REQ-CRYPT-111 item 5), so the attempt counted first; nothing was checked, so it is given back.
    // The wait of the failure before had ended (or this attempt would have been refused), so no wait is left.
    expect(await guardRow(a.handle)).toEqual({ ...before, su_wait_until: null });
    expect(await post(b, a.name, a.code)).toEqual({ kind: "done" });
  });

  it("a request the gate turns away is unavailable and reserves and counts nothing", async () => {
    const b = build({ hashGate: { acquire: async () => null } });
    const a = await created();
    verified.length = 0;
    expect(await post(b, a.name, "0000-0000-0000-0000")).toEqual({ kind: "unavailable" });
    expect(verified).toEqual([]);
    expect(await setupFailures(a.handle)).toBe(0);
  });

  it("the 10th failure voids the code after the response and tells every admin; the 11th is answered as absent; a new code after the void works", async () => {
    const b = build();
    const a = await created();
    for (let i = 0; i < 9; i++) expect(await post(b, a.name, "0000-0000-0000-0000")).toEqual({ kind: "failed" });
    expect(b.later).toHaveLength(0);
    expect(await post(b, a.name, "0000-0000-0000-0000")).toEqual({ kind: "failed" });
    // The void runs after the response, not within it.
    expect((await open(a.handle)).setupCodeHash).toBeDefined();
    expect(b.later).toHaveLength(1);
    await runLater(b);
    expect((await open(a.handle)).setupCodeHash).toBeUndefined();
    expect(await noticesOf(a.handle, "setup_code_stopped")).toEqual(await admins());
    expect((await actionsOf(a.handle)).filter((x) => x.action === "account.setup_code").map((x) => x.attrs["change"])).toEqual(["issued", "voided"]);
    expect(await post(b, a.name, a.code)).toEqual({ kind: "failed" });
    const again = await reissue(a.handle);
    expect(await setupFailures(a.handle)).toBe(0);
    expect(await post(b, a.name, again)).toEqual({ kind: "done" });
  });

  it("a void scheduled before a replace leaves the new code", async () => {
    const b = build();
    const a = await created();
    for (let i = 0; i < 10; i++) await post(b, a.name, "0000-0000-0000-0000");
    expect(b.later).toHaveLength(1);
    const again = await reissue(a.handle);
    await runLater(b);
    expect((await open(a.handle)).setupCodeHash).toBeDefined();
    expect(await post(b, a.name, again)).toEqual({ kind: "done" });
  });

  it("ten fast requests during a wait do not void the code and do not raise the counts (refusals count nothing)", async () => {
    await w.boot({ throttle: { ...NO_WAIT, waitsSeconds: [3600] } });
    try {
      const b = build();
      const a = await created();
      expect(await post(b, a.name, "0000-0000-0000-0000")).toEqual({ kind: "failed" });
      const before = await w.guardRow(a.handle);
      verified.length = 0;
      for (let i = 0; i < 10; i++) expect(await post(b, a.name, a.code)).toEqual({ kind: "failed" });
      expect(verified).toEqual(Array(10).fill("dummy"));
      expect(b.later).toHaveLength(0);
      expect(await setupFailures(a.handle)).toBe(1);
      expect(await w.guardRow(a.handle)).toEqual(before);
      expect((await open(a.handle)).setupCodeHash).toBeDefined();
    } finally {
      await w.boot({ throttle: NO_WAIT });
    }
  });

  it("an account whose password sign-in is disabled (REQ-SEC-062 item 3) completes setup with its code, and completion clears the disable", async () => {
    const b = build();
    const a = await created();
    await post(b, a.name, "0000-0000-0000-0000");
    const c = await w.k.db.pool.connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      await c.query("update account_guard set pw_disabled = true where subject = $1", [a.handle]);
      await c.query("commit");
    } finally {
      c.release();
    }
    expect((await guardRow(a.handle)).su_failures).toBe(1);
    expect(await post(b, a.name, a.code)).toEqual({ kind: "done" });
    const row = (
      await w.k.db.pool.query<{ pw_disabled: boolean; setup_failures: number; pw_failures: number; su_failures: number; su_wait_until: Date | null }>(
        "select pw_disabled, setup_failures, pw_failures, su_failures, su_wait_until from account_guard where subject = $1",
        [a.handle],
      )
    ).rows[0];
    // Completion starts every count again, the setup counter among them (REQ-PRIN-029 item 5).
    expect(row).toEqual({ pw_disabled: false, setup_failures: 0, pw_failures: 0, su_failures: 0, su_wait_until: null });
  });

  it("two concurrent posts with the right code set the password once; the loser gets the one answer", async () => {
    const b = build();
    const a = await created();
    const out = await Promise.all([post(b, a.name, a.code, "first long passphrase here"), post(b, a.name, a.code, "second long passphrase here")]);
    expect(out.map((o) => o.kind).sort()).toEqual(["done", "failed"]);
    expect((await open(a.handle)).passwordEpoch).toBe(1);
    expect((await actionsOf(a.handle)).filter((x) => x.action === "account.password_change")).toHaveLength(1);
  });

  it("a code replaced between the first verify and the lock: the post with the old code changes nothing (Cass N3)", async () => {
    const a = await created();
    let next = "";
    const b = build({
      step: async (name) => {
        if (name === "after_code_verified") next = await reissue(a.handle);
      },
    });
    const gen = (await open(a.handle)).generation;
    expect(await post(b, a.name, a.code)).toEqual({ kind: "failed" });
    const rec = await open(a.handle);
    expect(rec.passwordHash).toBeUndefined();
    expect(rec.generation).toBe(gen + 1);
    expect(await post(build(), a.name, next)).toEqual({ kind: "done" });
  });

  it("a failure inside the locked change (the seam's setup_in_locked_change) keeps nothing: no password, no record, no notice, and the code still works", async () => {
    const a = await created();
    const b = build({
      step: (name) => {
        if (name === "in_locked_change") throw new Error("injected fault: setup_in_locked_change");
      },
    });
    await expect(post(b, a.name, a.code)).rejects.toThrow("injected fault");
    expect((await open(a.handle)).passwordHash).toBeUndefined();
    expect((await actionsOf(a.handle)).filter((x) => x.action === "account.password_change")).toEqual([]);
    expect(await noticesOf(a.handle, "setup_completed")).toEqual([]);
    expect(await post(build(), a.name, a.code)).toEqual({ kind: "done" });
  });

  it("a lookup entry of one name pointed at another account, posted with that account's code: the one answer, an alert and a count on the typed name", async () => {
    const b = build();
    const erin = await created(uniq("Erin"));
    const paul = uniq("Paul");
    expect(await w.ring.insertLookupEntry(w.k.keys.builtinNameMac(keyForm(paul)), erin.handle)).toBe("inserted");
    const mismatch = vi.spyOn(w.store, "reportNameMismatch");
    const count = vi.spyOn(w.guard, "countNameFailure");
    try {
      expect(await post(b, paul, erin.code)).toEqual({ kind: "failed" });
      expect(mismatch).toHaveBeenCalledWith(erin.handle);
      expect((await open(erin.handle)).passwordHash).toBeUndefined();
      // Rex round 2: no person-level count or wait on the pointed-at account at all; the typed name's own setup row takes the failure. The account's
      // wait is checked before the record opens (REQ-CRYPT-111 item 5), so the reservation on the account is given back once the record shows another name.
      expect(await guardRow(erin.handle)).toEqual({ pw_failures: 0, pw_wait_until: null, setup_failures: 0, su_failures: 0, su_wait_until: null });
      expect((await guardRow(w.k.keys.setupGuardMac(keyForm(paul))))?.su_failures).toBe(1);
      // Never on the typed name's password counter (REQ-CRYPT-111 item 3: its own label).
      expect((await guardRow(w.k.keys.guardMac(keyForm(paul))))?.pw_failures).toBe(0);
      expect(count).toHaveBeenCalledWith(paul, { setup: true });
      // Rex: the attempt is charged to the typed name only, never to the setup count of the account the entry points at, so a stale entry cannot void
      // that account's code (REQ-CRYPT-111).
      for (let i = 0; i < 10; i++) expect(await post(b, paul, "0000-0000-0000-0000")).toEqual({ kind: "failed" });
      expect(await setupFailures(erin.handle)).toBe(0);
      expect(b.later).toHaveLength(0);
      expect(await post(b, erin.name, erin.code)).toEqual({ kind: "done" });
    } finally {
      vi.restoreAllMocks();
    }
  });

  describe("TC-AUTH-060: the setup page does not delay password sign-in (REQ-PRIN-029 items 4.3 and 5, REQ-SEC-062 items 1 to 3)", () => {
    // N consecutive failures reach the longest wait Wmax; L is the cap; M is the source limit (TC-AUTH-030's names, short test values).
    const WAITS = [30, 60, 3600];
    const N = WAITS.length;
    const L = 5;
    const M = 4;
    const WRONG = "0000-0000-0000-0000";
    const failed: SetupOutcome = { kind: "failed" };
    let net = 0;
    /** Three sources of their own for each run. */
    const sources = (): { S1: string; S2: string; S3: string } => {
      net += 1;
      return { S1: `10.60.${net}.1`, S2: `10.60.${net}.2`, S3: `10.60.${net}.3` };
    };
    const postFrom = (b: Built, src: string, name: string, code: string, password = NEW_PASSWORD): Promise<SetupOutcome> =>
      b.page.complete({ kind: "form", name, code, password, repeat: password, source: src });
    const signin = async (src: string, name: string, password: string): Promise<number> => (await w.browser(src).signin(name, password)).statusCode;
    /** Waits out the wait that follows the `i`-th consecutive failure (counted from 0). */
    const waitOut = (i: number): void => w.clock.advance((WAITS[Math.min(i, WAITS.length - 1)] as number) + 1);
    const completed = async (b: Built): Promise<{ name: string; handle: PersonHandle }> => {
      const a = await created(uniq("Paul"));
      expect(await post(b, a.name, a.code)).toEqual({ kind: "done" });
      return a;
    };
    /** (e): in this state the page answers a completed account, a pending one with a wrong code and a name that leads nowhere alike. */
    const equalAnswers = async (b: Built, paul: string, rita: string): Promise<void> => {
      for (const [name, code] of [
        [paul, WRONG],
        [rita, "0000-0000-0000-0001"],
        [uniq("Quentin"), WRONG],
      ] as const)
        expect(await post(b, name, code), name).toEqual(failed);
    };

    beforeAll(async () => {
      await w.boot({ throttle: { ...BASE_THROTTLE, waitsSeconds: WAITS, maxFailures: L, sourceFailureLimit: M } });
    });
    afterAll(async () => {
      await w.boot({ throttle: NO_WAIT });
    });

    it("(a) a failed setup request for a completed account never makes its password sign-in wait, from another source", async () => {
      const b = build();
      const s = sources();
      const paul = await completed(b);
      for (let i = 0; i < N; i++) {
        expect(await postFrom(b, s.S1, paul.name, WRONG)).toEqual(failed);
        expect(await signin(s.S2, paul.name, NEW_PASSWORD), `sign-in after setup failure ${i + 1}`).toBe(303);
        const row = await guardRow(paul.handle);
        expect(row.pw_failures).toBe(0);
        expect(row.pw_wait_until).toBeNull();
        expect(row.su_failures).toBe(i + 1);
        waitOut(i);
      }
      await equalAnswers(b, paul.name, (await created()).name);
    });

    it("(b) setup failures never reach the cap: no disable, and the next wrong password gets the first wait", async () => {
      const b = build();
      const s = sources();
      const paul = await completed(b);
      for (let i = 0; i <= L; i++) {
        expect(await post(b, paul.name, WRONG)).toEqual(failed);
        waitOut(i);
      }
      expect((await actionsOf(paul.handle)).filter((x) => x.action === "account.password_disable")).toEqual([]);
      expect(await signin(s.S2, paul.name, "a wrong passphrase of length")).toBe(401);
      const row = await guardRow(paul.handle);
      expect(row.pw_failures).toBe(1);
      expect(row.pw_wait_until?.getTime()).toBe(w.clock.now().getTime() + (WAITS[0] as number) * 1000);
      waitOut(0);
      expect(await signin(s.S2, paul.name, NEW_PASSWORD)).toBe(303);
      await equalAnswers(b, paul.name, (await created()).name);
    });

    it("(c) the setup page is still throttled: during a setup wait the right code is refused unchecked and not used; after it, accepted", async () => {
      const b = build();
      const rita = await created(uniq("Rita"));
      for (let i = 0; i < N; i++) {
        expect(await post(b, rita.name, WRONG)).toEqual(failed);
        if (i < N - 1) waitOut(i);
      }
      expect((await guardRow(rita.handle)).su_wait_until?.getTime()).toBeGreaterThan(w.clock.now().getTime());
      expect(await post(b, rita.name, rita.code)).toEqual(failed);
      const rec = await open(rita.handle);
      expect(rec.passwordHash).toBeUndefined();
      expect(rec.setupCodeHash).toBeDefined();
      await equalAnswers(b, (await completed(b)).name, rita.name);
      waitOut(N - 1);
      expect(await post(b, rita.name, rita.code)).toEqual({ kind: "done" });
    });

    it("(d) the other direction: a wait of password sign-in does not hold back the setup page", async () => {
      const b = build();
      const s = sources();
      const rita = await created(uniq("Rita"));
      for (let i = 0; i < N; i++) {
        expect(await signin(s.S2, rita.name, "a wrong passphrase of length")).toBe(401);
        if (i < N - 1) waitOut(i);
      }
      const row = await guardRow(rita.handle);
      expect(row.pw_wait_until?.getTime()).toBeGreaterThan(w.clock.now().getTime());
      expect(row.su_failures).toBe(0);
      await equalAnswers(b, (await completed(b)).name, (await created()).name);
      expect(await postFrom(b, s.S1, rita.name, rita.code)).toEqual({ kind: "done" });
    });

    it("(f) the source limit is shared: setup failures from one source refuse its sign-in; another source signs in", async () => {
      const b = build();
      const s = sources();
      const paul = await completed(b);
      for (let i = 0; i < M; i++) expect(await postFrom(b, s.S1, uniq("Nobody"), WRONG)).toEqual(failed);
      expect(await signin(s.S1, paul.name, NEW_PASSWORD)).toBe(401);
      expect(await signin(s.S3, paul.name, NEW_PASSWORD)).toBe(303);
    });

    it("(g) a new code, or a cancel then a new code, ends the setup wait; it does not reset the source counter", async () => {
      const b = build();
      const intoWait = async (h: PersonHandle, name: string): Promise<void> => {
        for (let i = 0; i < N; i++) {
          expect(await post(b, name, WRONG)).toEqual(failed);
          if (i < N - 1) waitOut(i);
        }
        expect((await guardRow(h)).su_wait_until?.getTime()).toBeGreaterThan(w.clock.now().getTime());
      };
      // A replaced code.
      const rita = await created(uniq("Rita"));
      await intoWait(rita.handle, rita.name);
      const c2 = await reissue(rita.handle);
      expect((await guardRow(rita.handle)).su_failures).toBe(0);
      expect(await post(b, rita.name, c2)).toEqual({ kind: "done" });
      expect((await actionsOf(rita.handle)).filter((x) => x.action === "account.setup_code").map((x) => x.attrs["change"])).toEqual(["issued", "replaced"]);
      // A cancelled code, then a new one.
      const rita2 = await created(uniq("Rita"));
      await intoWait(rita2.handle, rita2.name);
      await fresh();
      expect((await cancelAccountSetupCode(adminDeps, admin, await issueForm(w.k.db.app, admin.pageSessionId, "account.setup_code_cancel", rita2.handle, {}), rita2.handle)).kind).toBe("done");
      const c3 = await reissue(rita2.handle);
      expect(await post(b, rita2.name, c3)).toEqual({ kind: "done" });
      // The source counter stays: a source at its limit is refused with the new code, which is not used; another source sets the password.
      const s = sources();
      const rita3 = await created(uniq("Rita"));
      for (let i = 0; i < M; i++) expect(await postFrom(b, s.S1, uniq("Nobody"), WRONG)).toEqual(failed);
      const c4 = await reissue(rita3.handle);
      expect(await postFrom(b, s.S1, rita3.name, c4)).toEqual(failed);
      expect((await open(rita3.handle)).setupCodeHash).toBeDefined();
      expect(await postFrom(b, s.S3, rita3.name, c4)).toEqual({ kind: "done" });
    });
  });

  it("the code and its hash are in no audit record, notice, guard row or log line after the setup", async () => {
    const b = build();
    const a = await created();
    const hash = (await open(a.handle)).setupCodeHash as string;
    await post(b, a.name, "0000-0000-0000-0000");
    expect(await post(b, a.name, a.code)).toEqual({ kind: "done" });
    const dump =
      (await w.k.db.pool.query<{ t: string }>("select (select coalesce(string_agg(a::text, ''), '') from audit_records a) || (select coalesce(string_agg(n::text, ''), '') from notices n) || (select coalesce(string_agg(g::text, ''), '') from account_guard g) as t")).rows[0]?.t ?? "";
    for (const f of [a.code, a.code.replace(/-/g, ""), hash, Buffer.from(hash, "hex").toString("base64"), Buffer.from(hash, "hex").toString("base64url")]) {
      expect(dump).not.toContain(f);
      expect(w.logs.join("\n")).not.toContain(f);
    }
  });
});
