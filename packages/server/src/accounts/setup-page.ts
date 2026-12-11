// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The setup page service (REQ-PRIN-029 items 4 and 5, REQ-CRYPT-111 items 2, 5 and 12, REQ-SEC-062 items 1, 2 and 5; plan Task 7). It runs in the order
// of a sign-in (Kai I1, Cass I1, REQ-CRYPT-111 item 5): the key service, the form, the source, the name lookup, a place in the one hash gate, the
// reservation on the setup counter (#315: apart from the password counter, so neither page delays the other); then the record (or the reads of a name that
// leads nowhere), the code compared in constant time on every path, and one hash on every path. A request refused during a setup wait opens no record.
// Every request whose code is not verified gets the one answer `failed`. Only after the code verified: the repeat, the password rules and the hash of the new password;
// then one locked change checks everything again and sets the password. The void of a code at the count, and its notice, run after the response.
import type { Clock } from "../clock.js";
import type { Audit } from "../audit/index.js";
import { adminActions, pageActor } from "../audit/index.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import type { SetupOutcome, SetupPageService, SetupRequest } from "../admin/api.js";
import { newPasswordAcceptable } from "./blocklist.js";
import type { Guard } from "./guard.js";
import { nameTooLong } from "./name.js";
import { adminHandles, notify } from "./notices.js";
import type { PersonRecord } from "./record.js";
import { completeSetup, SETUP_VOID_AFTER, SetupLost, setupCodeMatches, voidSetupCode } from "./setup-code.js";
import type { AccountRecordStore } from "./store.js";

/** The form's bounds: longer input is read as empty, as the sign-in form does, so nothing long is looked up or hashed. */
const MAX_CODE_LENGTH = 64;
const MAX_PASSWORD_LENGTH = 1024;
/** A record with no code, for the comparison of a request that has no record to compare with (REQ-CRYPT-111 item 12.5). */
const NO_RECORD = {} as PersonRecord;
const NO_HANDLE = "ph_00000000000000000000000000" as PersonHandle;

export interface SetupPageDeps {
  keysServing(): boolean;
  guard: Pick<Guard, "sourceKey" | "sourceBlocked" | "subjectFor" | "reservePassword" | "setupVerified" | "setupGiveBack" | "countNameFailure">;
  directory: Pick<Directory, "lookupAccount" | "verifyPassword" | "openForSetup" | "facts">;
  accounts: Pick<AccountRecordStore, "changeRecord" | "openRecord">;
  /** The one gate of `buildApp` (REQ-SEC-080 item 1: the setup page is a declared password request). */
  hashGate: { acquire(key?: string): Promise<(() => void) | null> };
  /** Argon2id of the new password. */
  hash(password: string): Promise<string>;
  orgName(): Promise<string | null>;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit">;
  clock: Pick<Clock, "now">;
  /** Runs work after the response has been answered; the default starts it on the next turn of the event loop and does not wait for it. */
  afterResponse?(work: () => Promise<void>): void;
  /** Test hook: after the code verified and the new password was hashed, before the locked change. Absent in the release entry point. */
  step?(name: "after_code_verified" | "in_locked_change"): Promise<void> | void;
  /** The operator log: a fixed phrase and a failure class. */
  log?(message: string): void;
}

export function createSetupPage(d: SetupPageDeps): SetupPageService {
  const failed: SetupOutcome = { kind: "failed" };
  const unavailable: SetupOutcome = { kind: "unavailable" };
  const later = d.afterResponse ?? ((work: () => Promise<void>) => void setImmediate(() => void work()));

  /** The deferred void (REQ-CRYPT-111 item 12.4): removes the code only if the count is still at or above the number under the lock; one notice to every admin. */
  async function voidLater(handle: PersonHandle): Promise<void> {
    try {
      const opened = await d.accounts.openRecord(handle);
      if (opened.kind !== "ok" || opened.record.setupCodeHash === undefined) return;
      await d.accounts.changeRecord(
        handle,
        async (record, tx) => {
          const removed = await voidSetupCode(record, tx, handle);
          if (removed) await notify(tx, { recipients: await adminHandles(tx), subject: handle, kind: "setup_code_stopped", actorRole: "system", at: d.clock.now() });
          return removed;
        },
        { audit: d.audit, entries: (removed) => (removed ? [adminActions.accountSetupCodeVoided({ subject: handle })] : []) },
      );
    } catch (e) {
      d.log?.(`setup code void failed: ${e instanceof Error ? e.name : "unknown"}`);
    }
  }

  async function complete(req: SetupRequest): Promise<SetupOutcome> {
    // While the key service is not serving, one answer before any lookup.
    if (!d.keysServing()) return unavailable;
    // A field sent twice or not as one string: the one answer, nothing read.
    if (req.kind === "malformed") return failed;
    const oversize = nameTooLong(req.name) || req.code.length > MAX_CODE_LENGTH || req.password.length > MAX_PASSWORD_LENGTH || req.repeat.length > MAX_PASSWORD_LENGTH;
    const name = oversize ? "" : req.name;
    const code = oversize ? "" : req.code;
    const password = oversize ? "" : req.password;
    const source = d.guard.sourceKey(req.source);
    if (await d.guard.sourceBlocked(source)) return failed;
    if (!d.directory.openForSetup) return unavailable;
    const account = name ? await d.directory.lookupAccount(name) : null;
    const handle = account?.handle ?? null;
    // A request the gate turns away has reserved and counted nothing.
    const slot = await d.hashGate.acquire(source);
    if (!slot) return unavailable;
    let next: { hash: string; long: boolean } | undefined;
    let voidFor: PersonHandle | null = null;
    try {
      // The wait of the setup counter is checked, and the attempt counted, before any record is opened (REQ-CRYPT-111 item 5).
      const r = await d.guard.reservePassword(d.guard.subjectFor(name, handle, { setup: true }), source, { setup: true });
      if (!r.ok) {
        // A refusal does the reads of a name that leads nowhere and the one hash, and counts nothing (REQ-SEC-062 items 1 and 5), as a refused sign-in does.
        if ((await d.directory.openForSetup(null, name)).kind === "unavailable") return unavailable;
        await d.directory.verifyPassword(null, password);
        return failed;
      }
      const opened = await d.directory.openForSetup(handle, name);
      if (opened.kind === "unavailable") {
        await d.guard.setupGiveBack(r);
        return unavailable;
      }
      // A lookup entry that led to a record of another name (REQ-CRYPT-111 items 2 and 3, Rex) is counted as an unknown name: on the typed name's own setup
      // row and the source, never on the account the entry points at, whose reservation is given back, so it neither makes that account wait nor raises its
      // setup count.
      const mismatch = opened.kind === "wrong" && opened.mismatch === true;
      if (mismatch) {
        await d.guard.setupGiveBack(r);
        await d.guard.countNameFailure(name, { setup: true });
      }
      const record = opened.kind === "ok" ? opened.record : NO_RECORD;
      // The comparison runs on every checked path; the count before this attempt decides whether the code still counts (item 12.4).
      const matches = setupCodeMatches(record, handle ?? NO_HANDLE, code, d.clock.now());
      const verified = matches && opened.kind === "ok" && account?.status === "active" && r.setupFailures - 1 < SETUP_VOID_AFTER;
      if (!verified) {
        await d.directory.verifyPassword(null, password);
        if (!mismatch && handle !== null && r.subject.kind === "person" && r.setupFailures >= SETUP_VOID_AFTER) voidFor = handle;
        return failed;
      }
      await d.guard.setupVerified(r);
      if (password !== req.repeat) return { kind: "mismatch" };
      const verdict = newPasswordAcceptable(password, { hasFactor: false, accountName: record.name, orgName: await d.orgName() });
      if (!verdict.ok) return { kind: verdict.reason === "too_short" ? "password_short" : "password_blocklisted" };
      next = { hash: await d.hash(password), long: [...password].length >= 15 };
    } finally {
      slot();
      if (voidFor !== null) {
        const h = voidFor;
        later(() => voidLater(h));
      }
    }
    if (handle === null || next === undefined) return failed;
    await d.step?.("after_code_verified");
    const done = next;
    try {
      const out = await d.accounts.changeRecord(
        handle,
        async (record, tx) => {
          // Still enabled and not under erasure, read on the transaction that holds the record (#277 item 8).
          if ((await d.directory.facts(handle, tx)).status !== "active") throw new SetupLost();
          await completeSetup(record, tx, handle, code, done, d.clock.now());
          await notify(tx, { recipients: await adminHandles(tx), subject: handle, kind: "setup_completed", actorRole: "holder", at: d.clock.now() });
          await d.step?.("in_locked_change");
        },
        { audit: d.audit, entries: () => [adminActions.passwordSetup({ actor: pageActor({ handle, kind: "full" }), subject: handle })] },
      );
      if (out.kind === "unavailable") return unavailable;
      return out.kind === "ok" ? { kind: "done" } : failed;
    } catch (e) {
      if (e instanceof SetupLost) return failed;
      throw e;
    }
  }

  return { complete };
}
