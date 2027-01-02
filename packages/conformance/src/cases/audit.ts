// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The audit log cases (spec/audit-log.md TC-AUD-001 to 007; spec/security/crypto/conformance-cases.md TC-CRYPT-013), written from the spec through the
// server's command line (`witan audit ...`, `witan restore`), the test build's routes and the raw store, on deployment D8 (src/run-d8.ts). Each run that
// changes storage starts from the same snapshot of the intact log ("a copy of the intact log"), changes it with the server stopped, starts the server
// and verifies. The one audited action this build has (`setting.observation_window`, a window raise of one second by an admin) is made through the
// test build's route; every case for an action the build does not have is declared with `notBuilt` and the slice that builds it.
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, type AuditHead, type AuditRecordOut, type AuditVerify, type ServerAdapter } from "../adapter.js";
import { canary, FIXTURE_DIRECTORY } from "../fixture.js";
import { grep } from "../grep.js";
import { newAlerts, notBuilt } from "./support.js";
import type { World } from "./world.js";

const ADMIN = "dave";
const K = 6; // the record changed in the middle of the log

/** The columns of a record, so a copy of one record can be written under another `seq`. */
const COLS = "org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac";

const flipped = (mac: string): string => `${mac[0] === "0" ? "1" : "0"}${mac.slice(1)}`;

export function auditCases(a: ServerAdapter, w: World): void {
  let H: AuditHead;

  const sqlItem = (t: string): Promise<string> => a.sql("item", t);
  const sqlKeyring = (t: string): Promise<string> => a.sql("keyring", t);
  const count = async (): Promise<number> => Number((await sqlItem("select count(*) from audit_records")).trim());
  const floorSeq = async (): Promise<string> => (await sqlKeyring("select coalesce(max(seq)::text, 'none') from audit_chain_floor")).trim();
  const windowNow = async (): Promise<string> => (await sqlItem("select window_seconds from read_log_state")).trim();
  const actionsDone = async (n: number): Promise<void> => {
    for (let i = 0; i < n; i++) {
      const r = await a.performAuditedAction(ADMIN);
      expect(r.status, `an audited action by ${ADMIN}: ${JSON.stringify(r.body)}`).toBe(200);
    }
  };
  const asHead = (h: AuditHead | AuditVerify): AuditHead => {
    expect("result" in h, `the log is intact (${JSON.stringify(h)})`).toBe(false);
    return h as AuditHead;
  };
  /** The reason sentences the admin page has given so far, per reason: one reason, one sentence, and no sentence for two reasons (TC-CRYPT-013 "field for field"). */
  const reasonWords = new Map<string, string>();
  const fmt = (x: number): string => x.toLocaleString("en-US");
  /**
   * TC-CRYPT-013 admin page clause (REQ-AUD-041 item 2, REQ-CRYPT-071): the verification is repeated on the admin page and gives the setup CLI's VerifyResult field
   * for field: the result, the records checked, the first failure's seq and reason, each kept head's result (the kept heads go through the page's form), and the
   * head, which the page offers for download. A deployment whose store holds no account has no admin to open the page: reported as not applicable, never as passed.
   */
  const verifyBoth = async (o: { expectHeads?: AuditHead[] } = {}): Promise<AuditVerify> => {
    const v = await a.auditVerify(o);
    if (Number((await sqlItem("select count(*) from users")).trim()) === 0) {
      console.log("[not applicable] TC-CRYPT-013 admin page: the store holds no account, so no admin can open the page in this run");
      return v;
    }
    const b = await a.admin.fresh(ADMIN);
    const heads = (o.expectHeads ?? []).map((h) => JSON.stringify(h)).join("\n");
    const page = await a.admin.checkLog(b, heads);
    const box = /<div\b([^>]*\bid="check-result"[^>]*)>([\s\S]*?)<\/div>/.exec(page.html);
    expect(box, `the admin page answers the check with a result (${page.status}: ${page.text.replace(/\s+/g, " ").slice(0, 300)})`).not.toBeNull();
    const attrs = (box as RegExpExecArray)[1] as string;
    const inner = (box as RegExpExecArray)[2] as string;
    const text = inner.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    const role = /role="(\w+)"/.exec(attrs)?.[1];
    const ctx = `CLI ${JSON.stringify({ ...v, exitCode: undefined })}; page: ${text}`;
    if (v.result === "error") {
      expect(role, `the page reports neither intact nor broken (${ctx})`).toBe("status");
      expect(text, ctx).not.toMatch(/records checked/);
      return v;
    }
    expect(text, `the page gives the records checked (${ctx})`).toContain(`${fmt(v.records_checked)} records checked`);
    if (v.result === "broken") {
      const f = v.first_failure as { seq: number; reason: string };
      expect(role, `the page reports the chain broken as an alert (${ctx})`).toBe("alert");
      const words = new RegExp(`record ${fmt(f.seq).replace(/,/g, ",")}: ([^.]+)\\.`).exec(text)?.[1];
      expect(words, `the page gives the first failure at record ${f.seq} (${ctx})`).toBeDefined();
      const known = reasonWords.get(f.reason);
      if (known !== undefined) expect(words, `the page gives ${f.reason} the same words as before (${ctx})`).toBe(known);
      for (const [r, w] of reasonWords) if (r !== f.reason) expect(words, `the page tells ${f.reason} apart from ${r} (${ctx})`).not.toBe(w);
      reasonWords.set(f.reason, words as string);
    } else {
      expect(role, `the page reports the chain intact (${ctx})`).toBe("status");
      if ((o.expectHeads ?? []).length === 0) {
        const head = v.head as AuditHead;
        expect(text, `the page gives the newest record (${ctx})`).toContain(fmt(head.seq));
        const dl = await b.get("/admin/audit/head");
        expect(JSON.parse(dl.text) as AuditHead, "the head the page offers for download equals the head the setup CLI gives").toEqual(head);
      }
    }
    const items = [...inner.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => (m[1] as string).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
    const kept = v.expected_heads ?? [];
    expect(items.length, `the page answers every kept head (${ctx})`).toBe(kept.length);
    for (const k of kept) {
      const item = items.find((x) => new RegExp(`\\b${fmt(k.seq)}\\b`).test(x));
      expect(item, `the page answers the kept head at ${k.seq} (${ctx})`).toBeDefined();
      expect(/\bnot\b/.test(item as string), `the page says the kept head at ${k.seq} is ${k.found ? "" : "not "}in the log (${ctx})`).toBe(!k.found);
    }
    return v;
  };
  const verifyIntact = async (heads: AuditHead[] = [], o: { page?: boolean } = {}): Promise<AuditVerify> => {
    const v = o.page === true ? await verifyBoth({ expectHeads: heads }) : await a.auditVerify({ expectHeads: heads });
    expect(v.result, JSON.stringify(v)).toBe("intact");
    expect(v.exitCode).toBe(0);
    return v;
  };
  const expectBroken = (v: AuditVerify, reason: string, seq: number): void => {
    expect(v.result, JSON.stringify(v)).toBe("broken");
    expect(v.first_failure, JSON.stringify(v)).toEqual({ seq, reason });
    expect(v.exitCode).not.toBe(0);
  };
  const started = async (r: ReturnType<ServerAdapter["startServer"]>): Promise<void> => {
    const res = await r;
    expect(res.listening, `the server started: ${res.output.slice(-400)}`).toBe(true);
  };
  /** Starts from a copy of the intact log, changes storage with the server stopped, starts the server. */
  const tampered = async (changes: ["item" | "keyring", string][]): Promise<void> => {
    await a.resetTo("intact");
    for (const [db, text] of changes) await a.sql(db, text);
    await started(a.startServer());
  };
  const unavailable = async (): Promise<void> => {
    const r = await a.performAuditedAction(ADMIN);
    expect(r.status, `an audited action fails: ${JSON.stringify(r.body)}`).toBe(503);
    expect(r.body).toEqual({ error: "unavailable" });
  };
  const records = async (): Promise<AuditRecordOut[]> => (await a.auditExport()).records;
  /** Everything first-run setup could change, in one comparable value: "changes nothing" is `toEqual` of two of these. */
  const storeState = async (): Promise<Record<string, string>> => ({
    records: (await sqlItem("select coalesce(md5(string_agg(encode(mac, 'hex'), ',' order by seq)), 'none') from audit_records")).trim(),
    floor: await floorSeq(),
    marker: (await sqlKeyring("select count(*) from audit_start_marker")).trim(),
    orgKeys: (await sqlKeyring("select coalesce(md5(string_agg(t::text, ',' order by t::text)), 'none') from org_keys t")).trim(),
    // Keys created: a refused command unwraps the org key to decide (every key use is logged, REQ-CRYPT-035), but creates none.
    keysCreated: (await sqlKeyring("select count(*) from key_log where event = 'created'")).trim(),
    users: (await sqlItem("select count(*) from users")).trim(),
    agents: (await sqlItem("select count(*) from agents")).trim(),
    orgRow: (await sqlItem("select count(*) from org")).trim(),
  });
  const refusesAndNamesRestore = (r: { exitCode: number; output: string }, what: string): void => {
    expect(r.exitCode, `${what} refuses: ${r.output}`).not.toBe(0);
    expect(r.output, `${what} names a restore`).toMatch(/witan restore/i);
    expect(r.output, `${what} names no command that starts a log`).not.toMatch(/witan setup|run witan audit finish-setup|run finish-setup/i);
  };

  describe("TC-AUD and TC-CRYPT-013: the audit log (D8)", () => {
    beforeAll(async () => {
      await a.seedDirectory(FIXTURE_DIRECTORY);
      // The setup of TC-CRYPT-013: at least 10 audited actions, then the chain head H. The window moves one second each, so D8 stays isolated.
      // One version in the item store: with none, a changed read log marker is not a restore to guard against (REQ-SEC-071 item 4), and TC-AUD-005 (d) needs the pause.
      const t = await a.signIn("alice", DEFAULT_CLIENT);
      const note = await w.callWith(t.access_token, "brain_remember", { title: "First note", content: "The first note of the audit deployment." });
      expect(note.isError, note.text.slice(0, 200)).toBe(false);
      await actionsDone(10);
      H = asHead(await a.auditHead());
      await a.snapshot("intact");
    }, 300_000);
    afterEach(async () => {
      await a.clearFaults().catch(() => undefined);
      await a.releaseAudit().catch(() => undefined);
    });

    describe("TC-CRYPT-013 audit chain detects tampering", () => {
      it("TC-CRYPT-013 control: verify gives intact with head H, through the command line and through the test build's route", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const v = await verifyIntact([], { page: true });
        expect(v.head).toEqual(H);
        expect(H.seq).toBeGreaterThan(10);
        const viaSeam = await a.auditVerifyViaSeam();
        expect(viaSeam.result).toBe("intact");
        expect(viaSeam.head).toEqual(H);
      });

      it("TC-CRYPT-013 setup: first-run setup stopped after the keyring write: the setup CLI command acts and verify reports intact with the head at seq 1", { timeout: 300_000 }, async () => {
        const rec = await a.setupRecord();
        expect(rec.stopped.output, "first-run setup stopped (it did not finish)").toMatch(/refused|unavailable|cannot|failed/i);
        expect(rec.marker.orgId, "a start marker was in the keyring when it stopped").not.toBe("");
        expect(rec.marker.tagHex).toMatch(/^[0-9a-f]{64}$/);
        expect(rec.finish.exitCode, `the setup CLI command acts: ${rec.finish.output}`).toBe(0);
        expect(rec.verify.result, JSON.stringify(rec.verify)).toBe("intact");
        expect(rec.verify.head?.seq).toBe(1);
        // First-run setup run again then created the first admin: the log of the deployment starts with audit.start and account.create.
        await a.rollbackTo("intact");
        const first = (await records()).slice(0, 2);
        expect(first.map((r) => r["action"])).toEqual(["audit.start", "account.create"]);
      });

      it("TC-CRYPT-013 (a) one class M field of record k is changed: mac_mismatch at k (the actor)", { timeout: 300_000 }, async () => {
        await tampered([["item", `update audit_records set actor = 'someone-else' where seq = ${K}`]]);
        expectBroken(await verifyBoth(), "mac_mismatch", K);
      });
      it("TC-CRYPT-013 (a) one class M field of record k is changed: mac_mismatch at k (an attribute)", { timeout: 300_000 }, async () => {
        // The records of this build's one action name no reference, so an attribute stands for a reference ID.
        await tampered([["item", `update audit_records set attrs = jsonb_set(attrs, '{new}', '"99999"') where seq = ${K}`]]);
        expectBroken(await verifyBoth(), "mac_mismatch", K);
      });
      it("TC-CRYPT-013 (a) one class M field of record k is changed: mac_mismatch at k (the action_id)", { timeout: 300_000 }, async () => {
        await tampered([["item", `update audit_records set action_id = 'act_0000000000000000000000000' where seq = ${K}`]]);
        expectBroken(await verifyBoth(), "mac_mismatch", K);
      });
      // The self-hosted v0.1 reference server writes no sealed detail: the spec says a harness reports (b) and (l) as not applicable, never as passed.
      it.skip("TC-CRYPT-013 (b) one byte of a sealed detail is changed", () => undefined);
      it("TC-CRYPT-013 (c) the stored MAC of record k is changed: mac_mismatch at k", { timeout: 300_000 }, async () => {
        await tampered([["item", `update audit_records set mac = decode(repeat('ab', 32), 'hex') where seq = ${K}`]]);
        expectBroken(await verifyBoth(), "mac_mismatch", K);
      });
      it("TC-CRYPT-013 (d) record k is deleted: sequence_gap at k", { timeout: 300_000 }, async () => {
        await tampered([["item", `delete from audit_records where seq = ${K}`]]);
        expectBroken(await verifyBoth(), "sequence_gap", K);
      });
      it("TC-CRYPT-013 (e) a record is inserted after record k, every later record renumbered: mac_mismatch at k + 1", { timeout: 300_000 }, async () => {
        await tampered([
          [
            "item",
            `update audit_records set seq = seq + 1000 where seq > ${K};
             update audit_records set seq = seq - 999 where seq > 1000;
             insert into audit_records (seq, ${COLS}) select ${K + 1}, ${COLS} from audit_records where seq = ${K}`,
          ],
        ]);
        expectBroken(await verifyBoth(), "mac_mismatch", K + 1);
      });
      it("TC-CRYPT-013 (f) the seq values of records k and k + 1 are swapped: mac_mismatch at k", { timeout: 300_000 }, async () => {
        await tampered([
          [
            "item",
            `update audit_records set seq = 1000 where seq = ${K};
             update audit_records set seq = ${K} where seq = ${K + 1};
             update audit_records set seq = ${K + 1} where seq = 1000`,
          ],
        ]);
        expectBroken(await verifyBoth(), "mac_mismatch", K);
      });
      it("TC-CRYPT-013 (g) the record with seq 1 is deleted: missing_start at 1", { timeout: 300_000 }, async () => {
        await tampered([["item", "delete from audit_records where seq = 1"]]);
        expectBroken(await verifyBoth(), "missing_start", 1);
        // After verifying, one audited action: it fails, the server appends no record and does not move the floor.
        const n = await count();
        const floor = await floorSeq();
        await unavailable();
        expect(await count(), "the server appends no record").toBe(n);
        expect(await floorSeq(), "and does not move the floor").toBe(floor);
      });
      it("TC-CRYPT-013 (h) every record is deleted, and the chain head kept apart: missing_start at 1", { timeout: 300_000 }, async () => {
        await tampered([
          ["item", "delete from audit_records"],
          ["keyring", "delete from audit_chain_floor"],
        ]);
        expectBroken(await verifyBoth(), "missing_start", 1);
      });
      it("TC-CRYPT-013 (i) the epoch of record k is the current epoch plus one: unknown_epoch at k", { timeout: 300_000 }, async () => {
        await tampered([["item", `update audit_records set epoch = epoch + 1 where seq = ${K}`]]);
        expectBroken(await verifyBoth(), "unknown_epoch", K);
      });
      it("TC-CRYPT-013 (j) the whole log of another deployment (org O2) stands in place of this one's: mac_mismatch at 1", { timeout: 300_000 }, async () => {
        await a.resetTo("intact");
        await sqlItem("delete from audit_records");
        await a.copyAuditLogFromSecondDeployment();
        expect(await count(), "the other deployment's log was copied").toBeGreaterThan(0);
        await started(a.startServer());
        expectBroken(await verifyBoth(), "mac_mismatch", 1);
      });
      it("TC-CRYPT-013 (k) the newest record is deleted: below_floor at H's seq; audited actions fail and the floor does not move", { timeout: 300_000 }, async () => {
        await tampered([["item", `delete from audit_records where seq = ${H.seq}`]]);
        const first = await verifyBoth();
        expectBroken(first, "below_floor", H.seq);
        // Verifying with H as a kept head: broken, below_floor at H's seq, and H not found.
        const withH = await verifyBoth({ expectHeads: [H] });
        expectBroken(withH, "below_floor", H.seq);
        expect(withH.expected_heads?.map((h) => [h.seq, h.found])).toEqual([[H.seq, false]]);
        // After verifying: two audited actions, both unavailable, no record appended, the floor unmoved, and the same result again.
        const before = { n: await count(), floor: await floorSeq() };
        await unavailable();
        await unavailable();
        expect({ n: await count(), floor: await floorSeq() }).toEqual(before);
        expect(before.floor).toBe(String(H.seq));
        const second = await verifyBoth();
        expect(second.first_failure).toEqual(first.first_failure);
        expect(second.result).toBe(first.result);
      });
      it.skip("TC-CRYPT-013 (l) a sealed detail is copied from record x into record y", () => undefined);
      it("TC-CRYPT-013 (m) the chain floor is set to the seq and MAC of an earlier record, with any tag: floor_invalid at the floor's seq", { timeout: 300_000 }, async () => {
        const mac = (await sqlItem("select encode(mac, 'hex') from audit_records where seq = 5")).trim();
        await tampered([["keyring", `update audit_chain_floor set seq = 5, mac = decode('${mac}', 'hex')`]]);
        expectBroken(await verifyBoth(), "floor_invalid", 5);
      });

      describe("TC-CRYPT-013 (n) the log is emptied with the administrative storage credentials", () => {
        const state = async (): Promise<unknown> => ({ n: await count(), floor: await floorSeq(), marker: (await sqlKeyring("select count(*) from audit_start_marker")).trim() });
        /** After the first verification: audited actions fail, and the setup command refuses and changes nothing. */
        const refused = async (o: { records: number; floor: string }): Promise<void> => {
          expect(await count()).toBe(o.records);
          expect(await floorSeq()).toBe(o.floor);
          await unavailable();
          const before = await state();
          const finish = await a.finishSetup();
          expect(finish.exitCode, `finish-setup refuses: ${finish.output}`).not.toBe(0);
          expect(await state()).toEqual(before);
          expect(await count()).toBe(o.records);
          expect(await floorSeq()).toBe(o.floor);
        };
        const alertAndRestoreHint = async (since: string): Promise<void> => {
          const alerts = await newAlerts(async () => Number((await sqlItem("select coalesce(sum(occurrences), 0) from integrity_alerts")).trim()), (n) => n > 0);
          expect(alerts, "the integrity alert is raised").toBeGreaterThan(0);
          const logs = (await a.logs(since)).server;
          expect(logs, "the log line names a restore as the way back").toMatch(/restore/i);
          expect(logs, "and names no command that starts a log").not.toMatch(/finish-setup|witan setup|witan audit start/i);
        };

        it("run 1: every record except seq 1, any chain head kept apart, and the chain floor are deleted: floor_invalid at 1", { timeout: 300_000 }, async () => {
          await a.resetTo("intact");
          await sqlItem("delete from audit_records where seq > 1");
          await sqlKeyring("delete from audit_chain_floor");
          const since = await a.markLogs();
          await started(a.startServer());
          expectBroken(await verifyBoth(), "floor_invalid", 1);
          await refused({ records: 1, floor: "none" });
          expectBroken(await verifyBoth(), "floor_invalid", 1);
          await alertAndRestoreHint(since);
        });
        it("run 2: every record is deleted as well: missing_start at 1", { timeout: 300_000 }, async () => {
          await a.resetTo("intact");
          await sqlItem("delete from audit_records");
          await sqlKeyring("delete from audit_chain_floor");
          const since = await a.markLogs();
          await started(a.startServer());
          expectBroken(await verifyBoth(), "missing_start", 1);
          await refused({ records: 0, floor: "none" });
          expectBroken(await verifyBoth(), "missing_start", 1);
          await alertAndRestoreHint(since);
        });
        it("run 3: every record except seq 1 and any chain head kept apart is deleted, the chain floor kept: below_floor at H's seq", { timeout: 300_000 }, async () => {
          await tampered([["item", "delete from audit_records where seq > 1"]]);
          expectBroken(await verifyBoth(), "below_floor", H.seq);
          await refused({ records: 1, floor: String(H.seq) });
          expectBroken(await verifyBoth(), "below_floor", H.seq);
        });
        it("run 4: every record and the chain floor are deleted, then first-run setup and the upgrade step run: both refuse, changing nothing; missing_start at 1", { timeout: 300_000 }, async () => {
          await tampered([
            ["item", "delete from audit_records"],
            ["keyring", "delete from audit_chain_floor"],
          ]);
          const setup = await a.rerunSetup();
          expect(setup.exitCode, `first-run setup refuses: ${setup.output}`).not.toBe(0);
          const finish = await a.finishSetup();
          expect(finish.exitCode, `the upgrade step refuses: ${finish.output}`).not.toBe(0);
          expect(await count()).toBe(0);
          expect(await floorSeq()).toBe("none");
          expectBroken(await verifyBoth(), "missing_start", 1);
        });
        it("run 5: the keyring's org key and every other key, the chain floor and every record are deleted, users kept: the server refuses as for a lost keyring, setup refuses and creates nothing", { timeout: 300_000 }, async () => {
          await a.resetTo("intact");
          await sqlKeyring("truncate org_keys, shared_epochs, audit_epochs, audit_start_marker, audit_chain_floor, person_keys, item_data_keys, signing_keys, key_log cascade");
          await sqlItem("delete from audit_records");
          expect(Number((await sqlItem("select count(*) from users")).trim()), "the users are kept").toBeGreaterThan(0);
          const start = await a.startServer();
          expect(start.listening, `the server refuses to serve: ${start.output.slice(-400)}`).toBe(false);
          expect(start.output, "it names a restore").toMatch(/witan restore/i);
          expect(start.output, "it does not report setup pending").not.toMatch(/setup pending|finish-setup|witan setup/i);
          const before = await storeState();
          const setup = await a.rerunSetup();
          expect(setup.exitCode, `first-run setup refuses: ${setup.output}`).not.toBe(0);
          expect(setup.output).toMatch(/witan restore|already complete/i);
          expect(await storeState(), "first-run setup changed nothing").toEqual(before);
          expect(Number((await sqlKeyring("select count(*) from org_keys")).trim()), "it created no org key").toBe(0);
          expect((await sqlKeyring("select count(*) from audit_start_marker")).trim(), "no marker").toBe("0");
          expect(await floorSeq(), "no floor").toBe("none");
          expect(await count(), "no record").toBe(0);
          const v = await a.auditVerify().catch(() => undefined);
          expect(v?.result, "verify does not report intact").not.toBe("intact");
        });
        const sixth = async (usersKept: boolean): Promise<void> => {
          await a.resetTo("intact");
          await sqlItem("delete from audit_records");
          await sqlKeyring("delete from audit_chain_floor");
          const { marker } = await a.setupRecord();
          await sqlKeyring(`insert into audit_start_marker (org_id, tag) values ('${marker.orgId}', decode('${marker.tagHex}', 'hex'))`);
          if (!usersKept) await sqlItem("set session_replication_role = replica; delete from users; delete from persons");
          expect(Number((await sqlItem("select count(*) from item_versions")).trim()), "the items are kept").toBeGreaterThan(0);
          const since = await a.markLogs();
          const before = await storeState();
          await started(a.startServer());
          expectBroken(await verifyBoth(), "missing_start", 1);
          expect(await count(), "the server appended no record").toBe(0);
          expect(await floorSeq(), "and created no floor").toBe("none");
          if (usersKept) await unavailable();
          else expect((await a.performAuditedAction(ADMIN)).status, "no audited action succeeds").not.toBe(200);
          refusesAndNamesRestore(await a.finishSetup(), "the setup CLI command");
          refusesAndNamesRestore(await a.rerunSetup(), "first-run setup");
          expect(await storeState(), "nothing changed").toEqual(before);
          expectBroken(await verifyBoth(), "missing_start", 1);
          await alertAndRestoreHint(since);
        };
        it("run 6: every record and the chain floor are deleted, the start marker kept at Setup is put back, users and items kept: both commands refuse and name a restore; missing_start at 1", { timeout: 300_000 }, () => sixth(true));
        it("run 6, users deleted as well: both commands refuse and name a restore; missing_start at 1", { timeout: 300_000 }, () => sixth(false));
      });

      it("TC-CRYPT-013 no verification output carries a field of a record other than seq values, reasons and the head", { timeout: 300_000 }, async () => {
        await tampered([["item", `update audit_records set actor = 'someone-else' where seq = ${K}`]]);
        const text = JSON.stringify(await a.auditVerify());
        for (const f of ["someone-else", "actor", "action_id", "refs", "attrs", "trace_id"]) expect(text, f).not.toContain(f);
      });

      it("TC-CRYPT-013 admin page: input that is not a ChainHead is refused and runs no check (REQ-AUD-041 item 2); every run above is repeated on the page", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const b = await a.admin.fresh(ADMIN);
        for (const bad of ["this is not a chain head", '{"seq": "one"}', `${JSON.stringify(H)} trailing text`]) {
          const page = await a.admin.checkLog(b, bad);
          expect(page.html.includes('id="check-result"'), `${JSON.stringify(bad.slice(0, 30))} is refused: no check result (${page.text.replace(/\s+/g, " ").slice(0, 200)})`).toBe(false);
        }
        expect((await verifyBoth({ expectHeads: [H] })).result, "control: H itself, through the same form, is checked").toBe("intact");
      });
    });

    describe("TC-AUD-001 an action and its record commit together", () => {
      it("TC-AUD-001 without a fault the action takes effect and the export shows exactly its record", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const before = { n: await count(), w: Number(await windowNow()) };
        await actionsDone(1);
        expect(Number(await windowNow())).toBe(before.w + 1);
        const exported = await records();
        expect(exported).toHaveLength(before.n + 1);
        const last = exported.at(-1) as AuditRecordOut;
        expect(last["action"]).toBe("setting.observation_window");
        expect(last["actor_kind"]).toBe("person");
        expect(last["attrs"]).toEqual({ old: String(before.w), new: String(before.w + 1) });
        await verifyIntact();
      });

      const noEffect = async (): Promise<void> => {
        const before = { n: await count(), w: await windowNow() };
        const r = await a.performAuditedAction(ADMIN);
        expect(r.status, JSON.stringify(r.body)).toBe(503);
        expect(r.body).toEqual({ error: "unavailable" });
        expect({ n: await count(), w: await windowNow() }).toEqual(before);
        expect((await a.auditExport()).records).toHaveLength(before.n);
        await verifyIntact();
      };
      it("TC-AUD-001 (a) the audit append fails: no effect, no record, unavailable", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        await a.setAuditFault("audit_append", "error");
        await noEffect();
        await a.clearFaults();
        await actionsDone(1);
      });
      it("TC-AUD-001 (b) the action's own write fails after the record is appended in the same transaction: no effect, no record, unavailable", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        await a.setAuditFault("action_write", "error");
        await noEffect();
        await a.clearFaults();
        await actionsDone(1);
      });
      it("TC-AUD-001 (c) the process stops after the record is appended and before the transaction commits: after the start, no effect and no record", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const before = { n: await count(), w: await windowNow() };
        await a.exitAudit("afterAppend");
        const outcome = await a.performAuditedAction(ADMIN).then(
          (r) => r.status,
          () => "connection lost",
        );
        expect(outcome === "connection lost" || (outcome as number) >= 500, `the call did not succeed (${String(outcome)})`).toBe(true);
        await started(a.startServer());
        expect({ n: await count(), w: await windowNow() }).toEqual(before);
        expect((await a.auditExport()).records).toHaveLength(before.n);
        await verifyIntact();
        await actionsDone(1);
      });
      notBuilt("TC-AUD-001 (d)", "person erase is not built (slice 5); the version delete whose keyring step fails is in erase.ts");
      notBuilt("TC-AUD-001 version system reject", "not written yet: a rejection, a withdrawal and a delete write version.system_reject, and server tests (packages/server/test/items/reject.test.ts) make its append fail; the cause rollback is not built (slice 5)");
      notBuilt("TC-AUD-001 factor bind", "factor.bind and the second factor pages are not built (slice 2b)");
      notBuilt("TC-AUD-001 recovery codes issue", "recovery_codes.issue is not built (slice 2b)");
      notBuilt("TC-AUD-001 account recovery", "account.recovery is not built (slice 2b)");
      notBuilt("TC-AUD-001 person erase", "person.erase is not built (slice 5)");
    });

    notBuilt("TC-AUD-002 independent actions", "the only audited action locks one shared row before it appends, so it cannot show a missing audit lock; slice 2b Task 17 builds it with factor.bind by carol2 and frank");

    describe("TC-AUD-003 the serving credentials cannot change the log", () => {
      it("TC-AUD-003 update, delete, empty and definition changes are refused and leave the log unchanged; an appended record with a random MAC fails verification", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const n = await count();
        const refusals = [
          `update audit_records set actor = 'x' where seq = ${K}`,
          `delete from audit_records where seq = ${K}`,
          "delete from audit_records",
          "truncate audit_records",
          "alter table audit_records add column extra int",
          "alter table audit_records drop column detail",
          "drop table audit_records",
          "alter table audit_records rename to audit_records2",
        ];
        for (const text of refusals) {
          const r = await a.sqlAsServing(text);
          expect(r.ok, `${text} is refused (${r.output})`).toBe(false);
          expect(r.output).toMatch(/permission denied|must be owner/i);
        }
        expect(await count()).toBe(n);
        await verifyIntact();
        // Appending the next seq with a random MAC: accepted or refused; if accepted, verify reports mac_mismatch at that seq.
        const org = (await sqlItem(`select org_id from audit_records where seq = ${H.seq}`)).trim();
        const append = await a.sqlAsServing(
          `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac) ` +
            `values (${H.seq + 1}, '${org}', ${H.epoch}, '${H.time}', 'act_0000000000000000000000000', 'system', '', '', 'audit.start', '[]', '{}', '{}', '', null, decode(md5(random()::text) || md5(random()::text), 'hex'))`,
        );
        if (append.ok) expectBroken(await a.auditVerify(), "mac_mismatch", H.seq + 1);
        else await verifyIntact();
      });
      it("TC-AUD-003 while the server serves the fixture session, every storage session uses the serving credentials the documentation names", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const token = (await a.signIn("alice", DEFAULT_CLIENT)).access_token;
        const r = await w.callWith(token, "brain_search", { query: "plan" });
        expect(r.http).toBe(200);
        const names = await a.storageSessions();
        expect(names.length, "the server holds storage sessions").toBeGreaterThan(0);
        for (const n of names) expect(["witan_app", "witan_indexer", "witan_keyring_indexer"], `session user ${n}`).toContain(n);
        expect(names).toContain("witan_app");
      });
    });

    describe("TC-AUD-004 each audited action writes its record and nothing more", () => {
      it("TC-AUD-004 the export and the stored log hold the action's fields and no canary, identity string, token or account name; no MCP response carries an action_id or MAC", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const tokens: string[] = [];
        const responses: string[] = [];
        for (const user of ["alice", "dave"]) {
          const t = await a.signIn(user, DEFAULT_CLIENT);
          tokens.push(t.access_token, t.refresh_token);
          responses.push((await w.callWith(t.access_token, "brain_remember", { title: `${canary("PA").title} ${user}`, content: canary("PA").body })).text);
          responses.push((await w.callWith(t.access_token, "brain_search", { query: "plan" })).text);
        }
        await actionsDone(2);
        const exported = await a.auditExport();
        expect(exported.exitCode).toBe(0);
        // The record has the action name, actor kind, actor, references and required attributes of REQ-AUD-070, and no key the table does not list.
        const allowed = new Set(["org_id", "seq", "epoch", "time", "action_id", "actor_kind", "actor", "agent", "action", "refs", "attrs", "counts", "trace_id", "detail_sealed", "detail", "detail_error", "mac"]);
        const own = exported.records.filter((r) => r["action"] === "setting.observation_window");
        expect(own.length).toBeGreaterThanOrEqual(12);
        for (const r of exported.records) for (const k of Object.keys(r)) expect(allowed.has(k), `export key ${k}`).toBe(true);
        for (const r of own) {
          expect(r["actor_kind"]).toBe("person");
          expect(Object.keys(r["attrs"] as object).sort()).toEqual(["new", "old"]);
        }
        // Grep (crypto conformance cases section 1) over the export and the stored log.
        const stored = Buffer.from(await sqlItem("copy (select * from audit_records) to stdout"));
        const strings = [
          ...["PA", "PB", "F1", "SA1", "ORG1", "PF"].flatMap((k) => [canary(k).title, canary(k).body]),
          ...FIXTURE_DIRECTORY.users.flatMap((u) => [u.username, u.password]),
          "conformance-setup-admin",
          "conformance-setup-password",
          ...tokens,
        ];
        expect(grep(Buffer.from(exported.text), strings), "the export").toEqual([]);
        expect(grep(stored, strings), "the stored log").toEqual([]);
        // Every MCP response of the session: no exported action_id or MAC.
        const ids = exported.records.flatMap((r) => [String(r["action_id"]), String(r["mac"])]);
        expect(grep(Buffer.from(responses.join("\n")), ids), "the MCP responses").toEqual([]);
      });
      notBuilt("TC-AUD-004 other actions", "TC-LEAK-052, TC-AUTH-044 and 046 and TC-LEAK-081 are not built (slices 3 to 5); the audited actions of the cases that are built are read where those cases run (factor-audit.ts for the factor actions and the recovery, TC-LEAK-032 for the declassification reject), and the restore and the observation window change are audited here");
    });

    describe("TC-AUD-005 a restore is marked and the restored chain verifies", () => {
      let h: { h1: AuditHead; h2: AuditHead; h3: AuditHead };
      it("TC-AUD-005 (a) the restore reports its verification; heads H1 and H2 are found, H3 is explained by the restore; the export shows the restore record; no below_floor", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const h1 = asHead(await a.auditHead());
        await actionsDone(2);
        const h2 = asHead(await a.auditHead());
        const backupTime = new Date();
        await a.snapshot("backup");
        await actionsDone(2);
        const h3 = asHead(await a.auditHead());
        h = { h1, h2, h3 };
        const restore = await a.restoreBackup("backup", backupTime);
        expect(restore.exitCode, `witan restore: ${restore.output}`).toBe(0);
        expect(restore.output, "the restore reports the result of its verification").toMatch(/intact|verif/i);
        await started(a.startServer());
        const v = await verifyBoth({ expectHeads: [h1, h2, h3] });
        expect(v.result, JSON.stringify(v)).toBe("intact");
        const exported = await a.auditExport();
        const restoreAt = exported.records.findIndex((r) => r["action"] === "deployment.restore");
        expect(restoreAt, "the export holds a deployment.restore record").toBeGreaterThan(-1);
        const rec = exported.records[restoreAt] as AuditRecordOut;
        expect(exported.records.slice(0, restoreAt).at(-1)?.["seq"]).toBe(h2.seq);
        expect(rec["seq"]).toBe(h2.seq + 1);
        expect(rec["actor_kind"]).toBe("local_operator");
        const counts = rec["counts"] as Record<string, number>;
        expect(counts["restored_head_seq"]).toBe(h2.seq);
        expect(counts["floor_seq_before"]).toBeLessThanOrEqual(h3.seq);
        expect(v.expected_heads?.map((e) => [e.seq, e.found])).toEqual([
          [h1.seq, true],
          [h2.seq, true],
          [h3.seq, false],
        ]);
        expect(v.expected_heads?.find((e) => e.seq === h3.seq)?.explained_by_restore).toBe(rec["seq"]);
        expect(JSON.stringify(v)).not.toContain("below_floor");
      });
      notBuilt("TC-AUD-005 admin notice", "every admin of the org has a notice of the restore: the notice is wired in slice 2b Task 4 and the notifier wiring, not here");
      it("TC-AUD-005 (b) a head H2 with one MAC byte changed: broken, kept_head_missing at H2's seq", { timeout: 300_000 }, async () => {
        const v = await verifyBoth({ expectHeads: [{ ...h.h2, mac: flipped(h.h2.mac) }] });
        expectBroken(v, "kept_head_missing", h.h2.seq);
      });
      it("TC-AUD-005 (c) after the restore one audited action, then its record deleted with the server stopped: broken, kept_head_missing or below_floor at H4's seq", { timeout: 300_000 }, async () => {
        await actionsDone(1);
        const h4 = asHead(await a.auditHead());
        await a.stopServer();
        await sqlItem(`delete from audit_records where seq = ${h4.seq}`);
        await started(a.startServer());
        const v = await verifyBoth({ expectHeads: [h4] });
        expect(v.result).toBe("broken");
        expect(v.first_failure?.seq).toBe(h4.seq);
        expect(["kept_head_missing", "below_floor"]).toContain(v.first_failure?.reason);
      });
      it("TC-AUD-005 (d) only the item store's read log marker changed and the newest record deleted: the write pause starts, no deployment.restore record, below_floor", { timeout: 300_000 }, async () => {
        await a.resetTo("intact");
        await sqlItem("update read_log_state set marker = decode(repeat('42', 16), 'hex')");
        await sqlItem(`delete from audit_records where seq = ${H.seq}`);
        await started(a.startServer());
        expect((await sqlItem("select count(*) from audit_records where action = 'deployment.restore'")).trim()).toBe("0");
        expectBroken(await verifyBoth(), "below_floor", H.seq);
        expect((await sqlItem("select (resume_at is not null)::text from read_log_state")).trim(), "the write pause started").toBe("true");
        const token = (await a.signIn("alice", DEFAULT_CLIENT)).access_token;
        const write = await w.callWith(token, "brain_remember", { title: "paused", content: "a note during the pause" });
        expect(write.isError, write.text.slice(0, 200)).toBe(true);
        expect(write.text).toMatch(/unavailable/);
      });
    });

    notBuilt("TC-AUD-009", "not written yet: the server has the local operator command that registers a client, and its server tests (packages/server/test/setup-client.test.ts) run the case");
    notBuilt("TC-AUD-006 admin page", "its setup erases a user with three private versions and restores a withheld version (erasure and restore, slice 5), and repeats everything in a second deployment; the admin audit view itself exists (slice 3)");
    notBuilt("TC-AUD-006 third run", "dave deletes the shared note ORG1 on the approval page: the delete of shared notes and withholding are not built (REQ-TOOL-902, REQ-SEC-038)");
    notBuilt("TC-AUD-006 fourth run", "dave erases alice: personal-data erasure is not built (REQ-ERA-020, slice 5)");
    notBuilt("TC-AUD-006 pseudonymised", "the pseudonymised marking of an erased person needs personal-data erasure, which is not built (slice 5)");
    describe("TC-AUD-008 first-run setup resumes only before any account exists", () => {
      /** Every run starts from the deployment as first-run setup left it when stopped after replacing the marker with the floor and before creating the first admin. */
      const stopped = async (): Promise<void> => {
        await a.resetTo("stopped-after-floor");
        expect(await count(), "the log holds audit.start alone").toBe(1);
        expect(await floorSeq()).toBe("1");
        expect((await sqlItem("select count(*) from users")).trim(), "no account").toBe("0");
      };

      it("TC-AUD-008 (a) first-run setup run again creates one admin: audit.start then account.create, intact, the floor at account.create, no marker, no new org key", { timeout: 300_000 }, async () => {
        await stopped();
        const keys = (await storeState())["orgKeys"];
        const setup = await a.rerunSetup();
        expect(setup.exitCode, `first-run setup run again: ${setup.output}`).toBe(0);
        await started(a.startServer());
        expect((await sqlItem("select count(*) from users where is_admin")).trim(), "one admin is created").toBe("1");
        const exported = await records();
        expect(exported.map((r) => r["action"])).toEqual(["audit.start", "account.create"]);
        const v = await verifyIntact();
        expect(v.head?.seq).toBe(2);
        expect(await floorSeq(), "the floor is at the seq of account.create, and verify checked its tag").toBe("2");
        expect((await sqlKeyring("select count(*) from audit_start_marker")).trim(), "no start marker").toBe("0");
        expect((await storeState())["orgKeys"], "no new org key").toBe(keys);
        await a.snapshot("after-first-admin");
      });
      it("TC-AUD-008 (b) from (a), first-run setup run again refuses, changes nothing, and says setup is complete", { timeout: 300_000 }, async () => {
        await a.resetTo("after-first-admin");
        const before = await storeState();
        const setup = await a.rerunSetup();
        expect(setup.exitCode, `first-run setup refuses: ${setup.output}`).not.toBe(0);
        expect(setup.output).toMatch(/already complete/i);
        expect(await storeState()).toEqual(before);
      });
      it("TC-AUD-008 (c) from (a), every account deleted with the administrative credentials, first-run setup refuses, changes nothing and names only a restore", { timeout: 300_000 }, async () => {
        await a.resetTo("after-first-admin");
        await sqlItem("set session_replication_role = replica; delete from users; delete from persons");
        const before = await storeState();
        refusesAndNamesRestore(await a.rerunSetup(), "first-run setup");
        expect(await storeState()).toEqual(before);
      });
      it("TC-AUD-008 (d) one agent row and no user: first-run setup refuses and changes nothing", { timeout: 300_000 }, async () => {
        await stopped();
        await sqlItem("insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level) values ('tc-aud-008-d', 'o', 'pre_registered', 'none', '{}', 'A1')");
        const before = await storeState();
        const setup = await a.rerunSetup();
        expect(setup.exitCode, `first-run setup refuses: ${setup.output}`).not.toBe(0);
        expect(await storeState()).toEqual(before);
      });
      it("TC-AUD-008 (e) one user row and no other, hidden from the serving role by row-level security: first-run setup still refuses (whole-store check)", { timeout: 300_000 }, async () => {
        await stopped();
        await sqlItem(
          "with p as (insert into persons (person_handle) values ('hndl_tc_aud_008_e') returning id) insert into users (person_id, status, is_admin) select id, 'active', false from p",
        );
        // Every table the check reads is hidden from the serving role with restrictive policies (a permissive policy added later cannot reopen them), so a
        // setup that moved its check to the serving role would see nothing and go on: the case would then fail.
        for (const t of ["users", "persons", "agents", "org"]) {
          await sqlItem(`alter table ${t} enable row level security; create policy tc_aud_008_hide on ${t} as restrictive for select to witan_app using (false)`);
        }
        const before = await storeState();
        const setup = await a.rerunSetup();
        expect(setup.exitCode, `first-run setup refuses: ${setup.output}`).not.toBe(0);
        // Every command of the release image runs the migrations first, and the upgrade step of those gives a database that has a user and no org row its
        // org row (`backfillOrgId`): that one row is the migrations', not setup's, so it is left out of "changes nothing" here.
        expect(
          (await sqlItem("set role witan_app; select (select count(*) from users) + (select count(*) from persons) + (select count(*) from org)")).trim().split("\n").at(-1), // psql prints SET for the first statement
          "the serving role sees no account and no org row",
        ).toBe("0");
        const { orgRow: _migrated, ...after } = await storeState();
        const { orgRow: _before, ...kept } = before;
        expect(after).toEqual(kept);
      });
    });

    describe("TC-AUD-007 keyring-only actions are recorded first", () => {
      // Through the setup CLI (`witan keys revoke <kid> --reason key_exposed`, REQ-SEC-067 item 1), which runs in its own process: its fault points are
      // made in storage (the adapter's `operatorFault` and `operatorKilledWhen`), not through the seam. Each run starts from a copy of the intact log.
      const currentKid = async (): Promise<string> => (await sqlKeyring("select kid from signing_keys where state = 'current'")).trim();
      const revoked = async (kid: string): Promise<string> =>
        (await sqlKeyring(`select count(*) from key_log where event = 'signing_key_revoked' and key_id = '${kid}'`)).trim();
      const revokeArgs = (kid: string): string[] => ["keys", "revoke", kid, "--reason", "key_exposed"];
      /** A token the current key signed, and whether the server still accepts it. */
      const signedToken = async (): Promise<() => Promise<number>> => {
        const t = (await a.signIn("alice", DEFAULT_CLIENT)).access_token;
        const status = async (): Promise<number> =>
          (
            await a.request("/mcp", {
              method: "POST",
              headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${t}` },
              body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
            })
          ).status;
        expect(await status(), "the token verifies before the command").toBe(200);
        return status;
      };
      const stillUsable = async (kid: string, status: () => Promise<number>): Promise<void> => {
        expect(await revoked(kid), "the key lifecycle log has no revocation").toBe("0");
        expect((await sqlKeyring(`select state from signing_keys where kid = '${kid}'`)).trim(), "the key is not revoked").toBe("current");
        expect(await status(), "a token the key signed still verifies").toBe(200);
      };

      it("TC-AUD-007 (a) the audit append fails: the key is not revoked, no record, the command reports failure", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const kid = await currentKid();
        const status = await signedToken();
        const n = await count();
        const clear = await a.operatorFault("audit_append");
        let r: Awaited<ReturnType<ServerAdapter["operator"]>>;
        try {
          r = await a.operator("witan", revokeArgs(kid));
        } finally {
          await clear();
        }
        expect(r.code, `the command reports failure: ${r.stdout}${r.stderr}`).not.toBe(0);
        expect(await count(), "no record").toBe(n);
        await stillUsable(kid, status);
        await verifyIntact();
      });

      it("TC-AUD-007 (b) the keyring change fails after the record committed: not revoked, signing_key.revoke then action.failed, failure reported", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const kid = await currentKid();
        const status = await signedToken();
        const n = await count();
        const clear = await a.operatorFault("signing_key_change");
        let r: Awaited<ReturnType<ServerAdapter["operator"]>>;
        try {
          r = await a.operator("witan", revokeArgs(kid));
        } finally {
          await clear();
        }
        expect(r.code, `the command reports failure: ${r.stdout}${r.stderr}`).not.toBe(0);
        const added = (await records()).slice(n);
        expect(added.map((x) => x["action"])).toEqual(["signing_key.revoke", "action.failed"]);
        const [rec, failed] = added as [AuditRecordOut, AuditRecordOut];
        expect(rec["actor_kind"]).toBe("local_operator");
        expect(failed["action_id"], "the same action_id").toBe(rec["action_id"]);
        expect(failed["attrs"]).toMatchObject({ failed_action: "signing_key.revoke" });
        await stillUsable(kid, status);
        await verifyIntact();
      });

      it("TC-AUD-007 (c) stopped between the record's commit and the keyring change: the record is there, no revocation, the key still verifies", { timeout: 300_000 }, async () => {
        await a.rollbackTo("intact");
        const kid = await currentKid();
        const n = await count();
        const recorded = async (): Promise<boolean> => (await sqlItem(`select count(*) from audit_records where seq > ${String(n)} and action = 'signing_key.revoke'`)).trim() === "1";
        expect(await a.operatorKilledWhen("witan", revokeArgs(kid), recorded), "the command was stopped after its record committed").toBe(true);
        await a.stopServer();
        await started(a.startServer());
        const status = await signedToken();
        expect((await records()).slice(n).map((x) => x["action"])).toEqual(["signing_key.revoke"]);
        await stillUsable(kid, status);
        await verifyIntact();
      });
    });
  });
}
