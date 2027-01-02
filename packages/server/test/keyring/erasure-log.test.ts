// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync } from "node:child_process";
import { createSecretKey } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { damagedFiles, planErasures, type ErasureArgs } from "../../src/cli/restore.js";
import type { Config } from "../../src/config.js";
import type { OwnerAuditKeys } from "../../src/crypto/key-service.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { ErasureCopy, type ErasureCopyDeps } from "../../src/keyring/erasure-copy.js";
import { absentIn, doubtsIn, ERASURE_LOG_FILE, erasureLogKey, ErasureLogRefused, erasureTag, formatLog, lostBy, NO_END, parseLog, planFiles, readLog, tagIsRight, uncovered, unexplained, type ErasureEntry } from "../../src/keyring/erasure-log.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const orgKey = createSecretKey(Buffer.from(Array.from({ length: 32 }, (_, i) => i)));
const key = erasureLogKey(orgKey, "or_test", 1);
const k = { key, orgId: "or_test", orgKeyVersion: 1 };
const keyOf = (v: number) => (v === 1 ? key : null);
const none = { version_id: "", dek_id: "", person: "", admin: "", counts: "", history: "", scope: "" };

const VERSION: ErasureEntry = { ...none, entry: 1, kind: "version", version_id: "iv_test", dek_id: "dk_test", time: "2026-12-31T04:30:43.123Z", action_id: "act_test" };
const PERSON: ErasureEntry = { ...none, entry: 2, kind: "person", person: "pn_test", time: "2026-12-31T04:30:44.000Z", admin: "pn_admin", counts: "private=2,proposals=1", action_id: "act_test2" };
const LOST: ErasureEntry = { ...none, entry: 3, kind: "lost", time: "2026-12-31T04:30:45.000Z", action_id: "act_test3", history: "act_test3" };
const AFTER: ErasureEntry = { ...none, entry: 4, kind: "version", version_id: "iv_test4", dek_id: "dk_test4", time: "2026-12-31T04:30:46.000Z", action_id: "act_test4", history: "act_test3", scope: "sc_test" };

/** Delete `n`, which has its own number in the log unless it is said otherwise. */
const version = (n: number, entry = n): ErasureEntry => ({ ...VERSION, entry, version_id: `iv_${String(n)}`, dek_id: `dk_${String(n)}`, action_id: `act_${String(n)}` });
const lost = (n: number): ErasureEntry => ({ ...LOST, entry: n });
const five = [1, 2, 3, 4, 5].map((n) => version(n));
/** The lines of a file without the last one, which says where it ends. */
const linesOf = (entries: ErasureEntry[], as = k): string[] => formatLog(entries, as).split("\n").slice(0, -2);
const endOf = (n: number): string => formatLog(n === 0 ? [] : [version(n)], k).split("\n").at(-2) as string;
/** A file with these lines and the end that it had before anything happened to them: a damaged line after the last right one still counts. */
const fileOf = (lines: string[], eol = "\n"): string => {
  const right = parseLog(lines.join("\n")).map((l) => (tagIsRight(l, "or_test", keyOf) ? l.number : 0));
  return [...lines, endOf(Math.max(0, ...right) + right.length - 1 - right.findLastIndex((n) => n > 0))].map((l) => l + eol).join("");
};

describe("one line of the erasure log and its tag (REQ-CRYPT-132 items 1, 2)", () => {
  it("gives the known answers of the specification", () => {
    expect(key.export().toString("hex")).toBe("2a7656609fdb9d23b99b92aee73dbd2f4f0b531526e38366a84a74aa7e5abe7e");
    expect(erasureTag(key, "or_test", VERSION)).toBe("d5435522184c28a03c5fd9d5e3bd6f49ec01a54fde518091a258ea1b17223b92");
    expect(erasureTag(key, "or_test", PERSON)).toBe("3cecd3f5b206f3b98f26c763a066d96f829b011fce811680ea28af556e9e8544");
    expect(erasureTag(key, "or_test", LOST)).toBe("6448b395c083a58731e08ef6267f9d72bd0b7d5cd7d82a33e95d221ca9d63ebc");
    expect(erasureTag(key, "or_test", AFTER)).toBe("3c78c4bd6c0427ad8588da3128456a590cc7644e280ce1573d78070f8259af40");
    const last = (entries: ErasureEntry[]) => formatLog(entries, k).split("\n").at(-2);
    expect(last([])).toBe('{"end":0,"org_key_version":1,"tag":"728cc0b785065760e39691326b86bd0314f5975ac11b15abf00350fec8dac7bc"}');
    expect(last([VERSION, PERSON, LOST, AFTER])).toBe('{"end":4,"org_key_version":1,"tag":"f67ffc5c5ca1c444c539f2bf9d527b08e39f2882263e6dbfcfcce4472ef5f416"}');
  });

  it("every kind reads back as written, with exactly the keys of the format", () => {
    const text = formatLog([VERSION, PERSON, LOST], k);
    expect(text.endsWith("}\n")).toBe(true);
    expect(Object.keys(JSON.parse(text.split("\n")[0] as string) as object)).toEqual(["entry", "kind", "version_id", "dek_id", "person", "time", "admin", "counts", "action_id", "history", "scope", "org_key_version", "tag"]);
    const lines = parseLog(text);
    expect(lines.map((l) => l.entry)).toEqual([VERSION, PERSON, LOST]);
    expect(lines.every((l) => tagIsRight(l, "or_test", keyOf))).toBe(true);
  });

  it("a scope on a person or a lost number, and a line without the field, are damaged lines", () => {
    for (const e of [PERSON, LOST]) expect(parseLog(formatLog([{ ...e, scope: "sc_x" }], k))[0]?.entry).toBeNull();
    const { scope: _, ...old } = JSON.parse(linesOf([VERSION])[0] as string) as Record<string, unknown>;
    expect(parseLog(JSON.stringify(old))[0]?.entry).toBeNull();
  });

  it("a change in any field, or another deployment's line, does not pass", () => {
    const changes: Array<Partial<Record<keyof ErasureEntry | "tag" | "org_key_version", unknown>>> = [
      { entry: 9 }, { kind: "lost" }, { version_id: "iv_tesT" }, { dek_id: "dk_tesT" }, { person: "pn_x" }, { time: "2026-12-31T04:30:43.124Z" }, { admin: "pn_x" }, { counts: "a=1" }, { action_id: "act_tesT" }, { history: "act_x" }, { scope: "sc_x" },
      { tag: "0".repeat(64) }, { tag: "" }, { org_key_version: 2 },
    ];
    const line = JSON.parse(linesOf([VERSION])[0] as string) as object;
    for (const change of changes) {
      const [l] = parseLog(JSON.stringify({ ...line, ...change }));
      expect(tagIsRight(l!, "or_test", keyOf), JSON.stringify(change)).toBe(false);
    }
    const [other] = parseLog(formatLog([VERSION], { key: erasureLogKey(orgKey, "or_other", 1), orgId: "or_other", orgKeyVersion: 1 }));
    expect(tagIsRight(other!, "or_test", keyOf)).toBe(false);
  });

  it("an unknown or missing key, a wrong type, an unknown kind or a field that does not belong to the kind is no entry", () => {
    const line = JSON.parse(linesOf([VERSION])[0] as string) as Record<string, unknown>;
    const { counts: _, ...short } = line;
    const { history: __, ...before } = line; // the form before the field came: a damaged line
    for (const bad of [short, before, { ...line, more: "" }, { ...line, entry: "1" }, { ...line, entry: 0 }, { ...line, entry: 1.5 }, { ...line, person: null }, { ...line, kind: "other" }, { ...line, time: "2026-12-31T04:30:43Z" }, { ...line, person: "pn_x" }, { ...line, dek_id: "" }, [], 1, null]) {
      expect(parseLog(JSON.stringify(bad))[0]?.entry, JSON.stringify(bad)).toBeNull();
    }
    expect(parseLog('{"entry":1,')[0]).toMatchObject({ number: 1, entry: null });
  });
});

describe("whether a new file loses something of the old one (REQ-CRYPT-132 item 3)", () => {
  const lose = (held: ErasureEntry[], next: ErasureEntry[]) => lostBy(parseLog(formatLog(held, k)), next).map((e) => e.entry);
  it("an entry that the new one lacks or has otherwise is lost; `lost` gives way to a real entry and not the other way round", () => {
    expect(lose([version(1)], [version(1), version(2)])).toEqual([]);
    expect(lose([], [])).toEqual([]);
    expect(lose([version(1), version(2)], [version(1)])).toEqual([2]);
    expect(lose([version(1)], [{ ...version(1), dek_id: "dk_x" }])).toEqual([1]);
    expect(lose([lost(1)], [version(1)])).toEqual([]);
    expect(lose([version(1)], [lost(1)])).toEqual([1]);
    expect(lose([lost(1)], [{ ...lost(1), time: VERSION.time, action_id: "act_x" }]), "two `lost` are equal").toEqual([]);
  });

  it("a damaged line loses no entry; it is only not covered when the new one has nothing under its number", () => {
    const damaged = parseLog(fileOf([linesOf(five)[0] as string, "{"]));
    expect([lostBy(damaged, five), uncovered(damaged, five)]).toEqual([[], false]);
    expect([lostBy(damaged, [version(1)]), uncovered(damaged, [version(1)])]).toEqual([[], true]);
  });
});

describe("putting the files together with the log before a restore (REQ-CRYPT-132 items 4, 7, 8)", () => {
  const lines = linesOf(five);
  const files = (...texts: string[]) => texts.map((t, i) => ({ path: `f${String(i)}`, lines: readLog(t, "or_test", keyOf) }));
  const plan = (text: string | string[], table: ErasureEntry[] = [], known = new Set<string>()) => planFiles({ files: files(...[text].flat()), table, known });
  const other = { ...version(9), entry: 1 };

  it("takes a whole file, also with Windows line ends, or two whole copies in one", () => {
    for (const text of [fileOf(lines), fileOf(lines, "\r\n"), fileOf(lines) + fileOf(lines), fileOf(lines) + fileOf(lines.slice(0, 2)), fileOf(lines.slice(0, 2)) + fileOf(lines)]) expect(plan(text)).toMatchObject({ add: five, late: [], lost: [] });
  });

  it("the number of a missing, damaged or repeated line is lost, and the others are used", () => {
    const damaged = [...lines.slice(0, 2), (lines[2] as string).replace("iv_3", "iv_4"), ...lines.slice(3)];
    for (const text of [fileOf([...lines.slice(0, 2), ...lines.slice(3)]), fileOf(damaged), fileOf(lines.slice(0, 3)) + formatLog([version(9, 3)], k) + fileOf(lines.slice(3))]) {
      const p = plan(text);
      expect([p.add.map((e) => e.entry), p.lost]).toEqual([[1, 2, 4, 5], [3]]);
    }
    // A number that the file lacks is named also when the log holds it, and does not become `lost` then: that entry can be another delete.
    const cut = plan(fileOf(lines.slice(1)), [version(1)]);
    expect([absentIn(parseLog(fileOf(lines.slice(1)))), cut.lost]).toEqual([[1], []]);
    // A damaged last line keeps its number, so that the next delete does not take it. What the line says about its number is not believed.
    const last = (lines[4] as string).replace('"entry":5', '"entry":900719925474099');
    expect(plan(fileOf([...lines.slice(0, 4), last])).lost).toEqual([5]);
    // A damaged line that has the number of a right one now stands for no number, so nothing explains it.
    expect(readLog(fileOf([lines[0]!, (lines[1] as string).replace('"entry":2', '"entry":1')]), "or_test", keyOf).map((l) => l.number)).toEqual([1, -1, 2]);
    // A second file that has the line.
    expect(plan([fileOf(damaged), fileOf(lines)])).toMatchObject({ add: five, late: [], lost: [] });
  });

  // What the restore knows of a file, and the numbers that it writes as lost when the operator states it.
  const bytes = fileOf(lines);
  const at = (n: number): number => lines.slice(0, n).join("\n").length + 1;
  const zeros = (from: number, to: number): string => bytes.slice(0, from) + "\0".repeat(to - from) + bytes.slice(to);
  it.each<[string, string, { used: number[]; end: boolean; lost: number[] }]>([
    ["cut in the middle of a line", bytes.slice(0, at(3) + 40), { used: [1, 2, 3], end: false, lost: [4] }],
    ["cut exactly after a line", bytes.slice(0, at(3)), { used: [1, 2, 3], end: false, lost: [4] }],
    ["cut exactly before the line end of the last line", bytes.slice(0, -1), { used: [1, 2, 3, 4, 5], end: true, lost: [] }],
    ["without its last line", bytes.slice(0, at(5)), { used: [1, 2, 3, 4, 5], end: false, lost: [6] }],
    ["0 bytes", "", { used: [], end: false, lost: [1] }],
    ["zeros from the middle of line 3 to the end", zeros(at(2) + 40, bytes.length), { used: [1, 2], end: false, lost: [3] }],
    ["zeros from after line 2 to the end", zeros(at(2), bytes.length), { used: [1, 2], end: false, lost: [3] }],
    ["zeros over lines 3 to 5, with the end still there", zeros(at(2), at(5) - 1), { used: [1, 2], end: true, lost: [3, 4, 5] }],
    ["zeros over one line end: two deletes in one line", zeros(at(4) - 1, at(4)), { used: [1, 2, 3], end: true, lost: [4, 5] }],
    ["lines 4 and 5 gone", fileOf(lines.slice(0, 3)).slice(0, at(3)) + endOf(5), { used: [1, 2, 3], end: true, lost: [4, 5] }],
    ["bytes after the end", `${bytes}\0\0`, { used: [1, 2, 3, 4, 5], end: false, lost: [6] }],
    ["an end that says another number", bytes.replace('"end":5', '"end":9'), { used: [1, 2, 3, 4, 5], end: false, lost: [6] }],
    ["a second copy after one without an end", bytes.slice(0, at(2)) + bytes, { used: [1, 2, 3, 4, 5], end: false, lost: [6] }],
    ["a second copy after one that lost more than the end still says", fileOf(lines.slice(0, 2)) + bytes.slice(0, at(3)) + endOf(2), { used: [1, 2, 3], end: false, lost: [4] }],
    ["swapped lines, which the server never writes", fileOf([lines[1]!, lines[0]!, ...lines.slice(2)]), { used: [1, 2, 3, 4, 5], end: false, lost: [6] }],
  ])("the end of a file: %s (adversarial N1)", (_, text, { used, end, lost }) => {
    const [file] = files(text);
    expect(file!.lines.some((l) => l.number === NO_END)).toBe(!end);
    const p = plan(text);
    expect([p.add.map((e) => e.entry), p.lost]).toEqual([used, lost]);
    // The log has all five. That explains a damaged number, and never an unknown end.
    const d = doubtsIn(file!.lines, absentIn(file!.lines), [five], new Set());
    expect([d.damaged.filter((n) => n <= 5), d.absent]).toEqual([end ? [] : [NO_END], []]);
  });

  it("nothing explains an unknown end, also not a loss that was stated before: a later file can be cut off at the same place (adversarial O1)", () => {
    const cut = readLog(bytes.slice(0, at(2)), "or_test", keyOf);
    for (const log of [[version(1), version(2), lost(3)], [version(1), version(2), lost(3), { ...version(4), history: "act_r1" }], five]) {
      expect(unexplained(cut, log, new Set(["act_r1"]))).toEqual([NO_END]);
      expect(uncovered(cut, log)).toBe(true);
    }
  });

  it("a real entry wins over `lost` on either side, and a loss that was stated once is not asked for again", () => {
    expect(plan(fileOf(lines), five.slice(0, 3)).add.map((e) => e.entry)).toEqual([4, 5]);
    expect(plan(fileOf(lines.slice(0, 2)), five)).toMatchObject({ add: [], late: [], lost: [] });
    expect(plan(fileOf(lines), [version(1), lost(2)]).add.map((e) => e.entry)).toEqual([2, 3, 4, 5]);
    expect(plan(formatLog([version(1), lost(2)], k), [version(1), version(2)])).toMatchObject({ add: [], late: [] });
    // Two `lost` are equal whatever their other fields say, and the keyring's stays.
    expect(plan(formatLog([lost(1), version(2)], k), [{ ...lost(1), time: VERSION.time, action_id: "act_x" }, version(2)])).toMatchObject({ add: [], late: [], lost: [] });
    expect(plan(formatLog([version(1), lost(2), version(3)], k)).lost).toEqual([]);
  });

  it("tells the entries of a history that this keyring does not know apart, and only those that it would add", () => {
    const of = (n: number, history: string): ErasureEntry => ({ ...version(n), history });
    const text = formatLog([version(1), of(2, "act_r1"), { ...of(3, "act_r2"), time: "2026-12-31T04:30:44.000Z" }, of(4, "act_r2")], k);
    expect(plan(text).unknown).toEqual([
      { history: "act_r1", entries: 1, first: VERSION.time },
      { history: "act_r2", entries: 2, first: VERSION.time },
    ]);
    expect(plan(text, [], new Set(["act_r1"])).unknown.map((u) => u.history)).toEqual(["act_r2"]);
    expect(plan(text, [version(1), of(2, "act_r1")], new Set(["act_r1", "act_r2"])).unknown).toEqual([]);
  });

  it("the deletes of a file whose numbers hold others go to the end, in their order, once, with every other field as it was", () => {
    const text = formatLog([version(1), lost(2), { ...version(3), history: "act_r1" }, version(4), version(5)], k);
    // The log has another entry under number 1, and names version 4 under number 2.
    const table = [other, { ...version(4), entry: 2 }];
    const p = plan(text, table);
    expect(p.late).toEqual([{ ...version(1), entry: 3 }, { ...version(3), history: "act_r1", entry: 4 }, { ...version(5), entry: 5 }]);
    expect([p.add, p.lost, p.unknown]).toEqual([[], [], [{ history: "act_r1", entries: 1, first: VERSION.time }]]);
    expect(plan(text, [...table, ...p.late]).late, "once more there is nothing to add").toEqual([]);
    // One data key under two numbers in the file is added once, with its first entry (adversarial A6), and so is one that two files have.
    expect(plan(formatLog([version(1), { ...version(1), entry: 2, action_id: "act_again" }, version(3)], k), [other]).late).toEqual([{ ...version(1), entry: 2 }, { ...version(3), entry: 3 }]);
    expect(plan([text, text], table).late).toEqual(p.late);
    // Two entries that differ only in their history are not the same, but they are one delete.
    expect(plan(text, [version(1), lost(2), version(3)])).toMatchObject({ add: [], late: [{ ...version(4), entry: 4 }, { ...version(5), entry: 5 }] });
  });

  it("the erasure of a person is refused", () => {
    expect(() => plan(formatLog([VERSION, PERSON], k))).toThrow(ErasureLogRefused);
    expect(() => plan(formatLog([VERSION, PERSON], k), [other])).toThrow(/erasure of a person/);
  });

  it.each<[string, ErasureEntry[], ErasureEntry, string[], boolean]>([
    ["its own entry", [version(1)], version(2), [], true],
    ["a loss that was stated", [version(1)], { ...lost(2), history: "act_r1" }, ["act_r1"], true],
    ["a delete from after a restore that the file does not know", [version(1)], { ...version(2), history: "act_r1" }, ["act_r1"], false],
    ["one from after the restore that the file does know", [version(1), { ...version(3), history: "act_r1" }], { ...version(2), history: "act_r1" }, ["act_r1"], true],
    ["one from before it", [version(1), { ...version(3), history: "act_r2" }], { ...version(2), history: "act_r1" }, ["act_r1", "act_r2"], true],
    ["one from after a later restore", [version(1), { ...version(3), history: "act_r1" }], { ...version(2), history: "act_r2" }, ["act_r1", "act_r2"], false],
    ["one from a history that only the log has", [version(1), { ...version(3), history: "act_x" }], { ...version(2), history: "act_y" }, [], false],
    ["a log that lacks a right line of the file", [{ ...version(1), dek_id: "dk_x" }], version(2), [], false],
    ["a delete, and the file has no right line", [], version(2), [], false],
    ["a loss that was stated, and the file has no right line", [], lost(2), [], true],
  ])("a damaged line under number 2, and the log has there: %s", (_, right, there, known, explained) => {
    const file = [...right.map((entry) => ({ number: entry.entry, entry })), { number: 2, entry: null }].map((l) => ({ ...l, orgKeyVersion: 1, tag: "" }));
    const log = [version(1), there, ...right.filter((e) => e.entry === 3)];
    expect(unexplained(file, log, new Set(known))).toEqual(explained ? [] : [2]);
  });

  it("another delete explains no damaged line: one that the file has on a right line, or one that differs from what can still be read of the line", () => {
    const damaged = (l: string) => readLog(fileOf([lines[0]!, l]), "or_test", keyOf);
    const log = [version(1), version(9, 2)];
    const two = lines[1] as string;
    expect(unexplained(damaged("{"), log, new Set())).toEqual([]);
    for (const l of [two.replace(/"tag":"./, '"tag":"x'), two.slice(0, two.indexOf(',"history"'))]) expect(unexplained(damaged(l), log, new Set()), l).toEqual([2]);
    // The same delete, with a damaged time.
    expect(unexplained(damaged(two.replace("2026-", "2o26-")), five, new Set())).toEqual([]);
    // Number 2 of the log is the delete that the file has as number 1.
    expect(unexplained(damaged("{"), [version(1), version(1, 2)], new Set())).toEqual([2]);
  });

  it("judges a large file without one right line in time", () => {
    const many = Array.from({ length: 20_000 }, (_, i) => version(i + 1));
    const file = readLog(formatLog(many, k), "or_test", () => null);
    const from = performance.now();
    expect(doubtsIn(file, [], [many, many], new Set()).damaged).toHaveLength(20_001);
    expect(performance.now() - from).toBeLessThan(5_000);
  });

  describe("the refusal", () => {
    const KEYS = { orgId: "or_test", orgKeyVersion: 1, erasureLogKey: key } as OwnerAuditKeys;
    let dir: string;
    let own: string;
    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "witan-plan-"));
      for (const d of ["own", "backups"]) mkdirSync(join(dir, d));
      own = join(dir, "own", ERASURE_LOG_FILE);
      return () => rmSync(dir, { recursive: true, force: true });
    });
    const inBackups = (name: string) => join(dir, "backups", name);
    const settle = (o: { given?: string[]; table?: ErasureEntry[]; known?: string[] } & Partial<Omit<ErasureArgs, "erasureLogs">>) =>
      planErasures(
        { erasureLogDir: join(dir, "own"), backupDir: join(dir, "backups") } as Config,
        KEYS,
        { erasureLog: async () => o.table ?? [], restoresKnown: async () => new Set(o.known), dataKeysHeld: async (ids) => new Set(ids) },
        { erasureLogs: o.given ?? [], lossStated: false, histories: [], left: [], late: null, ...o },
      );
    const refused = async (o: Parameters<typeof settle>[0]): Promise<string> => settle(o).then(() => "not refused", (e: Error) => e.message);

    it("names everything that is open at once, and the flags that it names are enough", async () => {
      // The keyring has another delete under number 1. One file has the first two deletes, and the other one all but the damaged third.
      writeFileSync(own, fileOf(lines.slice(0, 2)));
      writeFileSync(inBackups("found it.jsonl"), fileOf([...lines.slice(0, 2), "{", ...lines.slice(3)]));
      const m = await refused({ table: [other] });
      expect(m).toBe(`nothing was changed. Before this can go on:
- ${own} knows 2 deletes that are not used yet, up to number 2, the latest of ${VERSION.time}: add --erasure-log ${own}
- ${inBackups("found it.jsonl")} knows 4 deletes that are not used yet, up to number 5, the latest of ${VERSION.time}: add --erasure-log '${inBackups("found it.jsonl")}'
- ${inBackups("found it.jsonl")} has damaged lines (number 3). Notes deleted under them can be read. Look for a better copy and add it with --erasure-log. If there is none, add --erasure-log-lost: the other lines are still used, and the audit log records the loss
- 4 deletes of these files have a number that holds another delete in the log: a note was deleted here after the database was put back. At the end of the log this destroys the keys of these versions for good: iv_1, iv_2, iv_4, iv_5:
  - 4 from before the first restore of this keyring
  - ${own}: the copy goes up to number 2, and the latest delete in it is of ${VERSION.time}. Deletes made after that time and before the database was put back are not known here, and those notes can still be read. If you expect a later one, look for a newer copy
  - ${inBackups("found it.jsonl")}: the copy goes up to number 5, and the latest delete in it is of ${VERSION.time}. Deletes made after that time and before the database was put back are not known here, and those notes can still be read. If you expect a later one, look for a newer copy
  If that is what you want, add --late-copy 4
Run the same command again with what is to be added. Leave every file where it is`);
      const p = await settle({ table: [other], given: [own, inBackups("found it.jsonl")], lossStated: true, late: 4 });
      expect([p.add.map((e) => e.version_id), p.late, p.copyLost]).toEqual([["iv_1", "iv_2", "iv_4", "iv_5"], 4, true]);
      expect(await refused({ table: [other], given: [own, inBackups("found it.jsonl")], lossStated: true, late: 3 })).toContain("add --late-copy 4");
    });

    it("names both ways for a history that nobody decided on, for a file that was given and for one that was not", async () => {
      const text = formatLog([version(1), { ...version(2), history: "act_r1" }], k);
      const ways = (use: string) => `There are two ways to get this:
  - An older backup of this brain was put back before that time. Then these are real deletes: add ${use}--accept-history act_r1
  - It is the file of a test copy. Then these deletes must not be used, because that destroys the keys of notes for good: add --leave-history act_r1`;
      writeFileSync(inBackups("x.jsonl"), text);
      const use = `--erasure-log ${inBackups("x.jsonl")} `;
      for (const o of [{}, { histories: "any" as const }]) expect(await refused({ table: [version(1)], ...o })).toContain(ways(use));
      const given = { table: [version(1)], given: [inBackups("x.jsonl")] };
      expect(await refused(given)).toContain(ways(""));
      expect(await settle({ ...given, histories: ["act_r1"] })).toMatchObject({ add: [{ version_id: "iv_2" }], copyLost: false });
      expect((await settle({ ...given, histories: "any" })).unknown.map((u) => u.history)).toEqual(["act_r1"]);
      expect(await settle({ table: [version(1)], left: ["act_r1"] })).toMatchObject({ add: [], copyLost: true, leftIn: [inBackups("x.jsonl")] });
      expect(await refused({ ...given, known: ["act_r1"], left: ["act_r1"] })).toContain("this keyring went through that restore itself");
    });

    it("a number that only holds because a note was deleted here says where each delete is from, also in a load, which asks about no history (Kai K2)", async () => {
      writeFileSync(own, fileOf([lines[0]!]));
      writeFileSync(inBackups("test.jsonl"), formatLog([{ ...version(7), entry: 1, history: "act_test" }], k));
      const given = { given: [own, inBackups("test.jsonl")], histories: "any" as const };
      expect(await refused(given)).toContain(`iv_7:
  - 1 from after a restore that this keyring never went through, action ID act_test. The file of a test copy looks like this: then add --leave-history act_test and not the number
  - ${own}: the copy goes up to number 1`);
      expect(await settle({ ...given, left: ["act_test"] })).toMatchObject({ add: [{ version_id: "iv_1" }], late: null });
      writeFileSync(inBackups("test.jsonl"), formatLog([version(7, 1), { ...version(8), entry: 2, history: "act_r1" }], k));
      expect(await refused({ ...given, known: ["act_r1"] })).toContain("\n  - 1 from before the first restore of this keyring\n  - 1 from after its restore with action ID act_r1\n  - ");
    });

    it("an unknown end: a better copy does not settle it, and the refusal says so; the loss that the operator states is on record after that (adversarial N1)", async () => {
      writeFileSync(own, lines.slice(0, 2).join("\n"));
      writeFileSync(inBackups("whole.jsonl"), fileOf(lines));
      const given = [own, inBackups("whole.jsonl")];
      const open = `${own} has no end that can be read after number 2, so nobody can tell which deletes came after that`;
      const unseen = ". Notes deleted under them can be read. Look for a better copy and add it with --erasure-log. Another copy gives back the deletes that it has, but it cannot show whether this file had more. If there is none, add";
      expect(await refused({ given: [inBackups("whole.jsonl")] })).toContain(`${open}${unseen} --erasure-log-lost: `);
      expect(await refused({ given })).toContain(`${open}${unseen} --erasure-log-lost: `);
      expect(await settle({ given, lossStated: true })).toMatchObject({ add: five, lost: [], copyLost: true });
      rmSync(inBackups("whole.jsonl"));
      // Alone, number 3 gets the loss. The same file asks again after that, because a later file cut off at the same place looks the same.
      const p = await settle({ given: [own], lossStated: true });
      expect([p.add, p.lost]).toEqual([five.slice(0, 2), [3]]);
      const table = [...five.slice(0, 2), lost(3)];
      expect(await refused({ table, given: [own] })).toContain(`${open}${unseen} --erasure-log-lost: `);
      expect(await settle({ table, given: [own], lossStated: true })).toMatchObject({ add: [], lost: [], copyLost: true });
    });

    it("shows the number that a late copy states as lost, before any change and in the run (Cass F1)", async () => {
      writeFileSync(own, formatLog([version(1), lost(2)], k));
      const args = { table: [version(9, 1), version(8, 2)], given: [own], histories: ["act_test3"] };
      const note = `${own} says that number 2 of it was lost in an earlier restore. Notes deleted under them can be read. The audit log records the copy as lost`;
      expect(await refused(args)).toContain(`\nNote: ${note}\nRun the same`);
      expect(await settle({ ...args, late: 1 })).toMatchObject({ late: 1, copyLost: true, says: expect.arrayContaining([note]) as string[] });
    });

    describe("when a number that a copy states as lost is a loss for the record (Cass, Round 10)", () => {
      const from = (e: ErasureEntry, history: string): ErasureEntry => ({ ...e, history });
      const stated = (n: number): ErasureEntry => ({ ...lost(n), action_id: "act_r1", history: "act_r1" });
      const copy = [stated(1), version(2)];
      const whole = [version(1), version(2)];
      const [third, fourth] = [from(version(8, 1), "act_r2"), from(version(9, 2), "act_r2")];
      it.each<[string, boolean, { table?: ErasureEntry[]; known?: string[]; files: ErasureEntry[][]; late?: number }]>([
        ["an old backup and a newer copy", true, { files: [copy] }],
        ["the log has another delete there, from after a later restore", true, { table: [third], known: ["act_r2"], files: [[stated(1)]] }],
        ["the same, and the keyring knows the earlier restore", true, { table: [third], known: ["act_r1", "act_r2"], files: [[stated(1)]] }],
        ["the same, with a right line that the log has too", true, { table: [third, version(2)], known: ["act_r2"], files: [copy] }],
        ["the log has the real delete", false, { table: whole, files: [copy] }],
        ["the log has the real delete, and the copy has no other line", false, { table: [version(1)], known: ["act_r1"], files: [[stated(1)]] }],
        ["a whole copy beside it", false, { files: [copy, whole] }],
        ["a late copy with a whole copy beside it", false, { table: [third, fourth], known: ["act_r2"], files: [copy, whole], late: 2 }],
        ["a late copy alone", true, { table: [third, fourth], known: ["act_r2"], files: [copy], late: 1 }],
        ["the log has this very loss", false, { table: copy, known: ["act_r1"], files: [copy] }],
        ["two losses, one of them found again", true, { files: [[stated(1), stated(2), version(3)], [version(1)]] }],
        ["only lines from after a restore that the keyring does not know: the safe side", true, { files: [[stated(1), from(version(2), "act_r1")], [version(1)]] }],
      ])("%s: %s", async (_, loss, { table, known, files, late }) => {
        const given = files.map((es, i) => {
          writeFileSync(join(dir, `f${String(i)}.jsonl`), formatLog(es, k));
          return join(dir, `f${String(i)}.jsonl`);
        });
        const plan = await settle({ table: table ?? [], known: known ?? [], given, histories: "any", ...(late === undefined ? {} : { late }) });
        expect([plan.copyLost, plan.says.some((m) => m.includes("was lost in an earlier restore"))]).toEqual([loss, loss]);
      });

      it.each(["the server's folder", "the backup folder"])("also in a file in %s that nobody gave: it can be the only one that still says so, and it refuses nothing (Kai K4)", async (place) => {
        // The keyring has the delete of that copy, and not its loss.
        const args = { table: [third, fourth], known: ["act_r2"] };
        expect((await settle(args)).copyLost).toBe(false);
        const path = place === "the backup folder" ? inBackups("found.jsonl") : own;
        writeFileSync(path, formatLog([stated(1), { ...third, entry: 2 }], k));
        expect(await settle(args)).toMatchObject({ add: [], lost: [], copyLost: true, says: expect.arrayContaining([expect.stringContaining(`${path} says that number 1 of it was lost in an earlier restore`)]) as string[] });
      });

      it("judges 20,000 of them in time", async () => {
        writeFileSync(own, formatLog(Array.from({ length: 20_000 }, (_, i) => stated(i + 1)), k));
        const start = performance.now();
        expect((await settle({ table: [third], known: ["act_r2"], given: [own], histories: "any" })).copyLost).toBe(true);
        expect(performance.now() - start).toBeLessThan(5_000);
      });
    });

    it("an action ID that no file has is refused with everything else that is open (Cass E4)", async () => {
      writeFileSync(own, fileOf(lines));
      const m = await refused({ left: ["act_typo"] });
      expect(m).toContain("- --leave-history act_typo: no file has entries from after that restore. Correct the action ID, or leave this option out");
      expect(m).toContain(`add --erasure-log ${own}`);
    });

    it("a line that is not there is looked for in every file, also when the lines after it are left out (Cass E3)", async () => {
      writeFileSync(inBackups("cut.jsonl"), fileOf([lines[0]!, lines[2]!]));
      expect((await settle({ table: [version(1), { ...version(9, 2), history: "act_r1" }, version(3)], known: ["act_r1"] })).says).toContain(`ATTENTION: ${inBackups("cut.jsonl")} has no line for number 2. Nothing shows what was deleted there. Those notes can be read, unless you stated this loss before`);
      writeFileSync(inBackups("cut.jsonl"), fileOf([lines[0]!]) + formatLog([{ ...version(3), history: "act_test" }], k));
      expect(await refused({ given: [inBackups("cut.jsonl")], left: ["act_test"] })).toContain("has no line for number 2. Notes deleted");
    });

    it("says what a line is taken for that nobody can read (Cass E2)", async () => {
      writeFileSync(own, fileOf([lines[0]!, "{", lines[3]!]));
      expect((await settle({ table: [version(1), version(2), lost(3), version(4)], given: [own] })).says).toEqual(expect.arrayContaining([
        `${own} has damaged lines for number 2. Nobody can read what was there. It is taken for what the log has: 2 deleted ${VERSION.time}`,
        `${own} has no line for number 3. Nobody can read what was there. It is taken for what the log has: 3 lost, as stated ${lost(3).time}`,
      ]));
    });

    it.skipIf(process.getuid?.() === 0)("a file that cannot be read stops the command, because it can be the only one that knows a delete", async () => {
      writeFileSync(inBackups("found.jsonl"), fileOf(lines.slice(0, 2)), { mode: 0 });
      expect(await refused({ table: [version(1)] })).toContain(`${inBackups("found.jsonl")} cannot be read (EACCES)`);
    });

    it("says which folder is not there, and refuses a link that leads nowhere (adversarial D5)", async () => {
      rmSync(join(dir, "backups"), { recursive: true });
      expect((await settle({})).says[0]).toBe(`the folder ${join(dir, "backups")} is not there, so no erasure log in it was read. With Docker Compose, run this command in the service backup`);
      mkdirSync(join(dir, "backups"));
      symlinkSync(join(dir, "nowhere"), inBackups("link.jsonl"));
      expect(await refused({})).toContain(`${inBackups("link.jsonl")} cannot be read (a link that leads nowhere)`);
    });

    it.each<[string, string, string[], string | null, ErasureEntry[]?]>([
      ["a damaged line that nothing explains", fileOf([lines[0]!, "{"]), ["act_r1"], "has damaged lines (number 2)"],
      ["the same before any restore", fileOf([lines[0]!, "{"]), [], "has damaged lines (number 2)"],
      ["a missing line", fileOf([lines[0]!, lines[2]!]), ["act_r1"], "has no line for number 2"],
      ["no right line, after a restore", "{", ["act_r1"], "has no line that this brain can read: it is damaged, or of another brain"],
      ["no right line in a brain without a restore: of a brain that was here before", "{", [], null],
      ["two equal copies in one", fileOf([lines[0]!]) + fileOf([lines[0]!]), ["act_r1"], null],
      ["a damaged line that the log explains", fileOf([lines[0]!, lines[1]!.replace(/"tag":"./, '"tag":"x')]), ["act_r1"], null, five],
      ["a file of 0 bytes, after a restore", "", ["act_r1"], "has no line that this brain can read: it is damaged, or of another brain"],
      ["an unknown end, also when the log has more", lines.slice(0, 2).join("\n"), ["act_r1"], "has no end that can be read after number 2, so nobody can tell which deletes came after that", five],
    ])("without a restore, a damaged file in a folder: %s (adversarial D1)", async (_, text, known, says, log = [version(1), version(4)]) => {
      writeFileSync(inBackups("x.jsonl"), text);
      const found = await damagedFiles({ erasureLogDir: undefined, backupDir: join(dir, "backups") }, KEYS, { erasureLog: async () => log, restoresKnown: async () => new Set(known) });
      expect(found.map((f) => f.says)).toEqual(says === null ? [] : [expect.stringContaining(`ATTENTION: ${inBackups("x.jsonl")} ${says}. Nothing shows`)]);
    });

    it("a damaged line: asked for in the server's own file and in one that is given, and only named in another; a loss that only another file states explains nothing", async () => {
      const damaged = fileOf([lines[0]!, "{"]);
      writeFileSync(own, damaged);
      const only = `${own} has damaged lines (number 2). Notes deleted under them can be read. Look for a better copy and add it with --erasure-log. If there is none, add`;
      expect(await refused({ table: [version(1)] })).toContain(`${only} --erasure-log ${own} --erasure-log-lost: `);
      writeFileSync(inBackups("lost.jsonl"), formatLog([version(1), lost(2)], k));
      expect(await refused({ table: [version(1)] }), "the loss is not on record here").toContain(only);
      expect(await settle({ table: [version(1)], given: [inBackups("lost.jsonl")], histories: ["act_test3"] })).toMatchObject({ add: [lost(2)], copyLost: true });
      rmSync(inBackups("lost.jsonl"));
      // A delete from after a later restore has the number now.
      expect(await refused({ table: [version(1), { ...version(9), entry: 2, history: "act_r1" }], known: ["act_r1"] })).toContain(only);
      writeFileSync(own, fileOf([]));
      writeFileSync(inBackups("damaged.jsonl"), damaged);
      expect((await settle({ table: [version(1)] })).says).toContain(`ATTENTION: ${inBackups("damaged.jsonl")} has damaged lines (number 2). Nothing shows what was deleted there. Those notes can be read, unless you stated this loss before`);
      // The same file, whole.
      writeFileSync(inBackups("whole.jsonl"), fileOf(lines.slice(0, 2)));
      expect((await settle({ table: [version(1)], given: [inBackups("whole.jsonl")] })).says.join()).not.toContain("ATTENTION");
      rmSync(inBackups("whole.jsonl"));
      // No line of it can be read, one is there twice, and one is from after an org key rotation.
      for (const [text, says] of [
        ["{", "has no line that this brain can read: it is damaged, or of another brain"],
        [fileOf(lines.slice(0, 2)) + formatLog([version(9, 2)], k), "has damaged lines (number 2, a number that is there twice)"],
        [fileOf([lines[0]!]) + formatLog([version(2)], { key: erasureLogKey(orgKey, "or_test", 2), orgId: "or_test", orgKeyVersion: 2 }), "has damaged lines (number 2), and has no end that can be read after number 1, so nobody can tell which deletes came after that. They can also be from after an org key rotation: then use a newer keyring backup"],
      ] as const) {
        writeFileSync(own, text);
        expect(await refused({ table: [version(1)], given: [own] })).toContain(`${own} ${says}. Notes deleted`);
      }
    });
  });
});

describe("the file that the server keeps (REQ-CRYPT-132 item 3)", () => {
  let k: Keyed;
  let sql: pg.Client;
  let app: KeyringStore;
  let dir: string;
  let logs: string[];
  const file = () => join(dir, ERASURE_LOG_FILE);
  const text = () => readFileSync(file(), "utf8");
  const entriesIn = (t = text()) => parseLog(t).map((l) => l.entry && { n: l.entry.entry, kind: l.entry.kind, version: l.entry.version_id });
  const alerts = async () => (await settleAllAlerts(), (await k.db.pool.query("select kind, subject_type, subject, operator_ref from integrity_alerts order by kind")).rows);
  const only = (kind: string) => [{ kind, subject_type: "none", subject: null, operator_ref: null }];
  const erase = (n: number) => app.eraseDataKey({ versionId: `iv_${String(n)}`, dekId: `dk_${String(n)}`, scopeId: "sc_x", at: k.clock.now(), actionId: `act_${String(n)}` });
  /** A server's writer, as after a start. */
  const start = (over: Partial<ErasureCopyDeps> = {}) =>
    new ErasureCopy({ dir, ring: app, keys: k.keys, alerts: { pool: k.db.app, clock: k.clock }, log: (m) => logs.push(m), ...over });

  beforeAll(async () => {
    k = await startKeyed();
    sql = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
    await sql.connect();
    app = createKeyringStore(runtimeConfig(k.db.cfg));
  });
  afterAll(async () => {
    await app?.close();
    await sql?.end();
    await k?.stop();
  });
  beforeEach(async () => {
    await k.keys.tick();
    await sql.query("truncate erasure_log");
    await settleAllAlerts();
    await k.db.pool.query("delete from integrity_alerts");
    logs = [];
    app.onErased = undefined;
    dir = mkdtempSync(join(tmpdir(), "witan-erasure-log-"));
    return () => rmSync(dir, { recursive: true, force: true });
  });

  it("an entry holds the scope that a shared version was in, never that of a private one, and refuses another (REQ-CRYPT-132 item 1)", async () => {
    const at = k.clock.now();
    const wrap = (n: number, kind: "person" | "shared", scope: string) =>
      sql.query(
        "insert into item_data_keys (dek_id, wrap_kind, wrapped, key_ref, aad_layout, scope_id, writer_handle, status_class) values ($1, $2, '\\x00', 1, 2, $3, $4, $5)",
        [`dk_${String(n)}`, kind, scope, kind === "person" ? "pn_x" : null, kind === "person" ? "private" : null],
      );
    await wrap(1, "shared", "sc_fin");
    await wrap(2, "person", "sc_private");
    const call = (n: number, scopeId: string, goneFrom?: string) => app.eraseDataKey({ versionId: `iv_${String(n)}`, dekId: `dk_${String(n)}`, scopeId, at, actionId: "act_x", ...(goneFrom === undefined ? {} : { goneFrom }) });
    expect(await call(1, "sc_fin")).toBe(false); // a shared key whose scope is left out
    expect(await call(1, "sc_fin", "sc_hr")).toBe(false);
    expect(await call(2, "sc_private", "sc_private")).toBe(false); // the ID of a private scope would stay in the log for good
    expect(await app.erasureLogNow()).toEqual([]);
    expect(await call(1, "sc_fin", "sc_fin")).toBe(true);
    expect(await call(2, "sc_private")).toBe(true);
    expect((await app.erasureLogNow()).map((e) => e.scope)).toEqual(["sc_fin", ""]);
    await start().run();
    expect(parseLog(text()).map((l) => [tagIsRight(l, k.keys.currentOrgId, () => k.keys.erasureLogKey()), l.entry?.scope])).toEqual([[true, "sc_fin"], [true, ""]]);
  });

  it("is there from the start, holds each delete with a right tag, and only its owner can read it", async () => {
    const copy = start();
    await copy.run();
    const mine = { key: k.keys.erasureLogKey(), orgId: k.keys.currentOrgId, orgKeyVersion: k.keys.orgKeyVersion };
    expect(text()).toBe(formatLog([], mine));
    app.onErased = () => void copy.run();
    await erase(1);
    await erase(2);
    await copy.idle();
    expect(entriesIn()).toEqual([{ n: 1, kind: "version", version: "iv_1" }, { n: 2, kind: "version", version: "iv_2" }]);
    expect(parseLog(text()).every((l) => tagIsRight(l, k.keys.currentOrgId, () => k.keys.erasureLogKey()))).toBe(true);
    expect(statSync(file()).mode & 0o777).toBe(0o600);
    expect(readdirSync(dir)).toEqual([ERASURE_LOG_FILE]);
    // Nothing new: the file is not written again.
    const { ino } = statSync(file());
    await copy.run();
    expect(statSync(file()).ino).toBe(ino);
    expect([await alerts(), logs]).toEqual([[], []]);
  });

  it("a delete during a run is in the file after one more run, also with two servers", async () => {
    let held: (() => void) | undefined;
    const copy = start({ beforeRename: () => (held ? undefined : new Promise<void>((ok) => (held = ok))) });
    await erase(1);
    const first = copy.run();
    await vi.waitFor(() => expect(held).toBeDefined());
    await erase(2);
    const second = copy.run();
    const other = start().run();
    held?.();
    await Promise.all([first, second, other]);
    expect(entriesIn().map((e) => e?.n)).toEqual([1, 2]);
  });

  it("a stop before the new file has its name leaves the old one whole, and the next start finishes", async () => {
    await erase(1);
    await start().run();
    const before = text();
    await erase(2);
    await start({ beforeRename: () => Promise.reject(new Error("stopped")) }).run();
    expect(text()).toBe(before);
    await start().run();
    expect(entriesIn().map((e) => e?.n)).toEqual([1, 2]);
    expect(readdirSync(dir)).toEqual([ERASURE_LOG_FILE]);
  });

  it("a folder that cannot be written holds no delete up; an admin is told after an hour, also across a restart, and it is made good later", async () => {
    await start().run();
    rmSync(dir, { recursive: true });
    const copy = start();
    app.onErased = () => void copy.run();
    expect(await erase(1)).toBe(true);
    await copy.idle();
    expect(logs).toEqual(["erasure log: the copy could not be written; will retry: ENOENT"]);
    k.clock.advanceMinutes(59);
    await k.keys.refresh();
    await start().run();
    expect(await alerts()).toEqual([]);
    k.clock.advanceMinutes(2);
    await start().run();
    expect(await alerts()).toEqual(only("erasure_log_behind"));
    await k.db.pool.query("delete from integrity_alerts");
    mkdirSync(dir);
    await start().run();
    expect(entriesIn()).toHaveLength(1);
    expect(await alerts()).toEqual([]);
  });

  it("without a folder in the configuration it says so at each start, and tells an admin once there is an entry", async () => {
    await start({ dir: undefined }).run();
    expect(logs.join()).toContain("WITAN_ERASURE_LOG_DIR is not set");
    expect(await alerts()).toEqual([]);
    await erase(1);
    await start({ dir: undefined }).run();
    expect(logs).toHaveLength(2);
    expect(await alerts()).toEqual(only("erasure_log_behind"));
  });

  it("a file that knows a delete the keyring does not is left as it is, with one alert: the keyring is the older one", async () => {
    for (const n of [1, 2]) await erase(n);
    await start().run();
    const before = text();
    await sql.query("create temporary table as_deleted as select * from erasure_log");
    const changes = [
      "delete from erasure_log where entry = 2",
      "update erasure_log set dek_id = 'dk_x' where entry = 2",
      // A restore lost the entry, and the file has it after all.
      "update erasure_log set kind = 'lost', version_id = null, dek_id = null where entry = 2",
    ];
    for (const change of changes) {
      await sql.query("truncate erasure_log");
      await sql.query("insert into erasure_log select * from as_deleted");
      await sql.query(change);
      k.clock.advanceMinutes(120);
      await k.keys.refresh();
      await start().run();
      expect(text(), change).toBe(before);
      expect(await alerts(), change).toEqual(only("erasure_log_ahead"));
      await k.db.pool.query("delete from integrity_alerts");
    }
  });

  it("the database itself gives each entry the newest restore of the keyring; a file from before the field is written again", async () => {
    await erase(1);
    await sql.query("insert into keyring_restores (number, action_id, at) values (1, 'act_r1', now()), (2, 'act_r2', now())");
    try {
      await erase(2);
      await start().run();
      expect(parseLog(text()).map((l) => l.entry?.history)).toEqual(["", "act_r2"]);
      const whole = text();
      writeFileSync(file(), whole.replace(/"history":"[^"]*",/g, ""));
      await start().run();
      expect(text()).toBe(whole);
      const role = new pg.Client({ connectionString: runtimeConfig(k.db.cfg).keyringDatabaseUrl });
      await role.connect();
      await expect(role.query("insert into keyring_restores (number, action_id, at) values (3, 'act_r3', now())")).rejects.toThrow(/permission denied/);
      await role.end();
    } finally {
      await sql.query("delete from keyring_restores");
    }
  });

  it("a real entry takes the place of `lost` in the file, without an alert whatever its time", async () => {
    await erase(1);
    await sql.query("insert into erasure_log (entry, kind, at, action_id) values (2, 'lost', $1, 'act_r')", [k.clock.now()]);
    await start().run();
    expect(entriesIn().map((e) => e?.kind)).toEqual(["version", "lost"]);
    await sql.query("update erasure_log set kind = 'version', version_id = 'iv_2', dek_id = 'dk_2', at = '2020-01-01T00:00:00Z' where entry = 2");
    await start().run();
    expect(entriesIn().map((e) => e?.kind)).toEqual(["version", "version"]);
    expect(await alerts()).toEqual([]);
  });

  it("a file with a damaged line is set aside and written again; an admin is told when the keyring has no entry for it", async () => {
    for (const n of [1, 2]) await erase(n);
    await start().run();
    const whole = text();
    const others = () => readdirSync(dir).filter((f) => f !== ERASURE_LOG_FILE);
    const older = formatLog((await app.erasureLogNow()).slice(0, 1), { key: k.keys.erasureLogKey(), orgId: k.keys.currentOrgId, orgKeyVersion: k.keys.orgKeyVersion });
    for (const [damaged, kept] of [[whole.replace("iv_2", "iv_3"), 1], [whole.replace(/"}\n(?={"end")/, "\n"), 1], [older, 0]] as const) {
      writeFileSync(file(), damaged);
      await start().run();
      expect(text()).toBe(whole);
      expect(others().map((f) => readFileSync(join(dir, f), "utf8"))).toEqual(kept === 1 ? [damaged] : []);
      for (const f of others()) rmSync(join(dir, f));
    }
    expect(await alerts()).toEqual([]);
    // Nobody can tell what was in a file whose end is not known.
    for (const damaged of [whole.slice(0, -40), `${whole.split("\n")[0] as string}\n`, ""]) {
      writeFileSync(file(), damaged);
      await start().run();
      expect([text(), others().map((f) => readFileSync(join(dir, f), "utf8"))]).toEqual([whole, [damaged]]);
      expect(await alerts()).toEqual(only("erasure_log_replaced"));
      await k.db.pool.query("delete from integrity_alerts");
      for (const f of others()) rmSync(join(dir, f));
    }
    // The file is kept under another name, and the whole log is written.
    for (let n = 1; n <= 2; n++) {
      writeFileSync(file(), `${whole}{"entry":3`);
      await start().run();
      expect(text()).toBe(whole);
      expect(await alerts()).toEqual(only("erasure_log_replaced"));
      await k.db.pool.query("delete from integrity_alerts");
      const aside = others();
      expect(aside, "each one keeps a name of its own").toHaveLength(n);
      for (const f of aside) expect(readFileSync(join(dir, f), "utf8")).toBe(`${whole}{"entry":3`);
    }
    expect(logs[0]).toMatch(/^erasure log: the file has damaged lines or no right end, lines of another brain, or the same deletes under other numbers\. It is now called witan-erasure-log-replaced-/);
    // An older keyring is put back, and the line of the newer delete is the damaged one. The alert is there even when the server stops before the rename.
    await sql.query("delete from erasure_log where entry = 2");
    const damaged = whole.replace("iv_2", "iv_3");
    writeFileSync(file(), damaged);
    await start({ beforeRename: () => Promise.reject(new Error("stopped")) }).run();
    expect(text()).toBe(damaged);
    expect(await alerts()).toEqual(only("erasure_log_replaced"));
    await start().run();
    expect(entriesIn().map((e) => e?.n)).toEqual([1]);
    expect(await alerts()).toEqual(only("erasure_log_replaced"));
  });

  it("the file of another brain does not block a new one in the same folder: it is set aside, the deletes are written, and an admin is told unless the log is empty (Remy R1)", async () => {
    const other = { key: createSecretKey(Buffer.alloc(32, 7)), orgId: "or_other", orgKeyVersion: 1 };
    const foreign = formatLog([1, 2, 3].map((n) => ({ entry: n, kind: "version", version_id: `iv_${String(n)}`, dek_id: `dk_${String(n)}`, person: "", time: "2026-12-31T04:30:43.123Z", admin: "", counts: "", action_id: "act_x", history: "", scope: "" })), other);
    for (const before of [0, 1]) {
      // Also when this brain has as many deletes already.
      writeFileSync(file(), foreign.split("\n").slice(0, before === 0 ? 3 : 1).join("\n"));
      const copy = start();
      await copy.run();
      expect(text().split("\n").length - 2).toBe(before);
      expect(await alerts()).toEqual(before === 0 ? [] : only("erasure_log_replaced"));
      if (before === 0) await erase(1);
      await copy.run();
      expect(entriesIn().map((e) => e?.version)).toEqual(["iv_1"]);
      expect(readdirSync(dir).filter((f) => f.startsWith("witan-erasure-log-replaced-"))).toHaveLength(before + 1);
    }
    // The other brain runs too, on the same folder: each run of either one tells its admins.
    const neighbour = { setupPending: () => false, currentOrgId: other.orgId, orgKeyVersion: 1, erasureLogKey: () => other.key };
    for (const keys of [neighbour, k.keys]) {
      await k.db.pool.query("delete from integrity_alerts");
      await start({ keys }).run();
      expect(await alerts()).toEqual(only("erasure_log_replaced"));
    }
  });

  it("a set-aside that hung and goes on later does not take away the file that another server has repaired meanwhile", async () => {
    await erase(1);
    await start().run();
    const whole = text();
    writeFileSync(file(), `${whole}{"entry":2`);
    let release: (() => void) | undefined;
    await start({ limitMs: 100, beforeRename: () => new Promise<void>((ok) => (release = ok)) }).run();
    await start().run();
    const names = readdirSync(dir).sort();
    expect([text(), names.length]).toEqual([whole, 2]);
    release?.();
    await new Promise((ok) => setTimeout(ok, 100));
    expect([text(), readdirSync(dir).sort()]).toEqual([whole, names]);
  });

  it("a folder that hangs holds nothing up: the run ends, the lock is free, no second run waits for it, and an admin is told after an hour", async () => {
    await start().run();
    let release: (() => void) | undefined;
    let tries = 0;
    const copy = start({ limitMs: 100, beforeRename: () => (tries++, new Promise<void>((ok) => (release = ok))) });
    expect(await erase(1)).toBe(true);
    await copy.run();
    await copy.run();
    expect([tries, logs]).toEqual([1, Array(2).fill("erasure log: the copy could not be written; will retry: ETIMEDOUT")]);
    k.clock.advanceMinutes(61);
    await k.keys.refresh();
    await copy.run();
    expect(await alerts()).toEqual(only("erasure_log_behind"));
    // What hung goes on much later: it must not put its older state in place.
    await start().run();
    const whole = text();
    release?.();
    await new Promise((ok) => setTimeout(ok, 100));
    expect(text()).toBe(whole);
  });

  it("when another server holds the lock for too long, the hour is still judged from the log and the file", async () => {
    const busy = { withErasureLog: () => Promise.reject(Object.assign(new Error("x"), { code: "57014" })), erasureLogNow: () => app.erasureLogNow() };
    await erase(1);
    await start({ ring: busy }).run();
    expect(await alerts()).toEqual([]);
    k.clock.advanceMinutes(61);
    await k.keys.refresh();
    await start({ ring: busy }).run();
    expect(await alerts()).toEqual(only("erasure_log_behind"));
    await k.db.pool.query("delete from integrity_alerts");
    await start().run();
    await start({ ring: busy }).run();
    expect(await alerts(), "the file is up to date").toEqual([]);
  });

  it("a file far larger than the log, or something that is no file, is not read; it is left, and an admin is told after an hour", async () => {
    await erase(1);
    k.clock.advanceMinutes(61);
    await k.keys.refresh();
    writeFileSync(file(), "");
    truncateSync(file(), 40 * 1024 * 1024);
    await start().run();
    expect(logs).toEqual([expect.stringContaining("will retry: EFBIG")]);
    expect(statSync(file()).size).toBe(40 * 1024 * 1024);
    rmSync(file());
    execFileSync("mkfifo", [file()]);
    await start().run();
    expect(logs[1]).toContain("will retry: EINVAL");
    expect(await alerts()).toEqual(only("erasure_log_behind"));
  });

  it("the server's role reads the log and changes it only through the function; the log holds nothing finer than the file and no field that does not belong to the kind", async () => {
    await erase(1);
    const role = new pg.Client({ connectionString: runtimeConfig(k.db.cfg).keyringDatabaseUrl });
    await role.connect();
    try {
      expect((await role.query("select 1 from erasure_log")).rowCount).toBe(1);
      for (const q of ["delete from erasure_log", "update erasure_log set entry = 2", "insert into erasure_log (entry, kind, at, action_id) values (2, 'lost', now(), 'x')"]) await expect(role.query(q), q).rejects.toThrow(/permission denied/);
    } finally {
      await role.end();
    }
    const add = (kind: string, cols: string, vals: string) => sql.query(`insert into erasure_log (entry, kind, at, action_id${cols}) values (9, '${kind}', '2026-12-31T04:30:43.123456Z', 'x'${vals})`);
    await expect(add("lost", ", version_id", ", 'iv_x'")).rejects.toThrow(/erasure_log_kind_fields/);
    await expect(add("version", "", "")).rejects.toThrow(/erasure_log_kind_fields/);
    await add("person", ", person, admin, counts", ", 'pn_x', 'pn_a', 'private=1'");
    expect((await sql.query("select at from erasure_log where entry = 9")).rows).toEqual([{ at: new Date("2026-12-31T04:30:43.123Z") }]);
    await start().run();
    expect(entriesIn().map((e) => e?.kind)).toEqual(["version", "person"]);
  });
});
