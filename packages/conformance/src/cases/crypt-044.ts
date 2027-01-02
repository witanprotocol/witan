// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-044, a restore does not forget a delete made after the backup (spec/security/crypto/conformance-cases.md; REQ-CRYPT-054, 062, 132). Runs on D8, the only
// deployment whose item store and keyring the harness puts back on their own. Written from the spec text. B and K are dumps of the two databases, and the restore is
// `witan restore` on them, the documented procedure for a dump that the operator loads. Personal-data erasure is not built, so alice's second private note stands for the
// erasure of bob, as the case says for such a release: it is PA2 in (a) to (d) and PB2 in the other runs. Every run starts from B and K again.
import { beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, type AuditRecordOut, type CommandResult, type ServerAdapter } from "../adapter.js";
import { FIXTURE_DIRECTORY } from "../fixture.js";
import { itemIdOf, randomId } from "./leak.js";
import { notBuilt } from "./support.js";
import { expectNxEq, resultIds, type ToolResult, type World } from "./world.js";

const LOG = "/conf-erasure/log";
const BACKUPS = "/conf-erasure/backups";
/** Outside both folders of the server: what the operator keeps elsewhere. */
const KEPT = "/conf-erasure/kept";
const NAME = "witan-erasure-log.jsonl";
const OWN = `${LOG}/${NAME}`;
const IN_BACKUPS = `${BACKUPS}/${NAME}`;
const GIVEN = `${KEPT}/given.jsonl`;
const LOST = "--erasure-log-lost";

interface Note {
  id: string;
  marker: string;
  dek: string;
}
interface Entry {
  entry: number;
  time: string;
  history: string;
}

export function crypt044Cases(a: ServerAdapter, w: World): void {
  const sh = async (script: string, input?: string): Promise<string> => {
    const r = await a.runLogged(["sh", "-c", script], input === undefined ? {} : { input });
    expect(r.exitCode, `${script}: ${r.output}`).toBe(0);
    return r.output;
  };
  const write = async (path: string, text: string): Promise<void> => void (await sh(`cat > ${path}`, text));
  const read = (path: string): Promise<string> => sh(`cat ${path}`);
  /** The entries of a copy, without its last line, which says where the copy ends. */
  const entries = (text: string): Entry[] => text.split("\n").flatMap((l) => (l.startsWith('{"entry"') ? [JSON.parse(l) as Entry] : []));
  const lineEnd = (text: string, line: number): number => text.split("\n").slice(0, line).join("\n").length + 1;
  /** One byte of the line changed, inside the value of its time. */
  const damaged = (text: string, line: number): string => {
    const at = text.indexOf('"time":"', line === 1 ? 0 : lineEnd(text, line - 1)) + 10;
    return `${text.slice(0, at)}${text[at] === "1" ? "2" : "1"}${text.slice(at + 1)}`;
  };

  const as = async (user: string, tool: string, args: Record<string, unknown>): Promise<ToolResult> => w.callWith((await a.signIn(user, DEFAULT_CLIENT)).access_token, tool, args);
  const note = async (marker: string): Promise<Note> => {
    const r = await as("alice", "brain_remember", { title: `Note ${marker}`, content: `Body ${marker}.` });
    expect(r.isError, r.text.slice(0, 300)).toBe(false);
    const id = itemIdOf(r);
    const dek = (await a.sql("item", `select dek_id from item_versions where id = '${String((await a.inspect(id)).fields["version_id"] ?? id)}'`)).trim();
    expect(dek, "the note has a data key").not.toBe("");
    return { id, marker, dek };
  };
  /** Deletes the note and waits until the server's own copy has that many entries. */
  const erase = async (n: Note, count: number): Promise<string> => {
    const r = await as("alice", "brain_delete", { item_id: n.id });
    expect((r.structured as { outcome?: string } | undefined)?.outcome, r.text.slice(0, 300)).toBe("erased");
    for (let i = 0; i < 20; i++) {
      const text = await sh(`cat ${OWN} 2>/dev/null || true`);
      if (entries(text).length === count) return text;
      await new Promise((done) => setTimeout(done, 500));
    }
    throw new Error(`the server's own copy never had ${String(count)} entries`);
  };
  const wraps = async (n: Note): Promise<string> => (await a.sql("keyring", `select count(*) from item_data_keys where dek_id = '${n.dek}'`)).trim();
  const expectGone = async (n: Note): Promise<void> => {
    for (const user of ["alice", "bob", "dave"]) expectNxEq(await as(user, "brain_get", { item_id: n.id }), await as(user, "brain_get", { item_id: randomId() }), `${n.marker} for ${user}, NX-EQ`);
    // The index is built again after the start. Until a search finds a note that is still there, an empty answer says nothing.
    for (let i = 0; !resultIds(await as("alice", "brain_search", { query: kept.marker, limit: 50 })).includes(kept.id); i++) {
      expect(i, "control: a search finds the note that is kept").toBeLessThan(30);
      await new Promise((done) => setTimeout(done, 1000));
    }
    const found = await as("alice", "brain_search", { query: n.marker, limit: 50 });
    expect(found.isError, found.text.slice(0, 300)).toBe(false);
    expect(resultIds(found), `${n.marker} is not found`).not.toContain(n.id);
    expect(found.text, `${n.marker} is not found`).not.toContain(`Body ${n.marker}`);
    expect(await wraps(n), `the keyring holds no wrap of the data key of ${n.marker}`).toBe("0");
  };
  const expectRead = async (n: Note): Promise<void> => expect((await as("alice", "brain_get", { item_id: n.id })).text, `alice reads ${n.marker}`).toContain(`Body ${n.marker}`);

  const start = async (): Promise<void> => {
    const r = await a.startLogged();
    expect(r.listening, r.output.slice(-1500)).toBe(true);
  };
  const folders = (): Promise<string> => sh(`rm -f ${LOG}/* ${BACKUPS}/* ${KEPT}/*`);
  /** Loads the two stores and empties the folders. The server is stopped, and no restore was run yet. */
  const load = async (items = "crypt044-b", keyring = "crypt044-b"): Promise<void> => {
    await a.stopServer();
    await a.loadSplit(items, keyring);
    await folders();
  };
  let backupTime: Date;
  const restore = (...args: string[]): Promise<CommandResult> => a.runLogged(["node", "dist/cli/restore.js", "--backup-time", backupTime.toISOString(), ...args]);
  const restored = async (...args: string[]): Promise<CommandResult> => {
    const r = await restore(...args);
    expect(r.exitCode, r.output).toBe(0);
    return r;
  };
  /** Everything that a refused restore could have changed: the wraps and the log in the keyring, the mark of a restore, the audit log, the pause, and every file. */
  const state = async (): Promise<string> =>
    [
      await a.sql("keyring", "select (select count(*) from item_data_keys), (select json_agg(e order by e.entry) from erasure_log e), (select count(*) from keyring_restores), (select count(*) from restore_open)"),
      await a.sql("item", "select (select max(seq) from audit_records), (select json_agg(s) from read_log_state s)"),
      await sh(`cd /conf-erasure && ls log/* backups/* kept/* 2>/dev/null | xargs sha256sum`),
    ].join("\n");
  const refused = async (...args: string[]): Promise<string> => {
    const before = await state();
    const r = await restore(...args);
    expect(r.exitCode, `the restore is refused: ${r.output}`).not.toBe(0);
    expect(await state(), "nothing is changed").toBe(before);
    return r.output;
  };
  const record = async (): Promise<{ lost: unknown; late: unknown }> => {
    const r = (await a.auditExport()).records.filter((x) => x["action"] === "deployment.restore").at(-1) as AuditRecordOut;
    return { lost: (r["attrs"] as Record<string, unknown>)["erasure_log_copy"], late: (r["counts"] as Record<string, unknown>)["late_entries"] };
  };

  let pa: Note;
  let pb2: Note;
  let third: Note;
  let kept: Note;
  /** The server's own copy after the delete of PA, and after that of the second note too. */
  let c1: string;
  let c2: string;
  /** A copy that has only the second note: written by a server that never knew the delete of PA. */
  let only2: string;

  /** B and K are restored with the loss stated, and a third note is deleted: the setup of (f) to (i), (k), (l) and (n). The server is then stopped. */
  const startedAgain = async (): Promise<void> => {
    await load();
    await restored(LOST);
    await start();
    await erase(third, 1);
    await a.stopServer();
  };
  const keep = ["--keep-keyring"];

  describe("TC-CRYPT-044 a restore does not forget a delete made after the backup (ran without an erasure: a second private note of alice stands for bob)", () => {
    beforeAll(async () => {
      await a.resetTo("migrated");
      const setup = await a.runSetup("conformance-setup-admin", "conformance-setup-password");
      expect(setup.exitCode, setup.output).toBe(0);
      await folders();
      await start();
      w.forget();
      await a.seedDirectory(FIXTURE_DIRECTORY);
      [pa, pb2, third, kept] = [await note("c044pa"), await note("c044pb"), await note("c044third"), await note("c044kept")];
      backupTime = new Date();
      await a.snapshot("crypt044-b");
      c1 = await erase(pa, 1);
      c2 = await erase(pb2, 2);
      await a.snapshot("crypt044-live");
      await load();
      await start();
      only2 = await erase(pb2, 1);
    }, 600_000);

    notBuilt("TC-CRYPT-044 (e)", "the restore does not withhold a note again that was built on a deleted one (REQ-SEC-042, slice 5)");
    notBuilt("TC-CRYPT-044 rows", "the restore destroys the data keys of PA and PB again, but it does not remove the rows that the backup brought back (REQ-CRYPT-062, slice 5)");

    it("TC-CRYPT-044 (a) only the item store is lost: the live keyring is kept, and both notes stay deleted", { timeout: 600_000 }, async () => {
      await load("crypt044-b", "crypt044-live");
      const log = (): Promise<string> => a.sql("keyring", "select json_agg(e order by e.entry) from erasure_log e");
      const live = await log();
      expect(live, "control: the live keyring knows both deletes").toContain('"entry":2');
      await restored(...keep);
      expect(await log(), "the keyring is the live one").toBe(live);
      await start();
      for (const n of [pa, pb2]) await expectGone(n);
      await expectRead(kept);
    });

    it("TC-CRYPT-044 (b) both stores are lost, with the copy kept outside the database: both notes stay deleted", { timeout: 600_000 }, async () => {
      await load();
      for (const n of [pa, pb2]) expect(await wraps(n), "control: the backup brings the data key back").not.toBe("0");
      await write(GIVEN, c2);
      await restored("--erasure-log", GIVEN);
      await start();
      for (const n of [pa, pb2]) await expectGone(n);
      await expectRead(kept);
      expect((await record()).lost).toBeUndefined();
    });

    it("TC-CRYPT-044 (c) without that copy: refused until the operator states the loss", { timeout: 600_000 }, async () => {
      await load();
      expect(await refused()).toContain(LOST);
      await restored(LOST);
      expect((await record()).lost).toBe("lost");
    });

    it("TC-CRYPT-044 (d) one byte of the entry of PA is changed: refused until the loss is stated, and the other entry is replayed", { timeout: 600_000 }, async () => {
      await load();
      await write(GIVEN, damaged(c2, 1));
      await refused("--erasure-log", GIVEN);
      await restored("--erasure-log", GIVEN, LOST);
      expect((await record()).lost).toBe("lost");
      await start();
      await expectGone(pb2);
    });

    it("TC-CRYPT-044 (f) a copy that turns up later: shown with its number and time before any change, and added as a late entry", { timeout: 600_000 }, async () => {
      await startedAgain();
      const thirdTime = entries(await read(OWN))[0]?.time as string;
      await write(GIVEN, c1);
      const said = await refused(...keep, "--erasure-log", GIVEN);
      const shown = said.split("\n").find((l) => l.includes(`${GIVEN}:`)) ?? "";
      expect(shown, said).toMatch(/\b1\b/);
      expect(shown, said).toContain(entries(c1)[0]?.time);
      expect(shown, said).not.toContain(thirdTime);
      await restored(...keep, "--erasure-log", GIVEN, "--late-copy", "1");
      expect((await record()).late).toBe(1);
      await start();
      for (const n of [pa, third]) await expectGone(n);
    });

    it("TC-CRYPT-044 (g) a late copy without the line of PA: refused, and number 1 is named", { timeout: 600_000 }, async () => {
      await startedAgain();
      await write(GIVEN, c2.slice(lineEnd(c2, 1)));
      const given = [...keep, "--erasure-log", GIVEN];
      expect(await refused(...given)).toMatch(/no line for number 1\b/);
      await restored(...given, LOST);
      expect((await record()).lost).toBe("lost");
      await start();
      await expectGone(pb2);
    });

    it("TC-CRYPT-044 (h) the server's own copy is damaged: refused until the loss is stated, or until an unchanged copy is added", { timeout: 600_000 }, async () => {
      const withDamage = async (given: string, late: string): Promise<string[]> => {
        await startedAgain();
        await write(OWN, damaged(c2, 2));
        await write(GIVEN, given);
        return [...keep, "--erasure-log", GIVEN, "--late-copy", late];
      };
      const first = await withDamage(c1, "1");
      expect(await refused(...first)).toMatch(/damaged lines \(number 2\)/);
      await restored(...first, LOST);
      expect((await record()).lost).toBe("lost");
      await start();
      await expectGone(pa);

      await restored(...(await withDamage(c2, "2")));
      expect((await record()).lost).toBeUndefined();
      await start();
      for (const n of [pa, pb2]) await expectGone(n);
    });

    it("TC-CRYPT-044 (i) the server's own copy knows more than the one given: refused, then restored with it as the message says", { timeout: 600_000 }, async () => {
      await startedAgain();
      await write(OWN, c2);
      await write(GIVEN, c1);
      const given = [...keep, "--erasure-log", GIVEN];
      expect(await refused(...given, "--late-copy", "1")).toContain(`--erasure-log ${OWN}`);
      await restored(...given, "--erasure-log", OWN, "--late-copy", "2");
      await start();
      for (const n of [pa, pb2]) await expectGone(n);
      expect(entries(await read(OWN)), "the server writes a new copy").toHaveLength(3);
      expect(await read(`${LOG}/witan-erasure-log-replaced-*.jsonl`), "and keeps the old one under another name").toBe(c2);
    });

    it("TC-CRYPT-044 (j) the restore stops after the stores are written: the server does not start and shows how to finish", { timeout: 600_000 }, async () => {
      await load();
      await write(OWN, c2);
      const mend = await a.operatorFault("audit_append");
      expect((await restore("--erasure-log", OWN)).exitCode, "control: the restore stops").not.toBe(0);
      const up = await a.startLogged();
      expect(up.listening, up.output.slice(-1500)).toBe(false);
      expect(up.output).toMatch(/witan restore --continue/);
      await mend();
      const r = await a.runLogged(["node", "dist/cli/restore.js", "--continue"]);
      expect(r.exitCode, r.output).toBe(0);
      await start();
      for (const n of [pa, pb2]) await expectGone(n);
    });

    it("TC-CRYPT-044 (k) a second copy where the backups are knows another delete: refused and named, then both are used", { timeout: 600_000 }, async () => {
      await startedAgain();
      await write(OWN, c1);
      await write(IN_BACKUPS, only2);
      const given = [...keep, "--erasure-log", OWN];
      expect(await refused(...given, "--late-copy", "1")).toContain(IN_BACKUPS);
      await restored(...given, "--erasure-log", IN_BACKUPS, "--late-copy", "2");
      await start();
      for (const n of [pa, pb2]) await expectGone(n);
    });

    it("TC-CRYPT-044 (l) the procedure stops after the replay: the record still has the number of late entries", { timeout: 600_000 }, async () => {
      for (const finish of [["--continue"], ["--backup-time", backupTime.toISOString(), ...keep]]) {
        await startedAgain();
        await write(GIVEN, c1);
        const mend = await a.operatorFault("audit_append");
        expect((await restore(...keep, "--erasure-log", GIVEN, "--late-copy", "1")).exitCode, "control: the restore stops").not.toBe(0);
        await mend();
        const r = await a.runLogged(["node", "dist/cli/restore.js", ...finish]);
        expect(r.exitCode, `${finish.join(" ")}: ${r.output}`).toBe(0);
        expect((await record()).late, finish.join(" ")).toBe(1);
        await start();
        await expectGone(pa);
      }
    });

    it("TC-CRYPT-044 (m) the copy of another deployment where the backups are: refused with both choices, then its deletes are left out", { timeout: 600_000 }, async () => {
      // The other deployment: B and K in empty stores with folders of their own, which is all that it differs in.
      await load();
      await restored(LOST);
      await start();
      const elsewhere = await erase(third, 1);
      await load();
      await write(OWN, c2);
      await write(IN_BACKUPS, elsewhere);
      const history = entries(elsewhere)[0]?.history as string;
      const said = await refused("--erasure-log", OWN);
      expect(said).toContain(IN_BACKUPS);
      expect(said).toContain(`--erasure-log ${IN_BACKUPS}`);
      expect(said).toContain(`--accept-history ${history}`);
      expect(said).toContain(`--leave-history ${history}`);
      await restored("--erasure-log", OWN, "--leave-history", history);
      expect((await record()).lost).toBe("lost");
      await start();
      for (const n of [pa, pb2]) await expectGone(n);
      await expectRead(third);
    });

    it("TC-CRYPT-044 (n) a damaged copy where the backups are: the next backup reports it and keeps it under another name", { timeout: 600_000 }, async () => {
      await startedAgain();
      const bad = damaged(c2, 2);
      await write(IN_BACKUPS, bad);
      await write(GIVEN, c1);
      await restored(...keep, "--erasure-log", GIVEN, "--late-copy", "1");
      await start();
      await erase(kept, 3);
      const key = "const age = await import('/app/node_modules/age-encryption/dist/index.js'); console.log(await age.identityToRecipient(await age.generateIdentity()))";
      const recipient = (await a.runLogged(["node", "--input-type=module", "-e", key])).output.trim();
      const r = await a.runLogged(["node", "dist/cli/backup.js"], { recipient });
      expect(r.output).toMatch(/damaged lines \(number 2\)/);
      expect(await sh(`for f in ${BACKUPS}/*.jsonl; do [ "$f" = ${IN_BACKUPS} ] || cat "$f"; done`), "the damaged file is there under another name").toBe(bad);
    });

    it("TC-CRYPT-044 (o) the end of the copy is damaged: refused, and with the loss stated what can be read is replayed", { timeout: 600_000 }, async () => {
      const first = lineEnd(c2, 1);
      const middle = Math.floor(first / 2);
      for (const [how, text, paGone] of [
        ["cut off in the middle of the line of PB2", c2.slice(0, first + middle), true],
        ["cut off exactly after the line of PA", c2.slice(0, first), true],
        ["zeros from the middle of the line of PA", c2.slice(0, middle) + "\0".repeat(c2.length - middle), false],
      ] as const) {
        await load();
        await write(GIVEN, text);
        expect(await refused("--erasure-log", GIVEN), how).toMatch(/no end that can be read|no line that this brain can read/);
        await restored("--erasure-log", GIVEN, LOST);
        expect((await record()).lost, how).toBe("lost");
        if (!paGone) continue;
        await start();
        await expectGone(pa);
      }
    });

    it("TC-CRYPT-044 (p) a second damage at the same place after a loss that was stated: refused again", { timeout: 600_000 }, async () => {
      await load();
      await write(GIVEN, c2.slice(0, lineEnd(c2, 1)));
      await restored("--erasure-log", GIVEN, LOST);
      await start();
      const first = backupTime;
      try {
        backupTime = new Date();
        await a.snapshot("crypt044-p");
        const before = entries(await read(OWN)).length;
        const newest = await erase(third, before + 1);
        await load("crypt044-p", "crypt044-p");
        await write(GIVEN, newest.slice(0, lineEnd(newest, 1)));
        expect(await refused("--erasure-log", GIVEN)).toMatch(/no end that can be read/);
        await restored("--erasure-log", GIVEN, LOST);
        expect((await record()).lost).toBe("lost");
      } finally {
        backupTime = first;
      }
    });
  });
}
