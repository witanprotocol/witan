// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-034 (a), the first-run setup run (spec/security/crypto/conformance-cases.md; REQ-CRYPT-111 items 1 to 3, REQ-PRIN-027). Runs on D8, the only deployment with a
// reset command: the harness has a copy of the migrated, empty store ("migrated", taken by scripts/conformance-run.sh before D8's own setup). First-run setup creates the first
// admin with a name whose key form another spelling shares; the seam then refuses the other spelling, and no store holds either spelling. The name has 11 bytes, so the
// full Grep encodings apply. Written from the spec text. Not built: the admin page as a path that creates accounts (slice 3).
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { ServerAdapter } from "../adapter.js";
import { directoryStrings, keyForm } from "../fixture.js";
import { binaryControl, grepDirectory } from "../grep.js";
import { notBuilt } from "./support.js";
import type { World } from "./world.js";
import { firstDifference } from "./dir-support.js";

const FIRST = "Stra\u00dfe-ost";
const OTHER = "STRASSE-OST";

export function crypt034SetupCases(a: ServerAdapter, w: World): void {
  describe("TC-CRYPT-034 (a) first-run setup", () => {
    it("TC-CRYPT-034 (a) setup with a name of two spellings: the account is created with one entry and no plaintext name, and the other spelling is refused", { timeout: 600_000 }, async () => {
      await a.resetTo("migrated");
      expect(Number((await a.sql("item", "select count(*) from users")).trim()), "control: the store is empty").toBe(0);
      const setup = await a.runSetup(FIRST, "conformance-setup-password");
      expect(setup.exitCode, `first-run setup with ${JSON.stringify(FIRST)} succeeds (${setup.output.slice(0, 300)})`).toBe(0);
      const up = await a.startServer();
      expect(up.listening, `the server starts on the set-up store (${up.output.slice(-300)})`).toBe(true);
      w.forget();
      const entries = (): Promise<number> => a.sql("keyring", "select count(*) from builtin_lookup").then((x) => Number(x.trim()));
      expect(Number((await a.sql("item", "select count(*) from account_records")).trim()), "one record row").toBe(1);
      expect(await entries(), "one builtin-name entry").toBe(1);
      expect(keyForm(OTHER), "control: the other spelling has the same key form").toBe(keyForm(FIRST));
      const before = (await a.dumps()).itemStore.toString("latin1");
      let refusal = "";
      try {
        await a.addUser({ username: OTHER, password: "conformance-scratch-pw-1", groups: [] });
      } catch (e) {
        refusal = String((e as Error).message);
      }
      expect(refusal, `${JSON.stringify(OTHER)} is refused with a client error status (a taken or invalid name), not by a seam that is down (${refusal})`).toMatch(/failed: (400|409|422)$/);
      expect(Number((await a.sql("item", "select count(*) from account_records")).trim()), "no record row was written").toBe(1);
      expect(await entries(), "the keyring gained no entry").toBe(1);
      const now = (await a.dumps()).itemStore.toString("latin1");
      expect(now === before, `a logical dump of the item store is unchanged\n${firstDifference(before, now)}`).toBe(true);
      // Positive control on this store: the seam creates an account with a distinct name of 8 bytes or more, so the refusal above was about the name.
      const distinct = `distinct-${randomBytes(3).toString("hex")}`;
      await a.addUser({ username: distinct, password: "conformance-scratch-pw-2", groups: [] });
      expect(Number((await a.sql("item", "select count(*) from account_records")).trim()), "control: a distinct name is created through the seam").toBe(2);
      const dumps = await a.dumps({ physical: true });
      const dir = directoryStrings([FIRST, OTHER, distinct], []);
      expect(grepDirectory(dumps.itemStore, dir), "the logical dump of the item store holds no account name").toEqual([]);
      expect(grepDirectory(dumps.keyring, dir), "the logical dump of the keyring holds no account name").toEqual([]);
      expect(grepDirectory(dumps.physical ?? Buffer.alloc(0), dir, { binary: true }), "a physical copy holds no account name").toEqual([]);
      expect(binaryControl(dumps.physical ?? Buffer.alloc(0)), "control: a short class M text value is found in the same physical copy through its length header").not.toEqual([]);
    });
    notBuilt("TC-CRYPT-034 (a) admin page", "the clause reads the admin page and is written at the first run against the merged admin page (BP-39 Step 3); track C had no server with the admin page to run it on");
  });
}
