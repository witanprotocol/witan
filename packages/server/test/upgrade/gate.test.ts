// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The start gate around the upgrade (BP-33 Task 11): local operator commands before the sealed directory marker, a store with plaintext columns and no org key,
// and a store that needs no upgrade. REQ-CRYPT-129 item 1, REQ-CRYPT-120 item 4, Cass I5.
import { afterEach, describe, expect, it } from "vitest";
import { runReenable } from "../../src/cli/reenable.js";
import { StartupRefusal, unlockKeys } from "../../src/crypto/key-service.js";
import { runMigrations } from "../../src/db/migrate.js";
import { provisionAppRole } from "../../src/db/roles.js";
import { checkBeforeMigrations, directoryGate } from "../../src/upgrade/gate.js";
import { startLegacy2b, type Legacy2b } from "../helpers/legacy-2b.js";

describe("the directory gate", () => {
  let l: Legacy2b | undefined;
  afterEach(async () => {
    await l?.stop();
    l = undefined;
  });
  const log = () => undefined;

  it("`witan reenable` before the marker refuses and writes nothing, and says to start the server once (Cass I5)", async () => {
    l = await startLegacy2b({ accounts: [{ name: "ana", password: "a passphrase", admin: true }] });
    await runMigrations(l.cfg);
    await provisionAppRole(l.cfg);
    await l.owner.query("insert into account_guard (subject, kind, pw_disabled) values ($1, 'person', true) on conflict (subject) do update set pw_disabled = true", [l.handles.get("ana")]).catch(() => undefined);
    const before = await l.dump();
    const err: string[] = [];
    const code = await runReenable(["--user", "ana"], { cfg: l.cfg, clock: l.clock, out: () => undefined, err: (m) => err.push(m) });
    expect(code).not.toBe(0);
    expect(err.join("\n")).toMatch(/start the server once/);
    expect(await l.dump()).toBe(before);
  });

  it("a store with plaintext columns and no org key is refused with the restore message (REQ-CRYPT-120 item 4)", async () => {
    l = await startLegacy2b({ accounts: [{ name: "ana", password: "a passphrase" }] });
    await l.ringPool.query("truncate org_keys cascade");
    const x = l;
    const refused = await checkBeforeMigrations({ cfg: x.cfg, clock: x.clock, log, unlock: () => unlockKeys(x.cfg, x.clock, { log }) }).catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(StartupRefusal);
    expect((refused as Error).message).toMatch(/witan restore/);
    // Only the content-free integrity alert of a lost keyring is written; the plaintext and the schema are as they were.
    expect((await l.owner.query("select count(*)::int as n from users where username = 'ana'")).rows[0].n).toBe(1);
    expect((await l.owner.query("select to_regclass('public.directory_upgrade') as t")).rows[0].t).toBeNull();
  });

  it("a store with an org key, no marker and no plaintext column reaches the marker without sealing anything (REQ-CRYPT-129 item 1)", async () => {
    l = await startLegacy2b({ accounts: [] });
    await runMigrations(l.cfg); // the migrations drop the columns of an empty store
    const keys = await unlockKeys(l.cfg, l.clock, { log });
    const steps: string[] = [];
    await checkBeforeMigrations({ cfg: l.cfg, clock: l.clock, log, unlock: async () => keys });
    const res = await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, onStep: (s) => steps.push(s) });
    expect(res.sealed).toBeUndefined();
    expect(steps).toEqual(["rewrite", "marker"]);
    expect((await l.ringPool.query("select exists (select 1 from sealed_directory_marker) as p")).rows[0].p).toBe(true);
    expect((await l.owner.query("select count(*)::int as n from audit_records where action = 'deployment.upgrade'")).rows[0].n).toBe(0);
    expect((await l.owner.query("select count(*)::int as n from directory_upgrade")).rows[0].n).toBe(0);
  });
});
