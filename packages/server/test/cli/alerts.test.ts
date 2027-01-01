// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { raiseAlert, settleAllAlerts } from "../../src/alerts/raise.js";
import { runAlerts } from "../../src/cli/alerts.js";
import type { Config } from "../../src/config.js";
import { openVersions } from "../../src/items/sealing.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { openContext, permitFor, seedVersion } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

describe("witan alerts (#209, REQ-CRYPT-130 items 1, 2 and 5)", () => {
  let k: Keyed;
  let w: World;
  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool);
  });
  afterAll(async () => k?.stop());
  beforeEach(async () => {
    await settleAllAlerts();
    await k.db.pool.query("delete from integrity_alerts");
  });

  async function cli(args: string[] = [], cfg: Partial<Config> = {}) {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runAlerts(args, { cfg: { ...k.db.cfg, ...cfg }, out: (m) => out.push(m), err: (m) => err.push(m) });
    return { code, out: out.join("\n"), err: err.join("\n") };
  }
  const env = () => ({ keys: k.keys, ring: k.ring, pool: k.db.pool, app: k.db.app, clock: k.clock });
  const note = (title: string) =>
    seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice, body: { title, content: `${title} content` } });
  const store = (kind: string, type: string, subject: string | null, ref: string | null, count: number, at: string) =>
    k.db.app.query("select witan_alert_raise($1, $2, $3, $4, $5, $6)", [kind, type, subject, ref, count, at]);

  it("a damaged note is found by its version ID and data key ID; no content, title, name, scope, writer or reader is printed", async () => {
    const damaged = await note("Canary damaged");
    const whole = await note("Canary whole");
    await k.db.pool.query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [damaged.id]);
    const read = await openVersions([permitFor(damaged.ref, w.alice, "agent-reader"), permitFor(whole.ref, w.alice, "agent-reader")], openContext(env()));
    expect(read.failed).toEqual([damaged.id]);
    await settleAllAlerts();

    const r = await cli();
    expect(r.code).toBe(0);
    expect(r.err).toBe("");
    expect(r.out).toContain("item_auth_failed");
    expect(r.out).toContain(`version ID:   ${damaged.id}`);
    expect(r.out).toContain(`data key ID:  ${damaged.dekId}`);
    for (const s of [whole.id, whole.dekId, "Canary", "agent-reader", w.alice, w.scopes.priv.alice, damaged.itemId]) expect(r.out, s).not.toContain(s);
  });

  it("lists every kind, one it does not know included, newest first, with both times, the count and the subject", async () => {
    const v = await note("Canary state");
    raiseAlert({ pool: k.db.app, clock: k.clock }, { kind: "status_scope", subject: { type: "item", operatorRef: v.id } });
    await settleAllAlerts();
    await store("item_later_kind", "item", null, "dk_00000000000000000000000000", 4, "2026-12-01T10:00:00Z");
    await store("item_later_kind", "item", null, "dk_00000000000000000000000000", 1, "2026-12-02T11:00:00Z");
    await store("item_bad_body", "item", null, null, 1, "2026-11-30T10:00:00Z");
    await store("person_record", "person", w.bob, null, 1, "2026-11-29T10:00:00Z");
    await store("audit_chain", "audit_seq", "17", null, 1, "2026-11-28T10:00:00Z");
    await store("keyring", "none", null, null, 1, "2026-11-27T10:00:00Z");
    const before = (await k.db.pool.query("select * from integrity_alerts order by id")).rows;

    const r = await cli();
    expect(r.code).toBe(0);
    const [head, ...blocks] = r.out.split("\n\n");
    expect(head).toContain("6 integrity alerts");
    expect(blocks.map((b) => b.split("\n")[0])).toEqual(["status_scope", "item_later_kind", "item_bad_body", "person_record", "audit_chain", "keyring"]);
    // The status and scope alert keeps the version ID, the others the data key ID; both lead to both.
    expect(blocks[0]).toContain(`version ID:   ${v.id}`);
    expect(blocks[0]).toContain(`data key ID:  ${v.dekId}`);
    expect(blocks[1]).toBe(
      [
        "item_later_kind",
        "  first:        2026-12-01T10:00:00.000Z",
        "  last:         2026-12-02T11:00:00.000Z",
        "  count:        5",
        "  version ID:   none, no stored note has this ID now",
        "  data key ID:  dk_00000000000000000000000000",
      ].join("\n"),
    );
    expect(blocks[2]).toContain("version ID:   not recorded");
    expect(blocks[3]).toContain(`person:       ${w.bob}`);
    expect(blocks[4]).toContain("audit record: 17");
    expect((await k.db.pool.query("select * from integrity_alerts order by id")).rows).toEqual(before);
  });

  it("a stored reference that is no ID (the serving role can add alerts) is not printed", async () => {
    await store("item_auth_failed", "item", null, "Canary title\u001b[2J", 1, "2026-12-01T10:00:00Z");
    await store("person_record", "person", "Canary name\nkeyring", null, 1, "2026-12-01T10:00:00Z");
    const r = await cli();
    expect(r.code).toBe(0);
    expect(r.out).not.toContain("Canary");
    expect(r.out).not.toContain("\u001b");
    expect(r.out.match(/not an ID, so it is not shown/g)).toHaveLength(2);
  });

  it("says so when there is no alert, takes no argument, and fails with status 1 without a database", async () => {
    expect(await cli()).toEqual({ code: 0, out: "no integrity alerts", err: "" });
    const usage = await cli(["--all"]);
    expect(usage.code).toBe(64);
    expect(usage.err).toContain("usage: witan alerts");
    const down = await cli([], { databaseUrl: "postgres://witan:secret-pw@127.0.0.1:1/witan" });
    expect(down.code).toBe(1);
    expect(down.err).toContain("alerts failed");
    expect(down.err + down.out).not.toContain("secret-pw");
  });
});
