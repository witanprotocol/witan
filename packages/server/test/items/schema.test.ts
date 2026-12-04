// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runSetup, SetupRefused } from "../../src/cli/setup.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { openScopeNames } from "../../src/items/sealing.js";
import { createGroupScope, ensurePrivateScope } from "../../src/items/store.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

describe("item store schema and scopes (Task 3)", () => {
  let k: Keyed;
  let orgId: string;
  let orgScope: string;
  let adminScope: string;
  let adminHandle: string;
  let groupScope: string;

  beforeAll(async () => {
    k = await startKeyed({}, { orgName: "Acme Holdings Ltd" });
    orgId = k.keys.currentOrgId;
    orgScope = (await k.db.pool.query<{ id: string }>("select id from scopes where kind = 'org'")).rows[0]?.id ?? "";
    adminHandle = (await k.db.pool.query<{ person_handle: string }>("select person_handle from persons")).rows[0]?.person_handle ?? "";
    adminScope = (await k.db.pool.query<{ id: string }>("select id from scopes where owner_handle = $1", [adminHandle])).rows[0]?.id ?? "";
    groupScope = await createGroupScope(k.db.pool, k.keys, { orgId, name: "Finance Confidential Plans", groupIds: [] });
  });
  afterAll(async () => {
    await k.stop();
  });

  const q = (text: string, values: unknown[] = []) => k.db.pool.query(text, values);

  /** Inserts a version with defaults that satisfy every check; `over` changes columns. */
  function version(over: Record<string, unknown> = {}) {
    const row: Record<string, unknown> = {
      id: mintId(ID_PREFIXES.version),
      item_id: mintId(ID_PREFIXES.item),
      org_id: orgId,
      scope_id: adminScope,
      scope_kind: "private",
      status: "private",
      target_scope_id: null,
      target_scope_kind: null,
      writer_handle: adminHandle,
      agent_written: false,
      trust_level: "unreviewed",
      version_number: null,
      dek_id: mintId(ID_PREFIXES.dataKey),
      body: Buffer.from("sealed"),
      ...over,
    };
    const cols = Object.keys(row);
    return q(
      `insert into item_versions (${cols.join(", ")}) values (${cols.map((_, i) => `$${i + 1}`).join(", ")})`,
      cols.map((c) => row[c]),
    );
  }

  it("accepts a private version and a pending proposal into the org scope", async () => {
    await version();
    await version({ status: "pending", target_scope_id: orgScope, target_scope_kind: "org" });
  });

  it("rejects: a second org scope, a private scope without an owner, an org scope with an owner, a second private scope for one owner", async () => {
    await expect(q("insert into scopes (id, org_id, kind) values ($1, $2, 'org')", [mintId("sc_"), orgId])).rejects.toThrow(/scopes_one_org_scope/);
    await expect(q("insert into scopes (id, org_id, kind) values ($1, $2, 'private')", [mintId("sc_"), orgId])).rejects.toThrow(/check/);
    await expect(q("insert into scopes (id, org_id, kind, owner_handle) values ($1, $2, 'group', 'ph_x')", [mintId("sc_"), orgId])).rejects.toThrow(/check/);
    await expect(q("insert into scopes (id, org_id, kind, owner_handle) values ($1, $2, 'private', $3)", [mintId("sc_"), orgId, adminHandle])).rejects.toThrow(
      /scopes_one_private_per_owner/,
    );
  });

  it("rejects: a pending version in a group scope, a private version with a version number, a published version in a private scope, a pending one without a target", async () => {
    await expect(
      version({ status: "pending", scope_id: groupScope, scope_kind: "group", target_scope_id: orgScope, target_scope_kind: "org" }),
    ).rejects.toThrow(/check/);
    await expect(version({ version_number: 1 })).rejects.toThrow(/check/);
    await expect(version({ status: "published", version_number: 1 })).rejects.toThrow(/check/);
    await expect(version({ status: "pending" })).rejects.toThrow(/check/);
    await expect(version({ target_scope_id: orgScope, target_scope_kind: "org" })).rejects.toThrow(/check/); // a target without pending
  });

  it("rejects a scope kind that disagrees with the scope row", async () => {
    await expect(version({ scope_kind: "group" })).rejects.toThrow(/foreign key/);
  });

  it("rejects a reviewed version in a private scope, and a stored 'approve' action in a grant", async () => {
    await expect(version({ trust_level: "reviewed" })).rejects.toThrow(/check/);
    await q("insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level) values ('c1', $1, 'pre_registered', 'none', '{}', 'A3')", [orgId]);
    await expect(q("insert into agent_grants (client_id, selector, actions, effect) values ('c1', 'org', '{approve}', 'allow')")).rejects.toThrow(/check/);
    await expect(q("insert into agent_grants (client_id, selector, actions, effect) values ('c1', 'org', '{read,approve}', 'allow')")).rejects.toThrow(/check/);
    await expect(q("insert into agent_grants (client_id, selector, actions, effect) values ('c1', 'scope', '{read}', 'allow')")).rejects.toThrow(/check/); // a scope selector needs a scope
    await q("insert into agent_grants (client_id, selector, actions, effect) values ('c1', 'org', '{read,propose}', 'allow')");
  });

  it("version_events is append-only, even for the owner", async () => {
    const id = mintId(ID_PREFIXES.version);
    await version({ id });
    await q("insert into version_events (version_id, event) values ($1, 'created')", [id]);
    await expect(q("update version_events set event = 'x'")).rejects.toThrow(/append-only/);
    await expect(q("delete from version_events")).rejects.toThrow(/append-only/);
    await expect(q("truncate version_events")).rejects.toThrow(/append-only/);
  });

  it("scope ids carry no name and the private scope name is never stored", async () => {
    const { rows } = await q("select id, sealed_name from scopes where kind = 'private'");
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) {
      expect(r.sealed_name).toBeNull();
      expect(r.id).toMatch(/^sc_[0-9a-hjkmnp-tv-z]{26}$/);
    }
    expect(await ensurePrivateScope(k.db.pool, orgId, adminHandle)).toBe(adminScope); // first need, again: the same scope
  });

  it("no plaintext group or org scope name is in the item store, and names open only through openScopeNames", async () => {
    const dump = JSON.stringify((await q("select row_to_json(s) as j from scopes s")).rows).toLowerCase();
    expect(dump).not.toContain("finance");
    expect(dump).not.toContain("confidential");
    expect(dump).not.toContain("acme");
    const names = await openScopeNames(k.keys, k.db.pool, [orgScope, groupScope, adminScope]);
    expect(names.get(orgScope)).toBe("Acme Holdings Ltd");
    expect(names.get(groupScope)).toBe("Finance Confidential Plans");
    expect(names.has(adminScope)).toBe(false); // `Private` is built by the caller, not stored
  });

  it("a sealed name moved to another scope does not open (the AAD binds the scope id)", async () => {
    const other = await createGroupScope(k.db.pool, k.keys, { orgId, name: "Legal", groupIds: [] });
    await q("update scopes set sealed_name = (select sealed_name from scopes where id = $1) where id = $2", [groupScope, other]);
    expect((await openScopeNames(k.keys, k.db.pool, [other])).get(other)).toBeUndefined();
  });

  it("the org scope has the default name when setup gave none", async () => {
    await q("update scopes set sealed_name = null where kind = 'org'");
    expect((await openScopeNames(k.keys, k.db.pool, [orgScope])).get(orgScope)).toBe("Organisation");
  });

  it.each(["Private", "PRIVATE", "Ｐｒｉｖａｔｅ", "Рrivate", "Privаte"])("setup refuses the organisation name %s and writes nothing", async (name) => {
    const before = Number((await q("select count(*)::int as n from scopes")).rows[0].n);
    await expect(
      runSetup(k.db.pool, { admin: "other", password: "another long password", orgName: name }, { cfg: k.db.cfg, clock: k.clock, log: () => undefined }),
    ).rejects.toThrow(SetupRefused);
    expect(Number((await q("select count(*)::int as n from scopes")).rows[0].n)).toBe(before);
  });

  it("group scope creation refuses the reserved name through the same function", async () => {
    await expect(createGroupScope(k.db.pool, k.keys, { orgId, name: "ＰＲＩＶＡＴＥ", groupIds: [] })).rejects.toThrow(/reserved/);
  });
});
