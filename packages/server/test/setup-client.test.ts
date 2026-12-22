// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { recordRedemption } from "../src/agents/registry.js";
import { describe as describeNotice } from "../src/web/notices.js";
import { AuditUnavailable, type Audit } from "../src/audit/index.js";
import { CLAUDE_CODE_REDIRECTS, parseClientArgs, runSetupClient, runSetupClientCommand, SetupRefused, type ClientArgs } from "../src/cli/setup.js";
import { EXIT } from "../src/cli/audit.js";
import { resolveClient } from "../src/oauth/clients.js";
import { matchRedirectUri } from "../src/oauth/redirect.js";
import { createTestAccount } from "./helpers/accounts.js";
import { startAuditForTest, type AuditHarness } from "./helpers/audit.js";
import { startKeyed, type Keyed } from "./helpers/keys.js";
import { startTestDb } from "./helpers/testdb.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

// The port counts only where no hex digit or hyphen touches it: a random ID can read 8765 (#140).
const PORT_LEAK = /(?<![0-9a-f-])8765(?![0-9a-f-])/;

it("the port check passes random IDs and catches a leaked port (#140)", () => {
  // The notice ID that failed CI, 8765 as a UUID group and in a client ID, and a base32 person handle.
  for (const id of ["8765f34b-d62c-43b1-b977-6c192232ec4f", "0a1b2c3d-8765-4000-8000-000000000000", "k9-8765abcd", "k9-abcd8765", "mfrggzdfmztwq2lknnwg23tpoa"]) {
    expect(JSON.stringify({ id }), id).not.toMatch(PORT_LEAK);
  }
  for (const leak of [":8765", "127.0.0.1:8765", "8765/", 8765]) expect(JSON.stringify({ leak }), String(leak)).toMatch(PORT_LEAK);
});

describe("witan setup client (fix round 2, item 14; alpha.2 T21, REQ-PRIN-035)", () => {
  let k: Keyed;
  let h: AuditHarness;
  let admins: string[];
  let member: string;
  const pool = () => k.db.pool;

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    const second = await createTestAccount({ pool: pool(), ring: k.ring, keys: k.keys, clock: k.clock }, { name: uniq("second-admin"), isAdmin: true });
    member = await createTestAccount({ pool: pool(), ring: k.ring, keys: k.keys, clock: k.clock }, { name: uniq("member") });
    admins = [
      ...(await pool().query<{ person_handle: string }>("select p.person_handle from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active'")).rows.map((r) => r.person_handle),
    ];
    expect(admins).toContain(second);
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });

  const deps = (audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId"> = h.audit) => ({ pool: pool(), audit, clock: k.clock });
  const reg = (c: Partial<ClientArgs> & { clientId: string }, audit?: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">) =>
    runSetupClient(deps(audit), { name: c.clientId, redirectUris: ["http://127.0.0.1:8765/callback"], ...c });
  /** The flags exactly as given: an omitted one stays omitted, as on the command line. */
  const given = (c: ClientArgs) => runSetupClient(deps(), c);
  const records = async (clientId: string) =>
    (await pool().query("select actor_kind, actor, attrs, counts, refs from audit_records where action = 'client.register' and refs::text like $1 order by seq", [`%"${clientId}"%`])).rows;
  const notices = async (clientId: string) =>
    (await pool().query("select person_handle, subject_handle, kind, actor_role, client_id, client_fields from notices where client_id = $1 order by person_handle, created_at", [clientId])).rows;
  // The text an admin reads for a stored notice row (REQ-PRIN-035 item 5).
  const noticeText = (n: { kind: "client_registered" | "client_changed"; actor_role: "local_operator"; client_id: string; client_fields: string | null }) =>
    describeNotice({ id: "n", kind: n.kind, actorRole: n.actor_role, aboutSelf: false, createdAt: new Date(), clientId: n.client_id, clientFields: n.client_fields ?? undefined });
  const DETAILS = /The audit log on the admin page has the record, and the person who runs this server can show you the client's details\./;
  const everythingWritten = async (clientId: string) =>
    JSON.stringify([await records(clientId), (await pool().query("select * from notices where client_id = $1", [clientId])).rows]);

  it("registers a public client that the authorization server resolves", async () => {
    await reg({ clientId: "claude-code", name: "Claude Code", redirectUris: [...CLAUDE_CODE_REDIRECTS] });
    const c = await resolveClient(pool(), "claude-code");
    expect(c).toMatchObject({ name: "Claude Code", source: "registered", tokenEndpointAuthMethod: "none" });
    // Claude Code picks a loopback port; the portless registered entries are the base for any port.
    expect(matchRedirectUri(c.redirectUris, "http://localhost:54321/callback").ok).toBe(true);
    expect(matchRedirectUri(c.redirectUris, "http://127.0.0.1:54321/callback").ok).toBe(true);
    expect(matchRedirectUri(c.redirectUris, "http://localhost:54321/other").ok).toBe(false);
  });

  it("registering again replaces the redirect URIs", async () => {
    await reg({ clientId: "claude-code", name: "Claude Code", redirectUris: ["https://example.test/cb"] });
    expect((await resolveClient(pool(), "claude-code")).redirectUris).toEqual(["https://example.test/cb"]);
  });

  const refusals: Array<[string, { clientId: string; name?: string; redirectUris: string[] }]> = [
    ["an https client ID (that is a client metadata document)", { clientId: "https://x.test/c", redirectUris: ["https://x.test/cb"] }],
    ["an empty client ID", { clientId: " ", redirectUris: ["https://x.test/cb"] }],
    ["a client ID that is a link (REQ-PRIN-035 item 2, TC-AUD-009 b)", { clientId: "http://evil.example/login", redirectUris: ["https://x.test/cb"] }],
    ["a client ID with a space, a dot, an at sign or a non-ASCII letter", { clientId: "a b.c@é", redirectUris: ["https://x.test/cb"] }],
    ["a client ID of 65 characters (the limit is 64)", { clientId: "c".repeat(65), redirectUris: ["https://x.test/cb"] }],
    ["no redirect URI", { clientId: "c", redirectUris: [] }],
    ["a redirect URI with a fragment", { clientId: "c", redirectUris: ["https://x.test/cb#f"] }],
    ["a redirect URI with userinfo", { clientId: "c", redirectUris: ["https://u@x.test/cb"] }],
    ["a plain http non-loopback redirect URI", { clientId: "c", redirectUris: ["http://x.test/cb"] }],
    ["a custom scheme", { clientId: "c", redirectUris: ["myapp://cb"] }],
    ["a name over 200 code points (REQ-PRIN-034 item 2)", { clientId: "long-name", name: "\u{1F600}".repeat(201), redirectUris: ["https://x.test/cb"] }],
    ["an empty name (AgentRef.name has minLength 1)", { clientId: "empty-name", name: "", redirectUris: ["https://x.test/cb"] }],
    ["a name of White_Space only (U+3000, U+0085, U+0020)", { clientId: "blank-name", name: "\u3000\u0085 ", redirectUris: ["https://x.test/cb"] }],
    ...["http://2130706433/cb", "http://0x7f000001/cb", "http://127.1/cb", "http://127.0.0.2/cb", "http://[0:0:0:0:0:0:0:1]/cb", "http://[::ffff:127.0.0.1]/cb", "http://foo.localhost/cb", "http://evil.example\\@localhost/cb"].map(
      (uri) => [`${uri}: only localhost, 127.0.0.1 and [::1] are loopback hosts`, { clientId: "loop", redirectUris: [uri] }] as [string, { clientId: string; redirectUris: string[] }],
    ),
  ];
  it.each(refusals)("refuses %s, and writes no client, record or notice", async (_n, c) => {
    const before = (await pool().query("select (select count(*) from audit_records) as r, (select count(*) from notices) as n")).rows[0];
    await expect(reg({ name: "C", ...c })).rejects.toBeInstanceOf(SetupRefused);
    expect((await pool().query("select 1 from oauth_clients where client_id = $1", [c.clientId.trim()])).rowCount).toBe(0);
    expect((await pool().query("select (select count(*) from audit_records) as r, (select count(*) from notices) as n")).rows[0]).toEqual(before);
  });

  it("a client ID with no name given is refused for the ID alone: the longest ID is 64 characters, so the name it defaults to is never too long", async () => {
    const clientId = "c".repeat(201);
    await expect(reg(parseClientArgs(["--id", clientId, "--redirect", "https://x.test/cb"]))).rejects.toThrow("client ID must be 1 to 64 characters");
    expect((await pool().query("select 1 from oauth_clients where client_id = $1", [clientId])).rowCount).toBe(0);
  });

  it("accepts a client ID of 64 characters from the allowed set, and a name of 200 code points, counted as code points (400 UTF-16 code units here)", async () => {
    const clientId = "A".repeat(64);
    await reg({ clientId, name: "\u{1F600}".repeat(200) });
    expect((await pool().query("select client_name from oauth_clients where client_id = $1", [clientId])).rows).toEqual([{ client_name: "\u{1F600}".repeat(200) }]);
  });

  it("accepts http://[::1]/cb, and a client using it gets the port exception", async () => {
    await reg({ clientId: "v6", name: "V6", redirectUris: ["http://[::1]/callback"] });
    const c = await resolveClient(pool(), "v6");
    expect(matchRedirectUri(c.redirectUris, "http://[::1]:54321/callback").ok).toBe(true);
  });

  // TC-AUD-009 (b)
  it("registers a client: one `added` record by the local operator, a notice for every admin and nobody else, and no name, URI or host in either (TC-AUD-009 b)", async () => {
    const id = uniq("k9");
    expect(await reg({ clientId: id, name: "K9 Tool", redirectUris: ["http://127.0.0.1:8765/callback", "http://localhost:8765/callback"] })).toEqual({ change: "added" });
    const recs = await records(id);
    expect(recs).toHaveLength(1);
    expect(recs[0]).toMatchObject({
      actor_kind: "local_operator",
      actor: "",
      refs: [["agent", id, "subject"]],
      attrs: { change: "added", level: "A3" },
      counts: { redirect_uris: 2 },
    });
    expect(recs[0].attrs).not.toHaveProperty("fields");
    const told = await notices(id);
    expect(told.map((n) => n.person_handle).sort()).toEqual([...admins].sort());
    expect(told.map((n) => n.person_handle)).not.toContain(member);
    expect(told.every((n) => n.kind === "client_registered" && n.actor_role === "local_operator" && n.client_id === id && n.client_fields === null)).toBe(true);
    for (const n of told) expect(noticeText(n)).toMatch(DETAILS);
    const written = await everythingWritten(id);
    for (const leak of ["K9 Tool", "127.0.0.1", "localhost", "callback"]) expect(written, leak).not.toContain(leak);
    expect(written, "8765").not.toMatch(PORT_LEAK);
  });

  // TC-AUD-009 (c)
  it("the same command again, and again with the redirect URIs in the other order, succeeds and writes no record and no notice (TC-AUD-009 c)", async () => {
    const id = uniq("k9");
    const two = ["http://127.0.0.1:8765/callback", "http://localhost:8765/callback"];
    await reg({ clientId: id, name: "K9 Tool", redirectUris: two });
    const first = await everythingWritten(id);
    expect(await reg({ clientId: id, name: "K9 Tool", redirectUris: two })).toEqual({ change: "unchanged", kept: [] });
    expect(await reg({ clientId: id, name: "K9 Tool", redirectUris: [...two].reverse() })).toEqual({ change: "unchanged", kept: [] });
    expect(await everythingWritten(id)).toBe(first);
    expect((await resolveClient(pool(), id)).redirectUris).toEqual(two);
  });

  // TC-AUD-009 (d), with Kai's I2: the entry exists and is approved before the rename, so "keeps its status and grants" is not vacuous.
  it("a rename records `name`, tells every admin without either name, and keeps the approval, the grant and the next redemption's status (TC-AUD-009 d)", async () => {
    const id = uniq("k9");
    await reg({ clientId: id, name: "K9 Tool" });
    await recordRedemption(pool(), k.keys.currentOrgId, await resolveClient(pool(), id), { audit: h.audit });
    await pool().query("update agents set status = 'approved' where client_id = $1", [id]);
    await pool().query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [id]);
    const resets = async () => (await pool().query("select 1 from audit_records where action = 'agent.status' and attrs->>'change' = 'reset' and refs::text like $1", [`%"${id}"%`])).rowCount;

    expect(await reg({ clientId: id, name: "Claude Code" })).toEqual({ change: "changed", fields: ["name"], kept: [] });
    const recs = await records(id);
    expect(recs).toHaveLength(2);
    expect(recs[1]).toMatchObject({ actor_kind: "local_operator", attrs: { change: "changed", fields: "name", level: "A3" }, counts: { redirect_uris: 1 } });
    const changed = (await notices(id)).filter((n) => n.kind === "client_changed");
    expect(changed.map((n) => n.person_handle).sort()).toEqual([...admins].sort());
    expect(changed.every((n) => n.client_fields === "name")).toBe(true);
    for (const n of changed) expect(noticeText(n)).toMatch(DETAILS);
    const written = await everythingWritten(id);
    for (const name of ["K9 Tool", "Claude Code"]) expect(written, name).not.toContain(name);

    // The entry keeps its status and its grant, and the next redemption resets nothing.
    await recordRedemption(pool(), k.keys.currentOrgId, await resolveClient(pool(), id), { audit: h.audit });
    expect((await pool().query("select status from agents where client_id = $1", [id])).rows).toEqual([{ status: "approved" }]);
    expect((await pool().query("select 1 from agent_grants where client_id = $1", [id])).rowCount).toBe(1);
    expect(await resets()).toBe(0);
    // The admin pages read the name from the client table (src/admin/agents.ts COLUMNS), so they show the new one.
    expect((await pool().query("select coalesce(a.client_name, c.client_name) as name from agents a join oauth_clients c on c.client_id = a.client_id where a.client_id = $1", [id])).rows).toEqual([{ name: "Claude Code" }]);
  });

  // Decision #320 (Remy I1), TC-AUD-009 (d): the request is only what the operator named.
  it("a run that names only --name renames, keeps the stored redirect URIs, status and grants, records `name` alone and says what it kept (TC-AUD-009 d)", async () => {
    const id = uniq("k9");
    const uris = ["http://127.0.0.1:8765/callback"];
    await reg({ clientId: id, name: "K9 Tool", redirectUris: uris });
    await recordRedemption(pool(), k.keys.currentOrgId, await resolveClient(pool(), id), { audit: h.audit });
    await pool().query("update agents set status = 'approved' where client_id = $1", [id]);
    await pool().query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [id]);

    expect(await given({ clientId: id, name: "Notes CLI v2" })).toEqual({ change: "changed", fields: ["name"], kept: ["redirect_uris"] });
    expect((await resolveClient(pool(), id)).redirectUris).toEqual(uris);
    expect((await records(id))[1]).toMatchObject({ attrs: { change: "changed", fields: "name", level: "A3" }, counts: { redirect_uris: 1 } });
    expect((await notices(id)).filter((n) => n.kind === "client_changed").every((n) => n.client_fields === "name")).toBe(true);

    await recordRedemption(pool(), k.keys.currentOrgId, await resolveClient(pool(), id), { audit: h.audit });
    expect((await pool().query("select status, redirect_hosts from agents where client_id = $1", [id])).rows).toEqual([{ status: "approved", redirect_hosts: ["http://127.0.0.1:8765"] }]);
    expect((await pool().query("select 1 from agent_grants where client_id = $1", [id])).rowCount).toBe(1);
    expect((await pool().query("select 1 from audit_records where action = 'agent.status' and attrs->>'change' = 'reset' and refs::text like $1", [`%"${id}"%`])).rowCount).toBe(0);
  });

  it("a run that names only --redirect keeps the stored name; a run that names neither checks nothing, writes nothing and says what it kept", async () => {
    const id = uniq("k9");
    await reg({ clientId: id, name: "K9 Tool" });
    expect(await given({ clientId: id, redirectUris: ["https://app.example/cb"] })).toEqual({ change: "changed", fields: ["redirect_uris"], kept: ["name"] });
    expect((await resolveClient(pool(), id)).name).toBe("K9 Tool");
    const written = await everythingWritten(id);
    expect(await given({ clientId: id })).toEqual({ change: "unchanged", kept: ["name", "redirect_uris"] });
    expect(await everythingWritten(id)).toBe(written);
  });

  it("a new client with a flag left out gets the command's default for it: the ID as the name and the Claude Code redirects", async () => {
    const id = uniq("k9");
    expect(await given({ clientId: id })).toEqual({ change: "added" });
    expect(await resolveClient(pool(), id)).toMatchObject({ name: id, redirectUris: [...CLAUDE_CODE_REDIRECTS] });
    expect((await records(id))[0]).toMatchObject({ attrs: { change: "added", level: "A3" }, counts: { redirect_uris: 2 } });
  });

  // Kai N1: one generation bump per `changed` result, none for `unchanged`.
  it("each changed result raises the agent entry's generation once, and an unchanged one does not", async () => {
    const id = uniq("k9");
    await reg({ clientId: id, name: "K9 Tool" });
    await recordRedemption(pool(), k.keys.currentOrgId, await resolveClient(pool(), id), { audit: h.audit });
    const generation = async () => Number((await pool().query<{ generation: string }>("select generation from agents where client_id = $1", [id])).rows[0]?.generation);
    const g0 = await generation();
    await reg({ clientId: id, name: "K9 Tool" });
    expect(await generation()).toBe(g0);
    await given({ clientId: id, name: "Renamed" });
    expect(await generation()).toBe(g0 + 1);
    await reg({ clientId: id, name: "Renamed", redirectUris: ["https://app.example/cb"] });
    expect(await generation()).toBe(g0 + 2);
    // A client that never signed in has no entry to raise, and the command still succeeds.
    const fresh = uniq("k10");
    await reg({ clientId: fresh, name: "K10" });
    expect(await given({ clientId: fresh, name: "K10b" })).toMatchObject({ change: "changed" });
  });

  // TC-AUD-009 (e)
  it("a change of the redirect URIs to another host records `redirect_uris` and resets the entry at its next redemption (TC-AUD-009 e)", async () => {
    const id = uniq("k9");
    await reg({ clientId: id, name: "K9 Tool" });
    await recordRedemption(pool(), k.keys.currentOrgId, await resolveClient(pool(), id), { audit: h.audit });
    await pool().query("update agents set status = 'approved' where client_id = $1", [id]);
    await pool().query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [id]);

    expect(await reg({ clientId: id, name: "K9 Tool", redirectUris: ["http://127.0.0.1:9999/callback"] })).toEqual({ change: "changed", fields: ["redirect_uris"], kept: [] });
    const recs = await records(id);
    expect(recs[1]).toMatchObject({ attrs: { change: "changed", fields: "redirect_uris", level: "A3" }, counts: { redirect_uris: 1 } });
    expect((await notices(id)).filter((n) => n.kind === "client_changed").every((n) => n.client_fields === "redirect_uris")).toBe(true);

    await recordRedemption(pool(), k.keys.currentOrgId, await resolveClient(pool(), id), { audit: h.audit });
    expect((await pool().query("select status from agents where client_id = $1", [id])).rows).toEqual([{ status: "new" }]);
    expect((await pool().query("select 1 from agent_grants where client_id = $1", [id])).rowCount).toBe(0);
    expect((await pool().query("select actor_kind, attrs from audit_records where action = 'agent.status' and refs::text like $1", [`%"${id}"%`])).rows).toEqual([
      { actor_kind: "system", attrs: { change: "reset", status: "new", cause: "metadata_changed" } },
    ]);
  });

  it("a change of both the name and the URIs names both fields, sorted, and the record's level is the one after the change", async () => {
    const id = uniq("k9");
    await reg({ clientId: id, name: "K9 Tool" });
    expect(await reg({ clientId: id, name: "Other", redirectUris: ["https://app.example/cb"] })).toEqual({ change: "changed", fields: ["name", "redirect_uris"], kept: [] });
    expect((await records(id))[1]).toMatchObject({ attrs: { change: "changed", fields: "name+redirect_uris", level: "A4" } });
  });

  // TC-AUD-009 (f)
  it("with the audit append failing, a new client is not made and a change is not made, and nobody is told (TC-AUD-009 f)", async () => {
    const failing = { ...h.audit, append: () => Promise.reject(new AuditUnavailable("store")) } as unknown as Audit;
    const existing = uniq("k9");
    await reg({ clientId: existing, name: "K9 Tool" });
    const before = await everythingWritten(existing);
    const fresh = uniq("k10");
    await expect(reg({ clientId: fresh, name: "K10" }, failing)).rejects.toThrow(/audit log is unavailable/);
    await expect(reg({ clientId: existing, name: "Renamed" }, failing)).rejects.toThrow(/audit log is unavailable/);
    expect((await pool().query("select 1 from oauth_clients where client_id = $1", [fresh])).rowCount).toBe(0);
    expect((await pool().query("select client_name from oauth_clients where client_id = $1", [existing])).rows).toEqual([{ client_name: "K9 Tool" }]);
    expect(await everythingWritten(existing)).toBe(before);
    expect(await notices(fresh)).toHaveLength(0);
  });

  it("two commands at once for the same new client write exactly one record and one notice per admin (REQ-PRIN-035 item 3)", async () => {
    const id = uniq("k9");
    const results = await Promise.all([reg({ clientId: id, name: "K9 Tool" }), reg({ clientId: id, name: "K9 Tool" })]);
    expect(results.map((r) => r.change).sort()).toEqual(["added", "unchanged"]);
    expect(await records(id)).toHaveLength(1);
    expect(await notices(id)).toHaveLength(admins.length);
  });

  // TC-AUD-009 (a2): the log started, an admin account not yet made.
  it("refuses while no admin exists, naming first-run setup, and changes nothing (TC-AUD-009 a2)", async () => {
    await pool().query("update users set is_admin = false");
    try {
      await expect(reg({ clientId: "no-admin-yet", name: "K9" })).rejects.toThrow(/witan setup --admin/);
    } finally {
      await pool().query("update users set is_admin = true where person_id in (select p.id from persons p where p.person_handle = any($1))", [admins]);
    }
    expect((await pool().query("select 1 from oauth_clients where client_id = 'no-admin-yet'")).rowCount).toBe(0);
    expect(await records("no-admin-yet")).toHaveLength(0);
  });

  it("the notice says the client ID, whether it was registered or changed, which fields changed, and that the person who runs the server did it: never a name", () => {
    const at = new Date("2026-12-11T10:00:00Z");
    const base = { id: "n1", actorRole: "local_operator" as const, aboutSelf: true, createdAt: at, clientId: "notes-cli" };
    const registered = describeNotice({ ...base, kind: "client_registered" });
    expect(registered).toContain("notes-cli");
    expect(registered).toMatch(/registered/);
    expect(registered).toContain("the person who runs this server");
    const changed = describeNotice({ ...base, kind: "client_changed", clientFields: "name+redirect_uris" });
    expect(changed).toContain("notes-cli");
    expect(changed).toMatch(/display name and redirect URIs/);
    expect(changed).toContain("the person who runs this server");
    expect(describeNotice({ ...base, kind: "client_changed", clientFields: "auth_method" })).toMatch(/authentication method/);
  });

  it("the notice points to the `client.register` record in the audit log and says the person who runs the server can show the client's details, not to the agents page; a redirect change adds the consequence (decision #320)", () => {
    const base = { id: "n1", actorRole: "local_operator" as const, aboutSelf: true, createdAt: new Date("2026-12-11T10:00:00Z"), clientId: "notes-cli" };
    for (const n of [describeNotice({ ...base, kind: "client_registered" }), describeNotice({ ...base, kind: "client_changed", clientFields: "name" })]) {
      expect(n).toMatch(/audit log/);
      expect(n).toMatch(/the person who runs this server can show you the client's details/);
      expect(n).toMatch(/tell the person who runs this server/);
      expect(n).not.toMatch(/agents page/);
      expect(n).not.toMatch(/back to new/);
    }
    const moved = describeNotice({ ...base, kind: "client_changed", clientFields: "name+redirect_uris" });
    expect(moved).toMatch(/redirect host changed, its agent goes back to new at its next sign-in and needs approval again/);
    expect(moved).not.toMatch(/agents page/);
  });
});

describe("witan setup client: before first-run setup (TC-AUD-009 a)", () => {
  it("fails on a fresh deployment with a message that names first-run setup, and no client exists", async () => {
    const db = await startTestDb();
    try {
      const out: string[] = [];
      const code = await runSetupClientCommand(["--id", "k9", "--redirect", "http://127.0.0.1:8765/callback"], { cfg: db.cfg, clock: { now: () => new Date() }, out: (m) => out.push(m), err: (m) => out.push(m) });
      expect(code).toBe(EXIT.failed);
      expect(out.join("\n")).toMatch(/witan setup --admin/);
      expect((await db.pool.query("select 1 from oauth_clients")).rowCount).toBe(0);
    } finally {
      await db.stop();
    }
  });
});

describe("witan setup client: the command on a keyed, set-up deployment (Remy I3)", () => {
  let k: Keyed;
  let h: AuditHarness;
  const pool = () => k.db.pool;
  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    await createTestAccount({ pool: pool(), ring: k.ring, keys: k.keys, clock: k.clock }, { name: uniq("admin"), isAdmin: true });
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  const run = async (args: string[], cfg = k.db.cfg) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runSetupClientCommand(args, { cfg, clock: k.clock, out: (m) => out.push(m), err: (m) => err.push(m) });
    return { code, out: out.join("\n"), err: err.join("\n") };
  };
  const counts = async () => (await pool().query<{ r: string; n: string }>("select (select count(*) from audit_records where action = 'client.register') as r, (select count(*) from notices where client_id is not null) as n")).rows[0];

  it("registers with the owner's keys: exit 0, one record, a notice per admin; an unchanged re-run exits 0 and names the kept fields; a change names them too", async () => {
    const id = uniq("cmd");
    const added = await run(["--id", id, "--name", "Cmd Tool", "--redirect", "http://127.0.0.1:8765/callback"]);
    expect(added.code).toBe(EXIT.ok);
    expect(added.out).toContain(`client "${id}" registered`);
    const after = await counts();
    expect(Number(after?.r)).toBe(1);
    expect(Number(after?.n)).toBeGreaterThan(0);
    expect((await pool().query("select actor_kind from audit_records where action = 'client.register'")).rows).toEqual([{ actor_kind: "local_operator" }]);

    const same = await run(["--id", id]);
    expect(same.code).toBe(EXIT.ok);
    expect(same.out).toMatch(/nothing was changed/);
    expect(same.out).toMatch(/kept: display name, redirect URIs/);
    expect(await counts()).toEqual(after);

    const renamed = await run(["--id", id, "--name", "Cmd Tool v2"]);
    expect(renamed.code).toBe(EXIT.ok);
    expect(renamed.out).toContain("changed: display name");
    expect(renamed.out).toContain("kept: redirect URIs");
    expect(Number((await counts())?.r)).toBe(2);
  });

  it("refuses with exit 1 and writes nothing when the key file or the keyring cannot be used", async () => {
    const before = await counts();
    const r = await run(["--id", uniq("cmd"), "--name", "X"], { ...k.db.cfg, kekFile: "/nonexistent/witan-kek" });
    expect(r.code).toBe(EXIT.failed);
    expect(r.err).toMatch(/key file is missing/);
    expect(await counts()).toEqual(before);
  });
});

describe("witan setup client: strict arguments (fix round 3, item 4)", () => {
  it.each([
    ["an unknown flag", ["--id", "c", "--redirects", "https://a.test/cb"]],
    ["a misspelt flag", ["--id", "c", "--nmae", "X"]],
    ["a positional argument", ["--id", "c", "extra"]],
    ["--id without a value", ["--id"]],
    ["--id followed by another flag", ["--id", "--name", "X"]],
    ["--name without a value", ["--id", "c", "--name"]],
    ["--name with an empty value", ["--id", "c", "--name", ""]],
    ["--redirect without a value (it must not fall back to the defaults)", ["--id", "c", "--redirect"]],
    ["--redirect followed by another flag", ["--id", "c", "--redirect", "--name", "X"]],
    ["--id given twice", ["--id", "a", "--id", "b"]],
    ["--name given twice", ["--id", "c", "--name", "A", "--name", "B"]],
  ])("refuses %s", (_n, argv) => {
    expect(() => parseClientArgs(argv)).toThrow(SetupRefused);
  });

  it("parses the command line, leaving an omitted flag omitted", () => {
    expect(parseClientArgs(["--id", "claude-code"])).toEqual({ clientId: "claude-code" });
    expect(parseClientArgs(["--id", "x", "--name", "X App", "--redirect", "https://a.test/cb", "--redirect", "https://b.test/cb"])).toEqual({
      clientId: "x",
      name: "X App",
      redirectUris: ["https://a.test/cb", "https://b.test/cb"],
    });
    expect(() => parseClientArgs([])).toThrow(SetupRefused);
    // An omitted flag stays omitted: the defaults apply only when the client is new, and the transaction decides that (decision #320).
    expect(parseClientArgs(["--id", "c", "--name", "N"])).toEqual({ clientId: "c", name: "N" });
    expect(parseClientArgs(["--id", "c", "--redirect", "https://a.test/cb"])).toEqual({ clientId: "c", redirectUris: ["https://a.test/cb"] });
    // A repeated --redirect is one URI (Remy N3).
    expect(parseClientArgs(["--id", "c", "--redirect", "https://a.test/cb", "--redirect", "https://a.test/cb"]).redirectUris).toEqual(["https://a.test/cb"]);
  });
});
