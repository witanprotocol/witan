// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-035 (spec/security/conformance-cases.md; REQ-SEC-007, 065, 067), written from the spec text: the signing key actions on the admin page and in the
// setup CLI. Runs on D8, from its own first-run setup on the copy of the empty store, so it needs nothing of the cases before it. The clock moves in (g) only,
// which therefore runs last.
import { beforeAll, describe, expect, it } from "vitest";
import { outcomeOf } from "../admin-driver.js";
import { DEFAULT_CLIENT, type AuditRecordOut, type ServerAdapter } from "../adapter.js";
import { FIXTURE_DIRECTORY } from "../fixture.js";
import { notBuilt } from "./support.js";
import type { World } from "./world.js";

const ADMIN = "dave";
const REASON = "precaution";

export function signingKeyCases(a: ServerAdapter, w: World): void {
  const jwks = async (): Promise<string[]> => {
    const meta = (await (await a.request("/.well-known/oauth-authorization-server")).json()) as { jwks_uri: string };
    return ((await (await fetch(meta.jwks_uri)).json()) as { keys: { kid: string }[] }).keys.map((k) => k.kid);
  };
  const kidOf = (token: string): string => (JSON.parse(Buffer.from(token.split(".")[0] as string, "base64url").toString("utf8")) as { kid: string }).kid;
  const token = async (): Promise<string> => (await a.signIn("alice", DEFAULT_CLIENT)).access_token;
  /** The status the MCP endpoint answers a request with this token. */
  const present = async (t: string): Promise<number> =>
    (
      await a.request("/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${t}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      })
    ).status;
  const keyRow = async (kid: string): Promise<string> => (await a.sql("keyring", `select state || ' ' || (sealed_private is null) from signing_keys where kid = '${kid}'`)).trim();
  const records = async (): Promise<AuditRecordOut[]> => (await a.auditExport()).records.filter((r) => String(r["action"]).startsWith("signing_key."));
  /** The key IDs a record refers to, by role. */
  const kids = (r: AuditRecordOut): Record<string, string> => Object.fromEntries((r["refs"] as { id: string; role: string }[]).map((x) => [x.role, x.id]));

  interface Surface {
    rotate(): Promise<void>;
    revoke(kid: string): Promise<void>;
  }
  const page: Surface = {
    async rotate() {
      const r = await a.admin.rotateKey(await a.admin.fresh(ADMIN), REASON);
      expect(outcomeOf(r.out), r.out.text.slice(0, 200)).toBe("ok");
    },
    async revoke(kid) {
      const r = await a.admin.revokeKey(await a.admin.fresh(ADMIN), kid, REASON);
      expect(outcomeOf(r.out), r.out.text.slice(0, 200)).toBe("ok");
    },
  };
  const command = async (args: string[]): Promise<void> => {
    const r = await a.operator("witan", [...args, "--reason", REASON]);
    expect(r.code, `${r.stdout}${r.stderr}`).toBe(0);
  };
  const cli: Surface = { rotate: () => command(["keys", "rotate"]), revoke: (kid) => command(["keys", "revoke", kid]) };

  /** Steps (a) to (e): every check follows the action's report of success at once, with no wait of the harness's own. */
  const steps = async (s: Surface): Promise<void> => {
    const T1 = await token();
    const k1 = kidOf(T1);
    // (a)
    await s.rotate();
    const T2 = await token();
    const k2 = kidOf(T2);
    expect(k2, "(a) T2 is signed with a new key").not.toBe(k1);
    expect(await jwks(), "(a) the set lists k1 and k2").toEqual(expect.arrayContaining([k1, k2]));
    // (b)
    expect(await present(T1), "(b) T1 succeeds").toBe(200);
    // (c)
    await s.revoke(k1);
    expect(await jwks(), "(c) the set no longer lists k1").not.toContain(k1);
    expect(await present(T1), "(c) T1").toBe(401);
    expect(await present(T2), "(c) T2").toBe(200);
    expect(await keyRow(k1), "(c) k1's private part is destroyed").toBe("destroyed true");
    // (d)
    await a.stopServer();
    expect((await a.startServer()).listening).toBe(true);
    expect(await jwks(), "(d) after a restart").not.toContain(k1);
    expect(await present(T1), "(d) T1").toBe(401);
    // (e)
    await s.revoke(k2);
    const after = await jwks();
    const T3 = await token();
    const k3 = kidOf(T3);
    expect(after, "(e) the set lists a new key and not k2").not.toContain(k2);
    expect(after, "(e) the set lists k3").toContain(k3);
    expect(k3, "(e) T3 is not signed with the revoked key").not.toBe(k2);
    expect(await present(T2), "(e) T2").toBe(401);
    expect(await present(T3), "(e) T3").toBe(200);
  };

  describe("TC-AUTH", () => {
    describe("TC-AUTH-035 signing-key rotation and compromise", () => {
      beforeAll(async () => {
        await a.resetTo("migrated");
        const setup = await a.runSetup("conformance-setup-admin", "conformance-setup-password");
        expect(setup.exitCode, setup.output).toBe(0);
        expect((await a.startServer()).listening).toBe(true);
        w.forget();
        await a.seedDirectory(FIXTURE_DIRECTORY);
        a.accounts.forget(ADMIN);
        const first = await a.accounts.signIn(ADMIN, { factor: "none" });
        await a.accounts.enrolTotp(first.browser, ADMIN);
      }, 600_000);

      it("TC-AUTH-035 (a) to (e) admin page", { timeout: 600_000 }, async () => {
        await steps(page);
      });
      it("TC-AUTH-035 (a) to (e) setup CLI", { timeout: 600_000 }, async () => {
        const before = (await records()).length;
        await steps(cli);
        const added = (await records()).slice(before);
        expect(added.map((r) => [r["action"], r["actor_kind"]])).toEqual([
          ["signing_key.rotate", "local_operator"],
          ["signing_key.revoke", "local_operator"],
          ["signing_key.revoke", "local_operator"],
        ]);
      });
      notBuilt("TC-AUTH-035 (f)", "witan restore does not replace the signing keys, so a restored backup brings revoked keys back (REQ-SEC-065 item 4, REQ-CRYPT-115, slice 5)");
      it("TC-AUTH-035 (g) controls, admin page", { timeout: 600_000 }, async () => {
        const handle = await w.handle(ADMIN);
        const keyLog = async (from: number): Promise<{ event: string; key_id: string; at: string; detail: { actor?: string }; id: number }[]> =>
          JSON.parse((await a.sql("keyring", `select coalesce(json_agg(t order by t.id), '[]') from (select id, event, key_id, at, detail from key_log where event like 'signing_key%' and id > ${String(from)}) t`)).trim()) as never;
        const mark = (await keyLog(0)).at(-1)?.id ?? 0;
        const before = (await records()).length;
        const current = async (): Promise<string> => (await a.sql("keyring", "select kid from signing_keys where state = 'current'")).trim();

        // A session outside the freshness window of REQ-SEC-027 is refused, for each action, and changes no key.
        const stale = (await a.accounts.signIn(ADMIN, { factor: "totp" })).browser;
        await a.setClock(new Date(a.serverNow().getTime() + ((await a.limits()).freshnessSeconds + 1) * 1000));
        const k = await current();
        const set = await jwks();
        expect(outcomeOf((await a.admin.rotateKey(stale, REASON)).out), "a stale rotation").toBe("stepup");
        expect(outcomeOf((await a.admin.revokeKey(stale, k, REASON)).out), "a stale revocation").toBe("stepup");
        expect(await current()).toBe(k);
        expect(await jwks()).toEqual(set);
        expect((await records()).length, "no record of a refused attempt").toBe(before);
        expect(await keyLog(mark)).toEqual([]);

        // Every successful action is in both logs with the acting admin's handle, the key IDs and the time.
        await page.rotate();
        const next = await current();
        await page.revoke(k);
        const added = (await records()).slice(before);
        expect(added.map((r) => [r["action"], r["actor_kind"], r["actor"]])).toEqual([
          ["signing_key.rotate", "person", handle],
          ["signing_key.revoke", "person", handle],
        ]);
        expect(added.map(kids)).toEqual([{ retired: k, new: next }, { revoked: k }]);
        const entries = await keyLog(mark);
        expect(entries.map((e) => [e.event, e.key_id, e.detail.actor])).toEqual([
          ["signing_key_retired", k, handle],
          ["signing_key_created", next, handle],
          ["signing_key_revoked", k, handle],
        ]);
        for (const at of [...added.map((r) => String(r["time"])), ...entries.map((e) => e.at)]) expect(Math.abs(Date.parse(at) - a.serverNow().getTime()), `the time ${at}`).toBeLessThan(120_000);
      });
      notBuilt("TC-AUTH-035 (g2)", "the key lifecycle log entry of a command holds no reason (REQ-SEC-067 item 1)");
    });
  });
}
