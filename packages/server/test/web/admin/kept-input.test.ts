// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Every admin form that keeps input, through the real pages and the real services (REQ-ADM-003, REQ-ADM-005 item 6, REQ-SEC-049): the page tests beside
// this one fake the services, so they cannot see a page that hands the shared check another form's token, or none.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AdminActor, AgentRef } from "../../../src/admin/api.js";
import { DraftStore } from "../../../src/admin/drafts.js";
import { buildAdminServices, type AdminServiceDeps } from "../../../src/admin/services.js";
import { recordRedemption } from "../../../src/agents/registry.js";
import { createSigner } from "../../../src/oauth/signer.js";
import { registerAdmin } from "../../../src/web/admin/index.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../../helpers/factors.js";
import { FRESH, makeApp, textOf, type Harness } from "./harness.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;
let w: FactorWorld;
let d: AdminServiceDeps;
/** An admin whose session is not fresh, and two who are: one to work with and one who changes things meanwhile. */
let slow: Harness;
let fast: Harness;
let other: Harness;

async function appFor(fresh: boolean): Promise<Harness> {
  const handle = await w.mkUser(uniq("adm"), { admin: true });
  await w.bindTotp(handle);
  const s = await w.sessions.createPageSession(handle, { factorKind: "totp", ...(fresh ? { secondFactorAt: w.clock.now() } : {}) });
  const actor = { handle, pageSessionId: s.id } as AdminActor;
  return makeApp(registerAdmin, {
    ...buildAdminServices(d),
    access: async () => ({ kind: "admin", actor }),
    banners: async () => ({ testBuild: false }) as never,
    changeStatus: async () => FRESH as never,
  });
}

beforeAll(async () => {
  w = await startFactorWorld();
  await w.boot({ throttle: NO_WAIT });
  const signer = await createSigner({ keys: w.k.keys, ring: w.ring, clock: w.clock, log: () => undefined, reloadMs: 0 } as never);
  d = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: (h: never) => w.guard.totpDisabled(h), sessions: w.sessions, cfg: w.k.db.cfg, drafts: new DraftStore(w.clock), signer } as never;
  slow = await appFor(false);
  fast = await appFor(true);
  other = await appFor(true);
});
afterAll(async () => {
  for (const h of [slow, fast, other]) await h?.close();
  await w?.stop();
});

const attr = (tag: string, n: string): string | undefined => new RegExp(` ${n}="([^"]*)"`).exec(tag)?.[1];
/** The fields of the form that posts to `action`, as a browser without script sends them; none when the page has no such form. */
function fields(body: string, action: string): Record<string, string> {
  const form = body.split("<form ").slice(1).map((x) => x.split("</form>")[0] as string).find((x) => x.includes(`action="${action}"`)) ?? "";
  const out: Record<string, string> = {};
  for (const [tag] of form.matchAll(/<input [^>]*>/g)) {
    const n = attr(tag, "name");
    if (!n || n === "csrf" || (["checkbox", "radio"].includes(attr(tag, "type") ?? "") && !/ checked/.test(tag))) continue;
    out[n] = attr(tag, "value") ?? "";
  }
  for (const m of form.matchAll(/<select [^>]*name="([^"]*)"[^>]*>([\s\S]*?)<\/select>/g)) out[m[1] as string] = /<option value="([^"]*)" selected/.exec(m[2] as string)?.[1] ?? "";
  return out;
}

/** Opens `page`, fills in `over` and submits the form that posts to `action`. */
const send = async (h: Harness, page: string, over: Record<string, string>, action = page) => h.post(action, { ...fields((await h.get(page, "admin")).body, action), ...over }, "admin");
const meanwhile = async (page: string, over: Record<string, string>, action = page): Promise<void> => {
  const r = await send(other, page, over, action);
  expect(r.status, textOf(r.body)).toBe(303);
};
const made = async (path: string, name: string): Promise<string> => /\/([^/?]+)(\?|$)/.exec(String((await send(other, path, { name })).headers["location"]))?.[1] as string;
const redeem = (host: string, redirect: string) =>
  recordRedemption(w.k.db.app, w.k.keys.currentOrgId, { clientId: `https://${host}/client.json`, name: "Claude", redirectUris: [redirect], host, source: "cimd", tokenEndpointAuthMethod: "none" } as never, { audit: w.audit.audit, now: w.clock.now() } as never);
const agent = async (redirect?: string): Promise<{ host: string; ref: AgentRef }> => {
  const host = `${uniq("c")}.example`;
  await redeem(host, redirect ?? `https://${host}/cb`);
  return { host, ref: (await w.k.db.pool.query<{ ref: AgentRef }>("select ref from agents where client_id = $1", [`https://${host}/client.json`])).rows[0]?.ref as AgentRef };
};

interface Form {
  page: string;
  action?: string;
  /** Shows the form, where the page alone does not. */
  open?: (h: Harness) => Promise<{ body: string }>;
  entry: Record<string, string>;
  /** Of `entry`, what is never kept. */
  notKept?: string;
  /** What turns the entry into one with a field error, on a form that has one. */
  bad?: Record<string, string>;
  /** Another admin, or the agent, changes what the form is about. */
  change: () => Promise<unknown>;
}
let hours = 12;
const rotate = () => meanwhile("/admin/settings/keys/rotate", { reason: "precaution" });
const FORMS: [string, () => Promise<Form>][] = [
  ["group rename", async () => { const page = `/admin/groups/${await made("/admin/groups/new", uniq("G"))}/rename`; return { page, entry: { name: uniq("Mine") }, bad: { name: "" }, change: () => meanwhile(page, { name: uniq("Theirs") }) }; }],
  ["add people", async () => {
    const page = `/admin/groups/${await made("/admin/groups/new", uniq("G"))}`;
    const term = uniq("u");
    const handle = await w.mkUser(term);
    return { page, action: `${page}/members`, open: (h) => h.post(`${page}/search`, { term }, "admin"), entry: { [`p__${handle}`]: "1" }, bad: { [`p__${handle}`]: "" }, change: () => meanwhile(`${page}/rename`, { name: uniq("Theirs") }) };
  }],
  ["scope rename", async () => { const page = `/admin/scopes/${await made("/admin/scopes/new", uniq("S"))}/rename`; return { page, entry: { name: uniq("Mine") }, bad: { name: "" }, change: () => meanwhile(page, { name: uniq("Theirs") }) }; }],
  ["scope describe", async () => { const page = `/admin/scopes/${await made("/admin/scopes/new", uniq("S"))}/describe`; return { page, entry: { description: uniq("Mine") }, change: () => meanwhile(page, { description: uniq("Theirs") }) }; }],
  ["roles", async () => { const a = `/admin/accounts/${await w.mkUser(uniq("u"))}`; return { page: `${a}/roles`, entry: { admin: "1" }, change: () => meanwhile(`${a}/turn-off`, {}) }; }],
  ["reset", async () => {
    const h = await w.mkUser(uniq("u"));
    await w.bindTotp(h);
    const a = `/admin/accounts/${h}`;
    return { page: `${a}/reset`, entry: { reason: "factors_lost", tick: "1" }, notKept: "tick", bad: { tick: "" }, change: () => meanwhile(`${a}/roles`, { admin: "1" }) };
  }],
  ["window", async () => ({ page: "/admin/settings", action: "/admin/settings/window", entry: { window_hours: "11" }, bad: { window_hours: "99" }, change: () => meanwhile("/admin/settings", { window_hours: String(hours++) }, "/admin/settings/window") })],
  ["organisation name", async () => ({ page: "/admin/settings/name", entry: { name: "Mine Ltd" }, bad: { name: "" }, change: () => meanwhile("/admin/settings/name", { name: uniq("Theirs ") }) })],
  ["replace key", async () => ({ page: "/admin/settings/keys/rotate", entry: { reason: "staff_change" }, bad: { reason: "" }, change: rotate })],
  ["revoke key", async () => ({ page: `/admin/settings/keys/${(await w.ring.signingKeyRows()).find((r) => r.state === "current")?.kid}/revoke`, entry: { reason: "staff_change" }, bad: { reason: "" }, change: rotate })],
  ["approve agent", async () => { const { ref, host } = await agent(); return { page: `/admin/agents/${ref}/approve`, entry: { access: "choose", "c__org.read": "allow" }, change: () => redeem(host, "https://moved.example/cb") }; }],
  ["agent access", async () => {
    const { ref } = await agent();
    await meanwhile(`/admin/agents/${ref}/approve`, {});
    const page = `/admin/agents/${ref}/access`;
    return { page, entry: { "c__org.read": "allow" }, change: () => meanwhile(page, { "c__org.read": "deny" }) };
  }],
];

/** The forms whose every submission is read: they have no field to correct. */
const NO_FIELD_ERROR = ["scope describe", "roles", "approve agent", "agent access"];

const CHANGED = "changed while you were looking at it";
const shows = (body: string, action: string, entry: Record<string, string>): boolean => Object.entries(entry).every(([k, v]) => fields(body, action)[k] === v);

describe("every form that keeps input, on the real pages and services", () => {
  it.each(FORMS)("%s: a step-up gives the entries back while the object is unchanged, and says so when it changed", async (_name, make) => {
    const f = await make();
    const action = f.action ?? f.page;
    const { [f.notKept ?? ""]: _never, ...kept } = f.entry;
    const first = await (f.open?.(slow) ?? slow.get(f.page, "admin"));
    const up = await slow.post(action, { ...fields(first.body, action), ...f.entry }, "admin");
    expect(String(up.headers["location"]), textOf(up.body)).toContain("/stepup?return_to=");
    const returned = `${f.page}?draft=${/draft=([^&]*)/.exec(String(up.headers["location"]))?.[1]}&stepped=1`;
    const back = await slow.get(returned, "admin");
    expect(textOf(back.body)).toContain("You confirmed it is you");
    expect(shows(back.body, action, kept)).toBe(true);
    await f.change();
    const moved = await slow.get(returned, "admin");
    expect(textOf(moved.body)).toContain(CHANGED);
    expect(textOf(moved.body)).not.toContain("You confirmed it is you");
    expect(shows(moved.body, action, kept)).toBe(false);
  });

  it.each(FORMS.filter(([name]) => !NO_FIELD_ERROR.includes(name)))("%s: a field error on a form whose object changed answers as stale at once, and the form shown then can be saved (REQ-SEC-049)", async (_name, make) => {
    const f = await make();
    const action = f.action ?? f.page;
    const opened = async () => fields((await (f.open?.(fast) ?? fast.get(f.page, "admin"))).body, action);
    const filled = (from: Record<string, string>, over: Record<string, string>) => Object.fromEntries(Object.entries({ ...from, ...over }).filter(([k, v]) => v !== "" || k === "name"));
    // Nothing changed: the field error alone.
    const plain = await fast.post(action, filled(await opened(), { ...f.entry, ...f.bad }), "admin");
    expect(plain.status, textOf(plain.body)).toBe(400);
    expect(textOf(plain.body)).not.toContain(CHANGED);
    const mine = await opened();
    await f.change();
    // Stale at once: no error to correct on a form that can no longer be saved, the current details, and a form whose next save works.
    const bad = await fast.post(action, filled(mine, { ...f.entry, ...f.bad }), "admin");
    expect(bad.status).toBe(409);
    expect(textOf(bad.body)).toContain(CHANGED);
    expect(textOf(bad.body)).not.toContain("There is a problem");
    expect(shows(bad.body, action, f.entry)).toBe(false);
    const save = await fast.post(action, filled(fields(bad.body, action), f.entry), "admin");
    expect(save.status, textOf(save.body)).toBe(303);
  });
});

// Not in the table above: the form for a new scope is about no object, so nothing it is about can change; only the chosen group can go away.
describe("a new scope and its chosen group (#180)", () => {
  const page = "/admin/scopes/new";
  const GONE = "The group you chose no longer exists. Choose another one.";
  it("keeps the choice across a step-up; a group removed meanwhile is named as gone, on the way back and on a save, which saves nothing", async () => {
    const group = await made("/admin/groups/new", uniq("G"));
    const stepUp = async (entry: Record<string, string>) => {
      const up = await send(slow, page, entry);
      return () => slow.get(`${page}?draft=${/draft=([^&]*)/.exec(String(up.headers["location"]))?.[1]}&stepped=1`, "admin");
    };
    for (const choice of [group, "new:same-name", ""]) {
      const entry = { name: uniq("S"), description: "Deals", group: choice };
      const back = await (await stepUp(entry))();
      expect(textOf(back.body)).toContain("You confirmed it is you");
      expect(shows(back.body, page, entry), choice).toBe(true);
      expect(textOf(back.body)).not.toContain(GONE);
    }
    const entry = { name: uniq("S"), description: "Deals", group };
    const reopen = await stepUp(entry);
    const opened = fields((await fast.get(page, "admin")).body, page);
    await meanwhile(`/admin/groups/${group}/delete`, {});
    const back = await reopen();
    expect(textOf(back.body)).toContain(GONE);
    expect(shows(back.body, page, { ...entry, group: "" })).toBe(true);
    const count = async () => (await w.k.db.pool.query("select count(*)::int as n from scopes")).rows[0];
    const before = await count();
    const saved = await fast.post(page, { ...opened, ...entry }, "admin");
    expect(saved.status).toBe(400);
    expect(textOf(saved.body)).toContain(GONE);
    expect(shows(saved.body, page, { ...entry, group: "" })).toBe(true);
    expect(await count()).toEqual(before);
  });
});

describe("'Go back and change it' on the approval warning", () => {
  it("brings every entry back, a Deny included, and only while the agent is unchanged (REQ-ADM-042, REQ-ADM-005 item 6)", async () => {
    // A web address on this computer is A3 or A4, which is what the warning is about.
    const { ref, host } = await agent("http://localhost:9000/cb");
    const page = `/admin/agents/${ref}/approve`;
    const entry = { access: "choose", "c__org.read": "allow", "c__groups.read": "deny", "c__private.delete": "unset" };
    const warned = await send(fast, page, entry);
    expect(textOf(warned.body)).toContain("On shared scopes, this will allow: Read in Organisation Warning:");
    const link = (body: string): string => /<a [^>]*href="([^"]*)"[^>]*>Go back and change it/.exec(body)?.[1] as string;
    const back = await fast.get(link(warned.body), "admin");
    expect(shows(back.body, page, entry), JSON.stringify(fields(back.body, page))).toBe(true);
    expect(textOf(back.body)).not.toContain("You confirmed it is you");
    // The form that came back is a form like any other: it is warned about again, and the way back works again.
    const again = await fast.post(page, { ...fields(back.body, page), "c__org.propose": "allow" }, "admin");
    expect(shows((await fast.get(link(again.body), "admin")).body, page, { ...entry, "c__org.propose": "allow" })).toBe(true);
    await redeem(host, "http://localhost:9001/cb");
    const moved = await fast.get(link(again.body), "admin");
    expect(textOf(moved.body)).toContain(CHANGED);
    expect(shows(moved.body, page, entry)).toBe(false);
  });
});
