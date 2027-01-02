// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 19: the integrity alerts page and the notice-name hook (wireframes 16 and 17; REQ-ADM-050, 051, REQ-CRYPT-130, REQ-PRIN-026 exception 2). Against in-memory fakes.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AdminResult, AlertView } from "../../../src/admin/api.js";
import { registerAdmin } from "../../../src/web/admin/index.js";
import { adminNoticeLink, adminNoticeText, hasAdminWording, holderNoticeText } from "../../../src/web/admin/notice-names.js";
import { ACTOR, makeApp, textOf, type Harness, type Over } from "./harness.js";
import { H, hiddenOf } from "./fixtures.js";

let h: Harness | undefined;
afterEach(async () => void (await h?.close()));
const app = async (over: Over): Promise<Harness> => (h = await makeApp(registerAdmin, over));
const alert = (id: string, over: Partial<AlertView> = {}): AlertView => ({ id: id as never, kind: "person_record", firstAt: "2026-12-06T08:00:00Z", lastAt: "2026-12-06T10:00:00Z", count: 3, seen: false, ...over });
const list = (alerts: AlertView[], extra: Record<string, unknown> = {}) => app({ alerts: { list: vi.fn(async () => alerts), ...extra } as never });
const person = { type: "person", account: { handle: H.carol, unreadable: true } } as const;

describe("alerts page (wireframe 17)", () => {
  it("empty: the text for the last 90 days", async () => {
    const a = await list([]);
    expect(textOf((await a.get("/admin/alerts", "admin")).body)).toContain("No integrity alerts in the last 90 days.");
  });

  it("two sections, newest by last time first; an unreadable account shows its reference in groups of four and links to the account", async () => {
    const a = await list([
      alert("A1", { kind: "audit_chain", subject: { type: "audit_seq", seq: 731 }, count: 1, lastAt: "2026-12-06T06:12:00Z", firstAt: "2026-12-06T06:12:00Z" }),
      alert("A2", { subject: person, live: "holds" }),
      alert("A3", { kind: "group_name", subject: { type: "group", group: { id: "G1" as never, name: null, shortRef: "m2tt", members: 2, sameName: false } }, seen: true, live: "cleared", count: 1 }),
    ]);
    const r = await a.get("/admin/alerts", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Not seen by you");
    expect(t).toContain("Seen by you");
    expect(t.indexOf("An account record could not be opened")).toBeLessThan(t.indexOf("The audit log failed its check at record 731."));
    expect(t.indexOf("Seen by you")).toBeGreaterThan(t.indexOf("record 731"));
    expect(t).toContain("An account record could not be opened (reference CARO L9QX A2BH D4TR W6YJ). The account cannot sign in.");
    expect(t).toContain("Still the case. Happened 3 times. First on");
    expect(t).toContain("Records may have been changed or removed outside Witan.");
    expect(t).toContain("A group name could not be opened (group ref m2tt). Its members and access are not affected. You can give it a name again.");
    expect(t).toContain("No longer the case. Happened once, on");
    expect(r.body).toContain(`href="/admin/accounts/${H.carol}"`);
    expect(r.body).toContain('href="/admin/groups/G1"');
    expect(r.body).toContain('href="/admin/audit"');
    expect(t).toContain("Alerts stay listed for 90 days after they last happened.");
  });

  it("a scope name alert says how to fix it on the Scopes page and links there (Uma S2)", async () => {
    const r = await (await list([alert("S1", { kind: "scope_name", count: 1 })])).get("/admin/alerts", "admin");
    expect(textOf(r.body)).toContain(
      "A scope name could not be opened, so notes that need to show it are hidden. On the Scopes page it is listed as Unknown scope: open it and give it its name again. This can mean the database was changed outside Witan, so also tell the person who runs the server.",
    );
    expect(r.body).toMatch(/<a href="\/admin\/scopes">Open scopes<\/a>/);
  });

  it("a note that does not match its record has its own text, because a deleted note does not come back (REQ-CRYPT-130)", async () => {
    const a = await list([alert("M1", { kind: "item_row_mismatch", count: 2 })]);
    const r = await a.get("/admin/alerts", "admin");
    const t = textOf(r.body);
    expect(t).toContain("If somebody deleted it, the delete is not finished: its key still exists, and Witan tries again every hour.");
    expect(t).not.toContain("hidden from everyone until this is fixed");
    expect(r.body).toContain('aria-label="Mark as seen: note does not match its record"');
    const old = textOf((await (await list([alert("M2", { kind: "item_auth_failed", count: 1 })])).get("/admin/alerts", "admin")).body);
    expect(old).toContain("A stored note could not be opened.");
  });

  it("an alert about a note shows no reference and no link; the passkey alert names the account only when it has one", async () => {
    const a = await list([
      alert("N1", { kind: "item_unwrap", count: 4 }),
      alert("N2", { kind: "status_scope", count: 1 }),
      alert("P1", { kind: "passkey_counter", subject: person }),
      alert("P2", { kind: "passkey_counter", count: 1 }),
      alert("D1", { kind: "directory_plaintext", count: 1 }),
      alert("R1", { kind: "read_audit", count: 1 }),
      alert("E1", { kind: "erasure_log_behind", count: 1 }),
      alert("E2", { kind: "erasure_log_ahead", count: 1 }),
      alert("E3", { kind: "erasure_log_replaced", count: 1 }),
    ]);
    const r = await a.get("/admin/alerts", "admin");
    const t = textOf(r.body);
    expect(t).toContain("A stored note could not be opened. It is hidden from everyone until this is fixed.");
    expect(t).toContain("Witan found a note in a state that only a change outside Witan can cause. Nobody can see it.");
    expect(t).toContain("A passkey of the account CARO L9QX A2BH D4TR W6YJ reported an older use count than before. It may have been copied.");
    expect(t).toContain("A passkey reported an older use count than before. It may have been copied.");
    // Task 5: plaintext directory columns after an upgrade have their own text, not the keyring's.
    expect(t).toContain("After the last upgrade, some account data was still found stored without encryption.");
    expect(t).not.toContain("could not open the key that protects this organisation");
    expect(t).toContain("A record of who opened which notes could not be opened. It may have been changed. Ask the person who runs the server to look at it.");
    expect(t).toContain("Witan keeps a list of deleted notes in a file outside the database. That file is missing, or it has not been up to date for more than an hour.");
    expect(t).toContain(
      "The file with the list of deleted notes has a delete that the database does not know. The database was probably put back from an older backup, so a note that somebody deleted may be readable again. Tell the person who runs the server now. A restore with that file puts it right. Until then, nobody should delete a note, because that makes the restore harder.",
    );
    expect(t).toContain(
      "The file with the list of deleted notes was damaged, or it belongs to another Witan server. Witan kept it under another name and wrote a new one from the database. Tell the person who runs the server. If the database was put back from an older backup, a note that somebody deleted may be readable again. If two servers use the same folder, each needs its own.",
    );
    expect(r.body).toContain('aria-label="Mark as seen: list of deleted notes was damaged or not ours"');
    const cards = r.body.split('<div class="block">');
    const note = cards.find((c) => c.includes("A stored note"))!;
    expect(note).not.toMatch(/reference|<a href/);
  });

  it("each Mark as seen is its own CSRF post named for its alert; a seen alert has none; an unknown kind still lists", async () => {
    const a = await list([alert("A1"), alert("A2", { kind: "audit_chain", subject: { type: "audit_seq", seq: 7 } }), alert("A3", { seen: true }), alert("Z9", { kind: "something_new" })]);
    const r = await a.get("/admin/alerts", "admin");
    expect(r.body).toContain('aria-label="Mark as seen: account record could not be opened"');
    expect(r.body).toContain('aria-label="Mark as seen: audit log failed its check"');
    expect(r.body.match(/Mark as seen<\/button>/g)?.length).toBe(3);
    expect(hiddenOf(r.body, "/admin/alerts/seen", "alert")).toBe("A1");
    expect(textOf(r.body)).toContain("has no description for. Tell the person who runs the server.");
  });

  it("marking as seen needs CSRF, calls the service with no token, and comes back with the done line", async () => {
    const markSeen = vi.fn(async () => ({ kind: "done", line: "alert_seen" }) as AdminResult<never>);
    const a = await list([alert("A1")], { markSeen });
    const p = await a.post("/admin/alerts/seen", { alert: "A1" }, "admin");
    expect(markSeen).toHaveBeenCalledWith(ACTOR, "A1");
    expect(p.headers["location"]).toBe("/admin/alerts?done=alert_seen");
    expect(textOf((await a.get("/admin/alerts?done=alert_seen", "admin")).body)).toContain("Marked as seen. Other administrators still see it.");
    expect((await a.post("/admin/alerts/seen", {}, "admin")).status).toBe(403);
    expect((await a.post("/admin/alerts/seen", { alert: "A1" }, "member")).status).toBe(403);
    expect((await a.get("/admin/alerts", "member")).status).toBe(403);
  });
});

describe("named notices for an administrator (wireframe 16)", () => {
  const at = new Date("2026-12-06T09:10:00Z");
  it("names the account, once, in the third person with no pronoun, and links with the name", () => {
    const carol = { handle: H.carol, name: "carol" };
    expect(adminNoticeText("recovery_used", carol, at)).toBe("A recovery code was used to sign in to carol's account on 6 December 2026 at 09:10\u00a0UTC. If the person did not expect this, someone else may know the password. Turn the account off first, then reset its second factors.");
    expect(adminNoticeText("setup_completed", carol, at)).toBe("carol set up the account on 6 December 2026 at 09:10\u00a0UTC.");
    expect(adminNoticeText("admin_granted", carol, at)).toBe("carol was made an administrator on 6 December 2026 at 09:10\u00a0UTC.");
    expect(adminNoticeText("password_reenabled", carol, at)).toBe("Password sign-in was turned back on for carol on 6 December 2026 at 09:10\u00a0UTC.");
    expect(String(adminNoticeLink(carol))).toContain(`href="/admin/accounts/${H.carol}"`);
    expect(String(adminNoticeLink(carol))).toContain("Open carol&#39;s account");
    for (const k of ["recovery_used", "factors_reset", "setup_completed", "account_disabled"]) expect(adminNoticeText(k, carol, at)).not.toMatch(/\b(her|his|their|she|he|they)\b/i);
  });

  it("an account whose record cannot be opened is named as such with a plain link, never by a guessed name", () => {
    const gone = { handle: H.carol, name: null };
    expect(adminNoticeText("recovery_used", gone, at)).toContain("an account whose record cannot be opened");
    expect(String(adminNoticeLink(gone))).toContain("Open the account");
  });

  it("the holder's own notices of slice 3 and the kinds with wording", () => {
    expect(holderNoticeText("signed_out_everywhere", at)).toBe("You were signed out everywhere by an administrator on 6 December 2026 at 09:10\u00a0UTC.");
    expect(holderNoticeText("account_enabled", at)).toBe("Your account was turned back on by an administrator on 6 December 2026 at 09:10\u00a0UTC.");
    expect(holderNoticeText("account_disabled", at)).toBe("Your account was turned off by an administrator on 6 December 2026 at 09:10\u00a0UTC.");
    expect(holderNoticeText("unknown_kind", at)).toBe("");
    expect(hasAdminWording("recovery_used")).toBe(true);
    expect(hasAdminWording("nope")).toBe(false);
  });
});
