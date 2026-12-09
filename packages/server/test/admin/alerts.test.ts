// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The alerts screen's read model (REQ-ADM-051, REQ-CRYPT-130 items 1, 5 and 6, plan Task 5): a version alert shows no subject and its data holds no version
// ID, data key ID or reader; a group subject resolves to its name and short reference; one admin's seen mark hides nothing from another; an unreadable
// account is a live condition while it lasts.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { listAlerts, markAlertSeen, unseenAlerts, type AlertRender } from "../../src/admin/alerts.js";
import type { AccountRef, AlertId, GroupId, GroupRef } from "../../src/admin/api.js";
import { writeAlertNow } from "../../src/alerts/raise.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const erin = "usr_erin" as PersonHandle;
const dave = "usr_dave" as PersonHandle;
const bob = "usr_bob" as PersonHandle;
const reader = "usr_reader_who_found_it";
const group: GroupRef = { id: "grp_1" as GroupId, name: "Finance", shortRef: "k3m9", members: 2, sameName: false };

describe("the alerts read model", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => db?.stop());

  const render = (over: Partial<AlertRender> = {}): AlertRender => ({
    account: (h): AccountRef => ({ handle: h, name: `name of ${h}` }),
    group: (id) => (id === group.id ? group : null),
    unreadableAccounts: [],
    unknownGroups: [],
    now: new Date(),
    ...over,
  });

  it("shows a version alert with no subject and no identifier of the version, the data key or the reader", async () => {
    await writeAlertNow(db.app, { kind: "item_auth_failed", subject: { type: "item", operatorRef: "dek_0f3a9c" } }, new Date());
    await writeAlertNow(db.app, { kind: "status_scope", subject: { type: "item", operatorRef: "iv_7d21" } }, new Date());
    const views = await listAlerts(db.app, erin, render());
    const versionAlerts = views.filter((v) => v.kind === "item_auth_failed" || v.kind === "status_scope");
    expect(versionAlerts).toHaveLength(2);
    for (const v of versionAlerts) expect(v.subject).toBeUndefined();
    const data = JSON.stringify(views);
    for (const s of ["dek_0f3a9c", "iv_7d21", reader]) expect(data).not.toContain(s);
  });

  it("resolves a group subject to its name and short reference, and a seq and a signing key as they are", async () => {
    await writeAlertNow(db.app, { kind: "group_name", subject: { type: "group", id: group.id } }, new Date());
    await writeAlertNow(db.app, { kind: "audit_chain", subject: { type: "audit_seq", seq: 42 } }, new Date());
    const views = await listAlerts(db.app, erin, render());
    expect(views.find((v) => v.subject?.type === "group")?.subject).toEqual({ type: "group", group });
    expect(views.find((v) => v.kind === "audit_chain")?.subject).toEqual({ type: "audit_seq", seq: 42 });
  });

  it("lists newest first by last occurrence", async () => {
    const views = await listAlerts(db.app, erin, render());
    const times = views.map((v) => v.lastAt);
    expect([...times].sort().reverse()).toEqual(times);
  });

  it("keeps erin's seen mark to erin: dave still sees the alert unseen", async () => {
    const [first] = await listAlerts(db.app, erin, render());
    const id = first?.id as AlertId;
    const before = await unseenAlerts(db.app, dave);
    expect(await markAlertSeen(db.app, erin, id)).toBe(true);
    expect(await markAlertSeen(db.app, erin, id)).toBe(true);
    expect((await listAlerts(db.app, erin, render())).find((v) => v.id === id)?.seen).toBe(true);
    expect((await listAlerts(db.app, dave, render())).find((v) => v.id === id)?.seen).toBe(false);
    expect(await unseenAlerts(db.app, dave)).toBe(before);
    expect(await markAlertSeen(db.app, erin, "999999" as AlertId)).toBe(false);
    expect(await markAlertSeen(db.app, erin, "live-person-usr_bob" as AlertId)).toBe(false);
  });

  it("counts a seen mark only up to the occurrence it saw: a later occurrence shows the alert unseen again until it is marked again (Cass I1)", async () => {
    const seq = 9000 + Math.floor(Math.random() * 1000);
    await writeAlertNow(db.app, { kind: "audit_chain", subject: { type: "audit_seq", seq } }, new Date());
    const id = (await listAlerts(db.app, erin, render())).find((v) => v.subject?.type === "audit_seq" && v.subject.seq === seq)?.id as AlertId;
    // The app clock may run behind the database: the mark takes no time from the caller.
    expect(await markAlertSeen(db.app, erin, id)).toBe(true);
    const seen = async (): Promise<boolean | undefined> => (await listAlerts(db.app, erin, render())).find((v) => v.id === id)?.seen;
    expect(await seen()).toBe(true);
    const unseen = await unseenAlerts(db.app, erin);
    await writeAlertNow(db.app, { kind: "audit_chain", subject: { type: "audit_seq", seq } }, new Date(Date.now() + 60 * 60_000));
    expect(await seen(), "a later occurrence is not hidden by the earlier mark").toBe(false);
    expect(await unseenAlerts(db.app, erin)).toBe(unseen + 1);
    expect(await markAlertSeen(db.app, erin, id)).toBe(true);
    expect(await seen()).toBe(true);
    expect(await unseenAlerts(db.app, erin)).toBe(unseen);
  });

  it("shows an unreadable account as a live condition while it lasts, and as cleared once the record opens again", async () => {
    const live = await listAlerts(db.app, erin, render({ unreadableAccounts: [bob], account: (h) => ({ handle: h, unreadable: true }) }));
    expect(live[0]).toMatchObject({ kind: "person_record", live: "holds", subject: { type: "person", account: { handle: bob, unreadable: true } } });
    await writeAlertNow(db.app, { kind: "person_record", subject: { type: "person", handle: bob } }, new Date());
    const stored = await listAlerts(db.app, erin, render({ unreadableAccounts: [bob] }));
    expect(stored.filter((v) => v.subject?.type === "person")).toHaveLength(1);
    expect(stored.find((v) => v.kind === "person_record")?.live).toBe("holds");
    const cleared = await listAlerts(db.app, erin, render());
    expect(cleared.find((v) => v.kind === "person_record")?.live).toBe("cleared");
  });
});
