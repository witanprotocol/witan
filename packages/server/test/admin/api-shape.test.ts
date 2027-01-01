// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin services contract (slice 3 plan Task 0): every method exists and is not built yet, the closed key lists are the agreed ones, and admin
// pages are sent with the REQ-ADM-002 headers.
import Fastify from "fastify";
import { describe, expect, expectTypeOf, it } from "vitest";
import {
  ADMIN_METHODS,
  DONE_KEYS,
  FIELD_ERROR_KEYS,
  FORM_LINE_KEYS,
  NotBuiltYet,
  REFUSAL_KEYS,
  WARNING_KEYS,
  notBuiltServices,
  type AdminMethodPath,
} from "../../src/admin/api.js";
import { registerAssets } from "../../src/web/assets.js";
import { sendHtml } from "../../src/web/layout.js";

// The keys of Uma's copy deck section 7.2 (ux-design.md), in table order, with the line for a removed display name (#136).
const COPY_DECK_7_2 = [
  "setup_cancelled", "factors_reset", "password_reenabled", "signed_out", "account_off", "account_on", "roles_saved", "admin_role_changed",
  "display_name_saved", "display_name_removed", "group_created", "group_renamed", "members_added", "member_removed", "group_deleted", "scope_created", "scope_saved",
  "group_mapped", "group_unmapped", "steward_added", "steward_removed", "agent_approved", "access_saved", "access_unchanged", "agent_blocked", "agent_unblocked",
  "alert_seen", "org_renamed", "window_raised", "window_lowered", "key_rotated", "key_revoked", "key_revoked_rotate_org", "stepped", "draft_expired",
];

describe("admin services contract", () => {
  it("lists every method of AdminServices, and only those", () => {
    expectTypeOf<(typeof ADMIN_METHODS)[number]>().toEqualTypeOf<AdminMethodPath>();
    expect(new Set(ADMIN_METHODS).size).toBe(ADMIN_METHODS.length);
  });

  it("rejects every method with NotBuiltYet", async () => {
    const services = notBuiltServices() as unknown as Record<string, unknown>;
    for (const path of ADMIN_METHODS) {
      const [group, method] = path.split(".") as [string, string | undefined];
      const fn = (method === undefined ? services[group] : (services[group] as Record<string, unknown>)[method]) as () => Promise<unknown>;
      expect(typeof fn, path).toBe("function");
      await expect(fn(), path).rejects.toBeInstanceOf(NotBuiltYet);
    }
  });

  it("has the agreed closed key lists", () => {
    // DoneKey: section 7.2 without the two form status lines, which are FormLineKey.
    expect([...DONE_KEYS]).toEqual(COPY_DECK_7_2.filter((k) => k !== "stepped" && k !== "draft_expired"));
    expect([...FORM_LINE_KEYS]).toEqual(["stepped", "draft_expired"]);
    expect([...REFUSAL_KEYS]).toEqual([
      "last_admin", "role_before_setup", "steward_not_member", "setup_code_set_up", "erasing", "group_in_use", "preset_not_allowed", "blocked_widening", "blocked_new", "conflicting_choices", "unknown_option",
      "check_running", "self_disable", "not_readable",
    ]);
    expect([...FIELD_ERROR_KEYS]).toEqual([
      "name_empty", "name_bad_char", "name_too_long", "name_taken", "group_name_taken", "group_gone", "scope_name_taken", "name_reserved", "window_range", "reason_missing",
      "reset_tick_missing", "heads_invalid", "heads_too_many", "people_none",
    ]);
    expect([...WARNING_KEYS]).toEqual(["a3_a4_widening", "no_admin_factor", "display_name_shared"]);
  });
});

describe("admin responses (REQ-ADM-002)", () => {
  it("sendHtml with adminHeaders sends no-store and no-referrer", async () => {
    const app = Fastify();
    app.get("/x", async (_req, reply) => sendHtml(reply, 200, "<!doctype html>", { adminHeaders: true }));
    const res = await app.inject({ method: "GET", url: "/x" });
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    await app.close();
  });

  it("serves the two admin assets from the allow-list, and no script that rewrites a time to the browser's zone (#98)", async () => {
    const app = Fastify();
    registerAssets(app);
    for (const name of ["admin.css", "admin-heads.js"]) {
      const res = await app.inject({ method: "GET", url: `/assets/${name}` });
      expect(res.statusCode, name).toBe(200);
      expect(res.headers["content-type"], name).toMatch(name.endsWith(".css") ? /^text\/css/ : /^text\/javascript/);
    }
    expect((await app.inject({ method: "GET", url: "/assets/admin-time.js" })).statusCode).toBe(404);
    await app.close();
  });
});
