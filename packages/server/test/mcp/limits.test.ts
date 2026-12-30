// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { OffsetClock } from "../../src/clock.js";
import { loadConfig, type ToolLimits } from "../../src/config.js";
import { calledTools, ToolCallLimiter } from "../../src/mcp/limits.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const LIMITS: ToolLimits = { callsPerMinute: 5, writesPerMinute: 3, rejectsPerHour: 2 };
const T0 = Date.parse("2026-12-31T10:00:00Z");
const at = (ms: number) => ({ clock: { now: () => new Date(T0 + ms) } });
const a = { handle: "ph_a", clientId: "https://one.example/m" };
const get = ["brain_get"];

/** A limiter whose clock the test sets. */
function limiter(limits = LIMITS) {
  let ms = 0;
  const l = new ToolCallLimiter({ clock: { now: () => new Date(T0 + ms) }, limits });
  return { l, to: (v: number) => (ms = v), take: (tools: unknown[] = get, who = a) => l.take(who, tools) };
}
const times = <T>(n: number, f: () => T): T[] => Array.from({ length: n }, f);

describe("the limit on tool calls (REQ-TOOL-014)", () => {
  it("lets the full number through, then refuses until the window of the first call ends; refused calls do not count (TC-LEAK-079 run 5)", () => {
    const { take, to } = limiter();
    expect(times(5, () => take())).toEqual([null, null, null, null, null]);
    expect(take()).toBe(60);
    to(59_999);
    expect(times(15, () => take())).toEqual(times(15, () => 1));
    to(60_000);
    expect(times(5, () => take())).toEqual([null, null, null, null, null]);
    expect(take()).toBe(60);
  });

  it("gives the person twice the number over all agents, and shares nothing between people", () => {
    const { take } = limiter();
    const through = (n: number, handle = "ph_a") => ({ handle, clientId: `https://${String(n)}.example/m` });
    times(5, () => take(get, through(1)));
    expect(take(get, through(1))).toBe(60);
    times(5, () => take(get, through(2)));
    expect(take(get, through(3))).toBe(60);
    expect(take(get, through(1, "ph_b"))).toBeNull();
  });

  it("limits writing tools and rejections more tightly, and reading goes on", () => {
    const { take, to } = limiter();
    expect(times(3, () => take(["brain_reject"]))).toEqual([null, null, 3600]);
    expect(take(["brain_remember"])).toBeNull();
    expect(take(["brain_propose"])).toBe(60);
    expect(take()).toBeNull();
    to(60_000);
    expect(take(["brain_propose"])).toBeNull();
    expect(take(["brain_reject"])).toBe(3540);
  });

  it("counts every call of a batch, all or none, and a name that is no tool", () => {
    const { take } = limiter();
    expect(take(times(6, () => "brain_get"))).toBe(60);
    expect(take(["brain_get", "toString", undefined, 7, "brain_delete"])).toBeNull();
    expect(take()).toBe(60);
    const call = (name: string) => ({ method: "tools/call", params: { name } });
    expect(calledTools([call("brain_get"), { method: "tools/list" }, null, call("brain_reject")])).toEqual(["brain_get", "brain_reject"]);
    expect(calledTools(call("brain_get"))).toEqual(["brain_get"]);
    expect(calledTools({ method: "tools/call" })).toEqual([undefined]);
    expect(calledTools(null)).toEqual([]);
  });

  it("a clock set back does not hold anyone for longer than a window", () => {
    const { take, to } = limiter();
    to(7_200_000);
    times(5, () => take());
    to(0);
    expect(take()).toBeNull();
  });

  it("reads the settings and refuses a value that would switch the limit off", () => {
    const env = { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: "postgres://x", WITAN_KEYRING_DATABASE_URL: "postgres://y" };
    expect(loadConfig({ ...env, WITAN_TOOL_WRITES_PER_MINUTE: "" }).toolLimits).toEqual({ callsPerMinute: 60, writesPerMinute: 20, rejectsPerHour: 20 });
    expect(loadConfig({ ...env, WITAN_TOOL_CALLS_PER_MINUTE: "7", WITAN_TOOL_REJECTS_PER_HOUR: "1" }).toolLimits).toEqual({ callsPerMinute: 7, writesPerMinute: 20, rejectsPerHour: 1 });
    for (const v of ["0", "10001", "-1", "x"]) expect(() => loadConfig({ ...env, WITAN_TOOL_CALLS_PER_MINUTE: v })).toThrow(/WITAN_TOOL_CALLS_PER_MINUTE/);
  });
});

describe("the counts across a restart", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await db.stop();
  });
  const rows = async () => (await db.pool.query<{ calls: number }>("select calls from tool_call_counts order by calls")).rows.map((r) => r.calls);

  it("are written as the app role with a flush, not with a call; a new limiter goes on from them, and ended windows are deleted", async () => {
    const statements: string[] = [];
    const pool = { query: ((sql: string, params: unknown[]) => (statements.push(sql), db.app.query(sql, params))) as TestDb["app"]["query"] };
    const first = new ToolCallLimiter({ ...at(0), limits: LIMITS, pool });
    times(5, () => first.take(a, get));
    expect(statements).toEqual([]);
    await first.flush();
    expect(statements).toHaveLength(1);
    await first.flush(); // nothing changed: no statement, no commit
    expect(statements).toHaveLength(1);
    expect(await rows()).toEqual([5, 5]);

    const second = new ToolCallLimiter({ ...at(30_000), limits: LIMITS, pool: db.app });
    await second.load();
    expect(second.take(a, get)).toBe(30);

    const third = new ToolCallLimiter({ ...at(60_000), limits: LIMITS, pool: db.app });
    await third.load();
    expect(third.take(a, get)).toBeNull();
    expect(await rows()).toEqual([]);
  });

  it("a failed write is logged without detail, keeps the limit running and is made up by the next one", async () => {
    let fail = true;
    const log: string[] = [];
    const pool = { query: ((sql: string, params: unknown[]) => (fail ? Promise.reject(new Error("secret detail")) : db.app.query(sql, params))) as TestDb["app"]["query"] };
    const clock = new OffsetClock();
    const l = new ToolCallLimiter({ clock, limits: LIMITS, pool, log: (m) => log.push(m) });
    times(5, () => l.take(a, get));
    await l.flush();
    expect(log).toEqual(["tool call counts not written: error"]);
    expect(l.take(a, get)).toBeGreaterThan(0);
    fail = false;
    await l.flush();
    expect(await rows()).toEqual([5, 5]);
    clock.setTo(new Date(Date.now() + 61_000));
    await l.flush();
    expect(await rows()).toEqual([]);
  });
});
