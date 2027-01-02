// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { OffsetClock } from "../../src/clock.js";
import { loadConfig, type ToolLimits } from "../../src/config.js";
import { calledTools, ToolCallLimiter } from "../../src/mcp/limits.js";
import { leaveWhenDone, MAX_SEARCHES, MAX_SEARCHES_PER_PERSON, MAX_WAIT_MS, SEARCHES_AT_ONCE, SearchQueue, UNREAD_ANSWER_MS } from "../../src/search/queue.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const LIMITS: ToolLimits = { callsPerMinute: 5, callsPerDay: 100, writesPerMinute: 3, writesPerDay: 100, rejectsPerHour: 2, deletesPerHour: 2 };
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

  it("limits deletions for an hour on a count of their own, and gives the person twice that over all agents (TC-POIS-070)", () => {
    const { take, to } = limiter({ ...LIMITS, writesPerMinute: 100 });
    const through = (n: number) => ({ handle: "ph_a", clientId: `https://${String(n)}.example/m` });
    const del = ["brain_delete"];
    expect(times(3, () => take(del, through(1)))).toEqual([null, null, 3600]);
    expect(times(3, () => take(del, through(2)))).toEqual([null, null, 3600]);
    expect(take(del, through(3))).toBe(3600);
    expect(take(["brain_reject"], through(1))).toBeNull();
    to(3_600_000);
    expect(take(del, through(1))).toBeNull();
  });

  it("ends a day of calls and of writes at their own numbers, however slowly they come", () => {
    const { take, to } = limiter({ ...LIMITS, callsPerDay: 7, writesPerDay: 3 });
    const minute = 60_000;
    for (let i = 0; i < 3; i++) {
      to(i * minute);
      expect(take(["brain_remember"])).toBeNull();
    }
    to(3 * minute);
    expect(take(["brain_propose"])).toBe(86_400 - 180);
    expect(times(4, () => take())).toEqual([null, null, null, null]);
    to(4 * minute);
    expect(take()).toBe(86_400 - 240);
    to(86_400_000);
    expect(take(["brain_remember"])).toBeNull();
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
    expect(loadConfig({ ...env, WITAN_TOOL_WRITES_PER_MINUTE: "" }).toolLimits).toEqual({ callsPerMinute: 60, callsPerDay: 5000, writesPerMinute: 20, writesPerDay: 1000, rejectsPerHour: 5, deletesPerHour: 10 });
    expect(loadConfig({ ...env, WITAN_TOOL_CALLS_PER_MINUTE: "7", WITAN_TOOL_WRITES_PER_DAY: "100000", WITAN_TOOL_REJECTS_PER_HOUR: "1", WITAN_TOOL_DELETES_PER_HOUR: "3" }).toolLimits).toEqual({ callsPerMinute: 7, callsPerDay: 5000, writesPerMinute: 20, writesPerDay: 100_000, rejectsPerHour: 1, deletesPerHour: 3 });
    expect(() => loadConfig({ ...env, WITAN_TOOL_CALLS_PER_DAY: "100001" })).toThrow(/WITAN_TOOL_CALLS_PER_DAY/);
    for (const v of ["0", "10001", "-1", "x"]) expect(() => loadConfig({ ...env, WITAN_TOOL_CALLS_PER_MINUTE: v })).toThrow(/WITAN_TOOL_CALLS_PER_MINUTE/);
  });
});

describe("the queue in front of the search (#194)", () => {
  it("is bounded per person and in all, takes all searches of a request or none, and gives places back", () => {
    const q = new SearchQueue();
    const first = q.take("p0", MAX_SEARCHES_PER_PERSON - 1);
    expect(q.take("p0", 2)).toBeNull();
    expect(q.take("p0", 1)).not.toBeNull();
    expect(q.take("p0", 1)).toBeNull();
    let i = 1;
    for (let left = MAX_SEARCHES - MAX_SEARCHES_PER_PERSON; left > 0; left -= MAX_SEARCHES_PER_PERSON) expect(q.take(`p${i++}`, Math.min(left, MAX_SEARCHES_PER_PERSON))).not.toBeNull();
    expect(q.take("late", 1)).toBeNull();
    // A request without a search needs no place.
    expect(q.take("late", 0)).not.toBeNull();
    first?.();
    expect(q.take("late", 1)).not.toBeNull();
  });

  it("runs a few at a time and goes round the people who wait: one search waits behind one of a person with many", async () => {
    const q = new SearchQueue();
    const order: string[] = [];
    const running: Array<() => void> = [];
    const search = (who: string): void => void q.turn(who).then((end) => (order.push(who), running.push(end)));
    const settle = () => new Promise((r) => setImmediate(r));
    times(SEARCHES_AT_ONCE + 5, () => search("many"));
    times(2, () => search("some"));
    search("one");
    await settle();
    expect(order).toEqual(times(SEARCHES_AT_ONCE, () => "many"));
    order.length = 0;
    while (running.length > 0) {
      running.shift()?.();
      await settle();
    }
    expect(order).toEqual(["many", "some", "one", "many", "some", "many", "many", "many"]);
    // Every turn was given back: the full number runs again.
    times(SEARCHES_AT_ONCE + 1, () => search("new"));
    await settle();
    expect(running.length).toBe(SEARCHES_AT_ONCE);
  });

  it("a search that gets no turn in time gives up and is passed over, so a database that hangs does not fill the queue for long", async () => {
    vi.useFakeTimers();
    try {
      const q = new SearchQueue();
      const ends = await Promise.all(times(SEARCHES_AT_ONCE, () => q.turn("a")));
      const late = expect(q.turn("b")).rejects.toMatchObject({ reason: "search_queue" });
      await vi.advanceTimersByTimeAsync(MAX_WAIT_MS - 1);
      const next = q.turn("c");
      await vi.advanceTimersByTimeAsync(1);
      await late;
      ends[0]?.();
      await next;
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("giving places back (#194)", () => {
  it("a client that does not read its answer keeps its place for a fixed time after the calls have ended, and no longer", async () => {
    vi.useFakeTimers();
    try {
      let left = 0;
      let end!: () => void;
      const call = new Promise<void>((r) => (end = r));
      const done = leaveWhenDone(() => (left += 1), [call]);
      await vi.advanceTimersByTimeAsync(10 * UNREAD_ANSWER_MS);
      expect(left, "the call still runs").toBe(0);
      end();
      await vi.advanceTimersByTimeAsync(UNREAD_ANSWER_MS - 1);
      expect(left).toBe(0);
      await vi.advanceTimersByTimeAsync(1);
      expect(left).toBe(1);
      // The answer is read after all: the place is not given back twice.
      const q = new SearchQueue();
      const leave = q.take("a", MAX_SEARCHES_PER_PERSON - 1);
      const other = q.take("a", 1);
      leave?.();
      leave?.();
      expect(q.take("a", MAX_SEARCHES_PER_PERSON)).toBeNull();
      other?.();
      expect(q.take("a", MAX_SEARCHES_PER_PERSON)).not.toBeNull();
      done();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("`enter` takes a place and a turn, gives both back, and keeps no place when there is no turn", async () => {
    const q = new SearchQueue();
    const free = (): boolean => {
      const leave = q.take("a", MAX_SEARCHES_PER_PERSON);
      leave?.();
      return leave !== null;
    };
    const inside = await Promise.all(times(SEARCHES_AT_ONCE, () => q.enter("a")));
    expect(free()).toBe(false);
    const waits = q.enter("a");
    inside[0]?.();
    (await waits)?.();
    inside.slice(1).forEach((leave) => leave?.());
    expect(free()).toBe(true);
    const all = q.take("a", MAX_SEARCHES_PER_PERSON);
    expect(await q.enter("a")).toBeNull();
    all?.();
    q.close();
    await expect(q.enter("a")).rejects.toMatchObject({ reason: "shutdown" });
    expect(free()).toBe(true);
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
    expect(await rows()).toEqual([5, 5, 5, 5]); // a minute and a day, for the agent and for the person

    const second = new ToolCallLimiter({ ...at(30_000), limits: LIMITS, pool: db.app });
    await second.load();
    expect(second.take(a, get)).toBe(30);

    const third = new ToolCallLimiter({ ...at(60_000), limits: LIMITS, pool: db.app });
    await third.load();
    expect(third.take(a, get)).toBeNull();
    expect(await rows()).toEqual([5, 5]); // the day goes on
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
    expect(await rows()).toEqual([5, 5, 5, 5]); // a minute and a day, for the agent and for the person
    clock.setTo(new Date(Date.now() + 86_401_000));
    await l.flush();
    expect(await rows()).toEqual([]);
  });
});
