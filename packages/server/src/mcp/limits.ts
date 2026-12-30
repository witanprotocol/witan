// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The limit on tool calls (REQ-TOOL-014), counted for the person with the agent and for the person over all agents: every call and the calls of tools that
// write, each for a minute and for a day; the calls of `brain_reject` and of `brain_delete`, each for an hour. A call is counted by who calls, the tool name and the time, never by its arguments or its
// result, and a refused call counts nowhere.
//
// Fixed windows: a window opens with the first call it lets through and ends one minute, hour or day later, and then the full number is
// allowed again. The counts live in memory, so a call costs a few hashes and no statement. The changed ones are written to `tool_call_counts` together
// every few seconds and at shutdown, and read at the start: a restart does not hand out a new allowance, and a crash forgets at most the last interval.
// Each running server counts for itself.
import { createHash } from "node:crypto";
import type { Pool } from "pg";
import { failureClass } from "../authz/context.js";
import type { Clock } from "../clock.js";
import type { ToolLimits } from "../config.js";
import { ANNOTATIONS, type ToolName } from "../tools/schemas.js";

/** The person over all agents gets this many times what `ToolLimits` gives the person through one agent. */
export const PERSON_FACTOR = 2;
export const FLUSH_INTERVAL_MS = 5_000;

const WINDOW_MS: Readonly<Record<keyof ToolLimits, number>> = {
  callsPerMinute: 60_000,
  callsPerDay: 86_400_000,
  writesPerMinute: 60_000,
  writesPerDay: 86_400_000,
  rejectsPerHour: 3_600_000,
  deletesPerHour: 3_600_000,
};

/** The limits a call of this tool counts on. A name that is no tool counts as a call like any other. */
function limitsFor(tool: unknown): Array<keyof ToolLimits> {
  if (typeof tool !== "string" || !Object.hasOwn(ANNOTATIONS, tool)) return ["callsPerMinute", "callsPerDay"];
  const writes = !ANNOTATIONS[tool as ToolName].readOnlyHint;
  return ["callsPerMinute", "callsPerDay", ...(writes ? (["writesPerMinute", "writesPerDay"] as const) : []), ...(tool === "brain_reject" ? (["rejectsPerHour"] as const) : []), ...(tool === "brain_delete" ? (["deletesPerHour"] as const) : [])];
}

/** The tool names a request body calls: one for a `tools/call`, one for each in a batch of an older client, none for any other method. */
export function calledTools(body: unknown): unknown[] {
  return (Array.isArray(body) ? body : [body]).flatMap((m: unknown) => {
    const { method, params } = (m ?? {}) as { method?: unknown; params?: { name?: unknown } | null };
    return method === "tools/call" ? [params?.name] : [];
  });
}

interface Window {
  endsAt: number;
  calls: number;
}

export class ToolCallLimiter {
  private readonly windows = new Map<string, Window>();
  private readonly changed = new Set<string>();
  private writing: Promise<void> = Promise.resolve();

  /** `limits` is read on every call: the test build changes it while it runs. */
  constructor(private readonly d: { clock: Clock; limits: Readonly<ToolLimits>; pool?: Pick<Pool, "query">; log?: (m: string) => void }) {}

  /** Counts these calls and returns null, or counts none of them and returns the whole seconds until they may be tried again. */
  take(who: { handle: string; clientId: string }, tools: readonly unknown[]): number | null {
    const now = this.d.clock.now().getTime();
    const wanted = new Map<string, { calls: number; max: number; windowMs: number }>();
    // Counted per limit first: the number of hashes does not grow with the number of calls in a batch.
    const perLimit = new Map<keyof ToolLimits, number>();
    for (const tool of tools) for (const limit of limitsFor(tool)) perLimit.set(limit, (perLimit.get(limit) ?? 0) + 1);
    for (const [limit, calls] of perLimit) {
      for (const agent of [who.clientId, null]) {
        // A hash: a row then has a fixed size whatever the client ID, and the table names nobody.
        const key = createHash("sha256").update(JSON.stringify([limit, who.handle, agent])).digest("hex");
        const max = this.d.limits[limit] * (agent === null ? PERSON_FACTOR : 1);
        wanted.set(key, { calls, max, windowMs: WINDOW_MS[limit] });
      }
    }
    const open = (key: string, windowMs: number): Window | undefined => {
      const w = this.windows.get(key);
      // A window that ends later than a new one would was opened under a clock that has since been set back: it is over.
      return w && w.endsAt > now && w.endsAt - now <= windowMs ? w : undefined;
    };
    let waitMs = 0;
    for (const [key, w] of wanted) {
      const current = open(key, w.windowMs);
      if ((current?.calls ?? 0) + w.calls > w.max) waitMs = Math.max(waitMs, current ? current.endsAt - now : w.windowMs);
    }
    if (waitMs > 0) return Math.ceil(waitMs / 1000);
    for (const [key, w] of wanted) {
      const current = open(key, w.windowMs);
      this.windows.set(key, { endsAt: current?.endsAt ?? now + w.windowMs, calls: (current?.calls ?? 0) + w.calls });
      this.changed.add(key);
    }
    return null;
  }

  /** Reads the counts the last run left, before the server listens; the windows that ended since then go. */
  async load(): Promise<void> {
    if (!this.d.pool) return;
    await this.d.pool.query("delete from tool_call_counts where ends_at <= $1", [this.d.clock.now()]);
    const { rows } = await this.d.pool.query<{ key: string; ends_at: Date; calls: number }>("select key, ends_at, calls from tool_call_counts");
    for (const r of rows) this.windows.set(r.key, { endsAt: r.ends_at.getTime(), calls: r.calls });
  }

  /** Writes the changed counts and drops the windows that are over. Runs one at a time, does nothing when nothing changed, and never throws. */
  flush(): Promise<void> {
    this.writing = this.writing.then(() => this.write()).catch((e: unknown) => this.d.log?.(`tool call counts not written: ${failureClass(e)}`));
    return this.writing;
  }

  private async write(): Promise<void> {
    const { pool, clock } = this.d;
    const now = clock.now();
    let ended = false;
    for (const [key, w] of this.windows) {
      if (w.endsAt > now.getTime()) continue;
      this.windows.delete(key);
      this.changed.delete(key);
      ended = true;
    }
    if (!pool) return;
    const keys = [...this.changed];
    if (keys.length > 0) {
      const rows = keys.map((k) => this.windows.get(k) as Window);
      this.changed.clear();
      try {
        await pool.query(
          `insert into tool_call_counts (key, ends_at, calls) select * from unnest($1::text[], $2::timestamptz[], $3::int[])
             on conflict (key) do update set ends_at = excluded.ends_at, calls = excluded.calls`,
          [keys, rows.map((r) => new Date(r.endsAt)), rows.map((r) => r.calls)],
        );
      } catch (e) {
        for (const k of keys) this.changed.add(k); // written with the next ones; the limit itself runs on
        throw e;
      }
    }
    if (ended) await pool.query("delete from tool_call_counts where ends_at <= $1", [now]);
  }

  /** Flushes every few seconds until the returned function is called. */
  start(): () => void {
    const timer = setInterval(() => void this.flush(), FLUSH_INTERVAL_MS);
    timer.unref();
    return () => clearInterval(timer);
  }
}
