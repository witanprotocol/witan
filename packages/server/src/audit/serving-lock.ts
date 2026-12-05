// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";

/** The advisory lock key of "a server is serving this item store" (a constant, never derived from input; the audit lock is 7_340_201). */
export const SERVING_LOCK = 7_340_202;

export interface ServingLock {
  /** Whether the connection that holds the shared lock is up now. */
  held(): boolean;
  close(): Promise<void>;
}

/**
 * The server's half of the restore guard (BP-27 call 26): one dedicated connection of the serving role holds a SHARED advisory lock for the life of the
 * process, so `witan restore` can tell a running server from an idle one without counting sessions (an idle pool may hold none). A lost connection is
 * opened again and the lock taken again; while it is gone the restore's second guard (the session count) still stands.
 */
export async function startServingLock(o: { connectionString: string; log: (m: string) => void; retryMs?: number }): Promise<ServingLock> {
  const retryMs = o.retryMs ?? 5000;
  let client: pg.Client | undefined;
  let up = false;
  let closed = false;
  let timer: NodeJS.Timeout | undefined;

  const schedule = (): void => {
    if (closed || timer) return;
    timer = setTimeout(() => {
      timer = undefined;
      void connect();
    }, retryMs);
    timer.unref();
  };
  async function connect(): Promise<void> {
    if (closed) return;
    const c = new pg.Client({ connectionString: o.connectionString, application_name: "witan-serving-lock" });
    const lost = (): void => {
      if (client !== c) return;
      up = false;
      client = undefined;
      c.removeAllListeners();
      c.on("error", () => undefined);
      c.end().catch(() => undefined);
      schedule();
    };
    c.on("error", lost);
    c.on("end", lost);
    try {
      await c.connect();
      client = c;
      await c.query("select pg_advisory_lock_shared($1)", [SERVING_LOCK]);
      up = true;
    } catch {
      o.log("witan: the serving lock could not be taken; `witan restore` falls back to counting sessions until it can");
      lost();
    }
  }
  await connect();
  return {
    held: () => up,
    async close() {
      closed = true;
      if (timer) clearTimeout(timer);
      const c = client;
      client = undefined;
      up = false;
      await c?.end().catch(() => undefined);
    },
  };
}

export interface RestoreLock {
  release(): Promise<void>;
}

/**
 * The restore's half: the EXCLUSIVE lock on its own owner connection, held for the whole run. Null when a server holds the shared lock (or another
 * restore holds this one): the restore refuses and changes nothing. Ends with its connection, so a restore that dies leaves nothing locked.
 */
export async function takeRestoreLock(ownerUrl: string): Promise<RestoreLock | null> {
  const c = new pg.Client({ connectionString: ownerUrl, application_name: "witan-restore-lock" });
  c.on("error", () => undefined); // a cut connection ends the lock; nothing else depends on this client
  await c.connect();
  try {
    const ok = (await c.query<{ ok: boolean }>("select pg_try_advisory_lock($1) as ok", [SERVING_LOCK])).rows[0]?.ok === true;
    if (!ok) {
      await c.end().catch(() => undefined);
      return null;
    }
  } catch (e) {
    await c.end().catch(() => undefined);
    throw e;
  }
  return { release: () => c.end().catch(() => undefined) };
}
