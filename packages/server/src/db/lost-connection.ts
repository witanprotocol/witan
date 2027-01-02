// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type pg from "pg";

/**
 * A connection that the database closes (a restart, a time limit) must not end the process. The pool reports it only for a client that is idle in the
 * pool. While a request holds the client, the client itself emits `error`, and Node ends the process when nobody listens. The request does not need
 * the event: its query, or the next one on that client, is rejected.
 */
export function surviveLostConnections(pool: pg.Pool): void {
  pool.on("error", () => undefined);
  pool.on("connect", (client) => {
    client.on("error", () => undefined);
  });
}
