// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Orderly shutdown on SIGTERM and SIGINT (review Rex-6). Node's default for SIGTERM ends the process at once, with the timers running, the keyring and
// database connections open and a rebuild half done. Closing the server runs its close hooks (bootstrap: timers stopped, the projection idle, the key
// service, the keyring stores and the pools closed), and only then does the process end.

export interface ClosableServer {
  close(): Promise<unknown>;
}

export interface ShutdownOptions {
  /** Where the signals arrive: the process, or an event emitter in a test. */
  proc?: { on(signal: "SIGTERM" | "SIGINT", listener: () => void): unknown };
  exit?: (code: number) => void;
  log?: (message: string) => void;
  /** The longest the close may take; after that the process ends with a failure code instead of hanging until the container is killed. */
  timeoutMs?: number;
}

/** Installs the handlers once. A second signal while closing is ignored. The log line carries no detail of a failure. */
export function installShutdown(app: ClosableServer, opts: ShutdownOptions = {}): void {
  const proc = opts.proc ?? process;
  const exit = opts.exit ?? ((code: number) => process.exit(code));
  const log = opts.log ?? (() => undefined);
  const timeoutMs = opts.timeoutMs ?? 10_000;
  let closing = false;
  const shutdown = (): void => {
    if (closing) return;
    closing = true;
    log("witan: shutting down");
    const cutOff = setTimeout(() => exit(1), timeoutMs);
    cutOff.unref();
    app.close().then(
      () => {
        clearTimeout(cutOff);
        exit(0);
      },
      () => {
        clearTimeout(cutOff);
        log("witan: shutdown did not finish cleanly");
        exit(1);
      },
    );
  };
  proc.on("SIGTERM", shutdown);
  proc.on("SIGINT", shutdown);
}
