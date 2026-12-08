// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * Ends the process with `code` once everything written to standard output and standard error has reached the reader.
 *
 * Node queues a write to a pipe when the pipe is full (64 KiB while the reader is slow), and `process.exit` discards what is still queued: an
 * `audit export` larger than one pipe buffer, read through `docker exec`, then arrives cut off in the middle of a line (BP-53). The callback of
 * a write runs after every write queued before it, so an empty write on each stream waits for all of them.
 */
export function exitAfterFlush(code: number, exit: (code: number) => never = process.exit): void {
  process.exitCode = code;
  let pending = 2;
  const done = (): void => {
    pending -= 1;
    if (pending === 0) exit(code);
  };
  process.stdout.write("", done);
  process.stderr.write("", done);
}
