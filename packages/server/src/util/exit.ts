// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * Ends the process with `code` once everything written to standard output and standard error has reached the reader.
 *
 * Node queues a write to a pipe when the pipe is full (64 KiB), and `process.exit` discards what is still queued. Measured on Linux through the
 * real `audit export` and `docker exec` (BP-53 review): with `process.exit`, 14 of 20 exports ended in the middle of a line, and some ended on a
 * line boundary with exit code 0; with this helper 0 of 20 lost anything. The callback of a write runs after every write queued before it, so an
 * empty write on each stream waits for all of them. That the same cut produced the intermittent CI failures is the best explanation, not observed:
 * the CI logs do not hold the exit code or the streams of a failing run.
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
