// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * Ends the process with `code` once everything written to standard output and standard error has reached the reader.
 *
 * Node queues a write to a pipe when the pipe is full (64 KiB), and `process.exit` discards what is still queued. Measured on Linux (BP-53 review) with
 * a synthetic writer that, like the CLI, awaits before it exits: with `process.exit`, 14 of 20 runs ended in the middle of a line, and with this helper
 * 0 of 20 lost anything. Through `docker exec`, `process.exit` cut at a line boundary with exit code 0 in 4 of 15 runs. The real `audit export` command
 * was not run. The callback of a write runs after every write queued before it, so an empty write on each stream waits for all of them. That the same
 * cut produced the intermittent CI failures is the best explanation, not observed: the CI logs do not hold the exit code or the streams of a failing run.
 *
 * Used by the audit, restore, setup, reenable, kek-init and witan entry points (BP-53, BP-54). Two ways out of a CLI do not go through it, on purpose
 * (BP-54). A signal (SIGINT, SIGTERM): no CLI installs a handler, so the default action ends the process at once, which is what the operator asked for,
 * with the status of the signal; waiting to flush would turn a stop request into a wait on the reader. An error thrown before the promise handler: the
 * only such site is `loadConfig` evaluated as an argument of `runAuditCli`, `runRestoreCli` and `runReenable`. Through `witan <command>`, the documented
 * route, the throw happens while the dispatcher imports the module, rejects into the dispatcher's catch handler and is flushed (tested, `witan restore`
 * with a 110 KB bad origin). Only a direct `node dist/cli/<module>.js` start is left: Node prints that uncaught error and exits 1 itself, and on a pipe that is held (64 KiB
 * is the size measured on Linux and macOS) the tail of a message over that size is cut; measured on macOS with a 300 KB message, 1 cut in 2 runs of
 * `restore` and of `audit`. No config error echoes more than one operator-supplied value, so this is left alone: routing it into the handler would
 * change the printed form from a stack trace to the message.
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
