// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * A small semaphore with a bounded queue (BP-26 fix round 1, item 7; Sol 2, Rex 2). At most `running` holders at once; up to `waiting` callers wait for a
 * slot in the order they came; a caller that finds both full is turned away at once (`acquire` returns null) and the route answers 429. It bounds the
 * Argon2 work of the sign-in page: each hash takes tens of milliseconds and tens of megabytes, and nothing else limits how many arrive together.
 */
export class Gate {
  private active = 0;
  private readonly queue: Array<(release: () => void) => void> = [];

  constructor(
    private readonly running: number,
    private readonly waiting: number,
  ) {
    if (!Number.isInteger(running) || running < 1 || !Number.isInteger(waiting) || waiting < 0) throw new Error("gate limits must be a positive running count and a waiting count of zero or more");
  }

  /** A function that gives the slot back (call it once), or null when the gate and its queue are full. */
  acquire(): Promise<(() => void) | null> {
    if (this.active < this.running) {
      this.active++;
      return Promise.resolve(this.releaser());
    }
    if (this.queue.length >= this.waiting) return Promise.resolve(null);
    return new Promise((resolve) => this.queue.push(resolve));
  }

  private releaser(): () => void {
    let done = false;
    return () => {
      if (done) return;
      done = true;
      const next = this.queue.shift();
      if (next) next(this.releaser());
      else this.active--;
    };
  }
}
