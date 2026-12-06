// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * A small semaphore with a bounded queue (BP-26 fix round 1, item 7; Sol 2, Rex 2). At most `running` holders at once; up to `waiting` callers wait for a
 * slot in the order they came; a caller that finds both full is turned away at once (`acquire` returns null) and the route answers 429. It bounds the
 * Argon2 work of the sign-in page: each hash takes tens of milliseconds and tens of megabytes, and nothing else limits how many arrive together.
 *
 * With `perKey`, one key (the sign-in source) holds at most that many places at once, running or waiting, so a single source cannot fill the gate and
 * the queue for everyone else (fix round 3, item 3, Sol I2). A caller over its share is turned away like one that finds the gate full.
 */
export class Gate {
  private active = 0;
  private readonly queue: Array<{ resolve: (release: () => void) => void; key: string | undefined }> = [];
  /** Places held (running or waiting) per key. */
  private readonly held = new Map<string, number>();

  constructor(
    private readonly running: number,
    private readonly waiting: number,
    private readonly perKey?: number,
  ) {
    if (!Number.isInteger(running) || running < 1 || !Number.isInteger(waiting) || waiting < 0) throw new Error("gate limits must be a positive running count and a waiting count of zero or more");
    if (perKey !== undefined && (!Number.isInteger(perKey) || perKey < 1)) throw new Error("a share per key must be a positive whole number");
  }

  /** A function that gives the slot back (call it once), or null when the gate and its queue are full, or the key already holds its share. */
  acquire(key?: string): Promise<(() => void) | null> {
    if (key !== undefined && this.perKey !== undefined && (this.held.get(key) ?? 0) >= this.perKey) return Promise.resolve(null);
    if (this.active < this.running) {
      this.active++;
      this.hold(key);
      return Promise.resolve(this.releaser(key));
    }
    if (this.queue.length >= this.waiting) return Promise.resolve(null);
    this.hold(key);
    return new Promise((resolve) => this.queue.push({ resolve, key }));
  }

  private hold(key: string | undefined): void {
    if (key !== undefined) this.held.set(key, (this.held.get(key) ?? 0) + 1);
  }

  private releaser(key: string | undefined): () => void {
    let done = false;
    return () => {
      if (done) return;
      done = true;
      if (key !== undefined) {
        const n = (this.held.get(key) ?? 1) - 1;
        if (n <= 0) this.held.delete(key);
        else this.held.set(key, n);
      }
      const next = this.queue.shift();
      if (next) next.resolve(this.releaser(next.key));
      else this.active--;
    };
  }
}
