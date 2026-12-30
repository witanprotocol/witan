// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// How often one person may search and open lists and notes (REQ-BRAIN-008). One allowance for all three, taken before the server looks at what the request
// names, so whether a request is limited says nothing about it. In the memory of one server process: several processes each give their own allowance.
import type { Clock } from "../clock.js";

/** A person reading fast opens a page a second; a script that walks the brain is held to that. */
export const BURST = 60;
export const PER_SECOND = 1;

export class PersonRate {
  readonly #left = new Map<string, { n: number; at: number }>();
  constructor(
    private readonly clock: Pick<Clock, "now">,
    /** How many times the usual allowance a person has. */
    private readonly times = 1,
  ) {}

  /** Takes one from the person's allowance; `false` when none is left. */
  take(person: string): boolean {
    const now = this.clock.now().getTime();
    // Whoever has the full allowance again needs no entry, so the map holds only the people of the last minute.
    for (const [p, b] of this.#left) if (this.#refilled(b, now) >= BURST * this.times) this.#left.delete(p);
    const b = this.#left.get(person);
    const n = b === undefined ? BURST * this.times : this.#refilled(b, now);
    if (n < 1) return false;
    this.#left.set(person, { n: n - 1, at: now });
    return true;
  }

  #refilled(b: { n: number; at: number }, now: number): number {
    return Math.min(BURST * this.times, b.n + (Math.max(0, now - b.at) / 1000) * PER_SECOND * this.times);
  }
}
