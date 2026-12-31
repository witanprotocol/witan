// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The queue in front of the search (#194). A search holds a connection of the request pool for its whole transaction, and a request gives up on a
// connection after 2 seconds, so a burst took every connection and then failed: the searches at its end, and other calls with them. Now a few searches
// run at a time and leave connections for every other call; the rest wait for their turn without one.
//
// The queue is bounded in all and per person. A search without a place is refused before anything of the call is looked at, with the answer of
// REQ-TOOL-014, and counts nowhere. Turns go round the people who wait, so one person with many searches holds up another by one search, not by all.
// Whether a search is refused depends on the person and on the number of searches in progress, never on what the call names. Each running server counts
// for itself, in memory.
import { ContextUnavailable } from "../authz/context.js";

/** Of the 10 connections of the request pool: the rest stay free for the other tools and the pages. */
export const SEARCHES_AT_ONCE = 6;
/** Searches in progress on this server, the running ones included. */
export const MAX_SEARCHES = 400;
/** Of those, for one person over all their agents. */
export const MAX_SEARCHES_PER_PERSON = 60;
/** How long a search waits for its turn before it answers `unavailable`: only a database that hangs or is far too slow makes it wait this long. */
export const MAX_WAIT_MS = 30_000;
/** A fixed number, so that it tells nothing about how busy others are. */
export const RETRY_AFTER_SECONDS = 5;

export class SearchQueue {
  private readonly places = new Map<string, number>();
  private readonly waiting = new Map<string, Array<() => void>>();
  private taken = 0;
  private running = 0;

  /** Takes this many places and returns how to give them back, or takes none and returns null. */
  take(person: string, searches: number): (() => void) | null {
    const own = this.places.get(person) ?? 0;
    if (searches > 0 && (this.taken + searches > MAX_SEARCHES || own + searches > MAX_SEARCHES_PER_PERSON)) return null;
    this.add(person, searches);
    return () => this.add(person, -searches);
  }

  /** Waits until this search may run and returns how to end its turn. Rejects when that takes too long. */
  async turn(person: string): Promise<() => void> {
    if (this.running < SEARCHES_AT_ONCE) this.running += 1;
    else {
      await new Promise<void>((resolve, reject) => {
        const go = (): void => (clearTimeout(timer), resolve());
        const timer = setTimeout(() => {
          this.wait(person, (this.waiting.get(person) ?? []).filter((w) => w !== go));
          reject(new ContextUnavailable("search_queue"));
        }, MAX_WAIT_MS);
        this.wait(person, [...(this.waiting.get(person) ?? []), go]);
      });
    }
    return () => this.next();
  }

  private wait(person: string, searches: Array<() => void>): void {
    if (searches.length > 0) this.waiting.set(person, searches);
    else this.waiting.delete(person);
  }

  private add(person: string, searches: number): void {
    this.taken += searches;
    const own = (this.places.get(person) ?? 0) + searches;
    if (own > 0) this.places.set(person, own);
    else this.places.delete(person);
  }

  /** Hands the turn to the first search of the person who waits longest for one; that person then goes to the back. */
  private next(): void {
    const [first] = this.waiting;
    if (!first) return void (this.running -= 1);
    const [person, [go, ...rest]] = first;
    this.waiting.delete(person);
    this.wait(person, rest);
    go?.();
  }
}
