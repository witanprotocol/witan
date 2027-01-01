// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The text of a search, kept for a short time so that its results have an address and Back works (REQ-BRAIN-007, decision #381). On the pattern of the admin drafts
// (`admin/drafts.ts`): in the memory of this process alone, for the page session that sent it, behind a random key. It is never written to a store, a cookie, a
// log or an address; a restart loses it, and the page then shows an empty form.
import { randomToken } from "../admin/forms.js";
import type { Clock } from "../clock.js";

/** From the moment the search was sent: showing its results again does not extend it. */
export const SEARCH_TTL_MS = 15 * 60_000;
export const MAX_SEARCHES_PER_SESSION = 20;

export interface KeptSearch {
  q: string;
  /** The place to look in, as the form sent it: a scope ID, `mine` or empty. */
  scope: string;
}

export class KeptSearches {
  readonly #bySession = new Map<string, Map<string, KeptSearch & { at: number }>>();
  constructor(private readonly clock: Pick<Clock, "now">) {}

  /** Keeps a search and returns its key, 128 random bits. The oldest one of the session makes room. */
  keep(sessionId: string, s: KeptSearch): string {
    const kept = this.#bySession.get(sessionId) ?? new Map<string, KeptSearch & { at: number }>();
    for (const old of [...kept.keys()].slice(0, Math.max(0, kept.size - MAX_SEARCHES_PER_SESSION + 1))) kept.delete(old);
    const key = randomToken();
    kept.set(key, { q: s.q, scope: s.scope, at: this.clock.now().getTime() });
    this.#bySession.set(sessionId, kept);
    return key;
  }

  /** The search behind a key, or null, whatever the reason. */
  get(sessionId: string, key: string): KeptSearch | null {
    const s = this.#bySession.get(sessionId)?.get(key);
    return s && this.#live(s) ? { q: s.q, scope: s.scope } : null;
  }

  /** These page sessions ended. */
  dropSessions(sessionIds: readonly string[]): void {
    for (const id of sessionIds) this.#bySession.delete(id);
  }

  /** Forgets what is too old. The server calls it on a timer, so a text goes also when nobody searches again. */
  prune(): void {
    for (const [id, kept] of this.#bySession) {
      for (const [key, s] of kept) if (!this.#live(s)) kept.delete(key);
      if (kept.size === 0) this.#bySession.delete(id);
    }
  }

  get size(): number {
    return [...this.#bySession.values()].reduce((n, kept) => n + kept.size, 0);
  }

  #live(s: { at: number }): boolean {
    return this.clock.now().getTime() - s.at < SEARCH_TTL_MS;
  }
}
