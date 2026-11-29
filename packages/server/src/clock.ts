// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/** The only source of "now" for expiry decisions, so the test seam can move time (Task 7). */
export interface Clock {
  now(): Date;
}

export const systemClock: Clock = { now: () => new Date() };

/** A settable clock for the test seam and unit tests. */
export class OffsetClock implements Clock {
  private offsetMs = 0;
  now(): Date {
    return new Date(Date.now() + this.offsetMs);
  }
  setTo(at: Date): void {
    this.offsetMs = at.getTime() - Date.now();
  }
}
