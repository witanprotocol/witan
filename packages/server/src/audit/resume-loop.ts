// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import type { InProgress } from "./in-progress.js";

const HOUR_MS = 3_600_000;

export interface ResumeLoopDeps {
  inProgress: InProgress;
  keys: Pick<KeyService, "serving">;
  clock: Clock;
  log: (m: string) => void;
}

export interface ResumeLoop {
  /** At startup, before the first request is served (REQ-AUD-020 item 5). Runs only while the key service serves; key pickup calls `run` instead. */
  startup(): Promise<void>;
  /** Runs now when the key service serves. */
  run(): Promise<boolean>;
  /** For the hourly timer: runs when an hour has passed since the last run and the key service serves. */
  maybeRun(): Promise<boolean>;
}

export function createResumeLoop(d: ResumeLoopDeps): ResumeLoop {
  let lastAt: number | null = null;
  async function run(): Promise<boolean> {
    if (!d.keys.serving()) return false;
    lastAt = d.clock.now().getTime();
    const r = await d.inProgress.resumeAll();
    if (r.failed > 0) d.log(`resume: ${r.failed} action(s) in progress could not be completed`);
    return true;
  }
  return {
    async startup() {
      await run();
    },
    run,
    async maybeRun() {
      if (lastAt !== null && d.clock.now().getTime() - lastAt < HOUR_MS) return false;
      return run();
    },
  };
}
