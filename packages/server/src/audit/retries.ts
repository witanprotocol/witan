// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { AuditUnavailable } from "./errors.js";

const MAX_ATTEMPTS = 3;
const retryable = (e: unknown): boolean => {
  const err = e as { code?: string; constraint?: string } | null;
  return err?.code === "40001" || (err?.code === "23505" && err.constraint === "audit_records_pkey");
};

/**
 * Runs one whole attempt of an action again after a serialisation failure or a collision of the audit chain position, up to three times, then
 * `AuditUnavailable("append_collision")`. For a caller that owns its transaction shape (`audit.beginFloor`, `audit.append`, its own commit); the attempt must
 * be re-runnable from its access checks, as for `withAuditedTx`.
 */
export async function withAuditRetries<T>(attempt: () => Promise<T>): Promise<T> {
  for (let n = 1; ; n++) {
    try {
      return await attempt();
    } catch (e) {
      if (!retryable(e)) throw e;
      if (n >= MAX_ATTEMPTS) throw new AuditUnavailable("append_collision");
    }
  }
}
