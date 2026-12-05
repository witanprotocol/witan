// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * The record of an audited action cannot be appended (REQ-AUD-023): the store refuses, the audit subkeys cannot be derived, or a check before the
 * append failed. Callers map it to the action's failure with no effect: MCP `unavailable`, an error page. The message names no key and no record.
 */
export class AuditUnavailable extends Error {
  constructor(
    readonly why: string = "unavailable",
    options?: { cause?: unknown },
  ) {
    super("the audit log is unavailable", options);
  }
}

/** An audit key epoch the server holds no key for: only the current epoch is derived, earlier ones belong to org key rotation (REQ-AUD-031). */
export class UnknownAuditEpoch extends Error {
  constructor() {
    super("unknown audit key epoch");
  }
}

/**
 * A statement ran on a transaction client after `append` returned (REQ-AUD-020, the 2b lock order puts the audit chain last). It is a programming
 * error in the caller, never a runtime condition: it is not mapped to `unavailable`.
 */
export class AuditOrderViolation extends Error {
  constructor(message = "a statement ran after the audit append; the append must be the last statement before commit") {
    super(message);
  }
}
