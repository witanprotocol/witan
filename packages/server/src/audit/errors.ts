// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * The record of an audited action cannot be appended (REQ-AUD-023): the store refuses, the audit subkeys cannot be derived, or a check before the
 * append failed. Callers map it to the action's failure with no effect: MCP `unavailable`, an error page. The message names no key and no record.
 */
export class AuditUnavailable extends Error {
  constructor(readonly why: string = "unavailable") {
    super("the audit log is unavailable");
  }
}

/** An audit key epoch the server holds no key for: only the current epoch is derived, earlier ones belong to org key rotation (REQ-AUD-031). */
export class UnknownAuditEpoch extends Error {
  constructor() {
    super("unknown audit key epoch");
  }
}
