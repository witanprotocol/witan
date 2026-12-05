// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { ClientBase } from "pg";

/**
 * The announcement of a `deployment.restore` record to every admin (REQ-AUD-063, REQ-CRYPT-112, REQ-SEC-062 item 4). Called inside the item-store
 * transaction that writes the record, with that transaction's client, so a record never exists without its notice and a notice never names a record
 * that was rolled back (Kai Q8). A notifier that throws rolls the record back.
 */
export interface RestoreNotifier {
  /** False when no notice channel exists in this build: the command then says so, and the notice clause of TC-AUD-005 is reported not built. */
  readonly channel: boolean;
  notify(client: ClientBase, info: { actionId: string; seq: number }): Promise<void>;
}

/** Notices do not exist yet (slice 2b, Task 4): nothing is sent and the command prints that no notice channel exists. */
export const noNoticeChannel: RestoreNotifier = {
  channel: false,
  async notify() {
    // Nothing to send.
  },
};
