// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The start-time step that adds the `builtin-cred` entries of passkeys bound before the server offered passkey sign-in (REQ-CRYPT-111 item 2, "Credentials
// bound before passkey sign-in"; REQ-CRYPT-129). It runs once, inside the directory gate with the gate's owner pool and owner keyring, before anything
// listens, and records that it completed as its last write; the serving role can neither create nor remove that record (#280 item 2).
//
// Every (credential MAC, handle) pair is computed from the opened records first, then:
//   one ID that two records hold     no entry is written, one integrity alert (Cass N3)
//   an entry for this handle         kept (a retried step)
//   an entry for another handle      never written over (#283 item 2, Cass R2-N1): one alert where that handle's record also holds the ID (two records, one
//                                    ID, REQ-CRYPT-111 item 4), silent where it does not (a stale entry, option C, #280 item 1)
//   a record that fails to open      skipped; its open raises the alert, and its entries come at the next recompute (REQ-CRYPT-062)
// A key service that is not serving stops the step without the record, and the server does not start. Log lines carry no credential ID and no count per
// account (REQ-CRYPT-070).
import type { Pool } from "pg";
import { credentialMac, CredentialIdInvalid } from "../accounts/credential-mac.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { KeyServiceUnavailable, type KeyService } from "../crypto/key-service.js";
import type { IntegrityReason } from "../items/sealing.js";
import type { KeyringOwner } from "../keyring/store.js";
import type { PersonHandle } from "./types.js";
import { UpgradeRefusal } from "../upgrade/plan.js";

export interface CredentialBackfillDeps {
  /** The gate's owner pool on the item store. */
  owner: Pick<Pool, "query">;
  /** The gate's owner keyring: the only holder of the readiness record. */
  ring: KeyringOwner;
  keys: KeyService;
  /** A record store on the owner pool, as the gate's upgrade uses (never the serving store). */
  store: AccountRecordStore;
  report: (reason: IntegrityReason, keyId: string) => Promise<void>;
  log: (msg: string) => void;
  /** Test build only (its start-time fault for a key service that is down): runs once the step has started, before the first record is opened. */
  fault?: () => void;
}

export interface CredentialBackfillResult {
  added: number;
  unreadable: number;
  /** IDs held by two records (whatever entry exists): no entry written, one alert each. */
  shared: number;
  /** IDs whose entry maps to another handle whose record does not hold them: left as they are, silently. */
  elsewhere: number;
}

const refusal = (): UpgradeRefusal =>
  new UpgradeRefusal(
    "keys_not_ready",
    "witan: cannot start. The key service is not serving, so the passkeys bound before this release cannot be prepared for passkey sign-in. Make the keys available (the key file), then start again; the step resumes where it stopped.",
  );

export async function backfillCredentialEntries(d: CredentialBackfillDeps): Promise<CredentialBackfillResult> {
  if (await d.ring.credentialEntriesReady()) return { added: 0, unreadable: 0, shared: 0, elsewhere: 0 };
  try {
    return await backfill(d);
  } catch (e) {
    if (e instanceof KeyServiceUnavailable) throw refusal();
    throw e;
  }
}

async function backfill(d: CredentialBackfillDeps): Promise<CredentialBackfillResult> {
  const result: CredentialBackfillResult = { added: 0, unreadable: 0, shared: 0, elsewhere: 0 };
  d.fault?.();
  const handles = (await d.owner.query<{ person_handle: string }>("select person_handle from account_records order by person_handle")).rows.map((r) => r.person_handle as PersonHandle);
  if (handles.length > 0 && !d.keys.serving()) throw refusal();

  // Every pair first: the holders of each MAC, and the credential references a record holds (for its passkey_state rows).
  const holders = new Map<string, { mac: Buffer; handles: Set<string> }>();
  const refs: Array<{ ref: string; handle: string }> = [];
  for (const handle of handles) {
    const opened = await d.store.openRecord(handle);
    if (opened.kind === "unavailable") throw refusal();
    if (opened.kind === "unreadable") {
      result.unreadable += 1; // the open raised its own alert
      continue;
    }
    for (const p of opened.record.passkeys) {
      let mac: Buffer;
      try {
        mac = credentialMac(d.keys, p.credentialId);
      } catch (e) {
        if (!(e instanceof CredentialIdInvalid)) throw e;
        // An ID that is not one canonical text cannot have an entry: the record holds something no binding wrote.
        await d.report("bad_person_record", "person-record");
        continue;
      }
      const hex = mac.toString("hex");
      const h = holders.get(hex) ?? { mac, handles: new Set<string>() };
      h.handles.add(handle);
      holders.set(hex, h);
      refs.push({ ref: p.ref, handle });
    }
  }

  for (const { mac, handles: owners } of holders.values()) {
    if (owners.size > 1) {
      // REQ-CRYPT-111 items 2 and 4: no entry for an ID two records hold, and an alert. An existing entry is never changed or removed.
      result.shared += 1;
      await d.report("bad_person_record", "person-record");
      continue;
    }
    const handle = [...owners][0] as string;
    if ((await d.ring.insertLookupEntry(mac, handle)) === "inserted") {
      result.added += 1;
      continue;
    }
    const found = await d.ring.findLookupEntry(mac);
    if (found === handle || found === null) continue;
    // Another handle's entry is kept, silently: its record does not hold the ID (every record that does was counted above), or did not open, and its open
    // raised the alert. At passkey sign-in it answers as an unknown credential (#283 item 2, #280 item 1).
    result.elsewhere += 1;
  }

  // The sign-in path never inserts a passkey_state row (equal work, Task 6): every credential a record holds has one, counter 0 when it was missing.
  for (const { ref, handle } of refs) {
    await d.owner.query("insert into passkey_state (credential_ref, person_handle, sign_count) values ($1, $2, 0) on conflict do nothing", [ref, handle]);
  }

  // The last write: the step is complete (REQ-CRYPT-129).
  await d.ring.markCredentialEntriesReady();
  if (result.added > 0) d.log(`witan: prepared ${String(result.added)} passkeys for passkey sign-in`);
  return result;
}
