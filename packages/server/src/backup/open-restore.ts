// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Config } from "../config.js";
import { StartupRefusal } from "../crypto/key-service.js";
import { createKeyringOwner, FINISH_RESTORE } from "../keyring/store.js";

/**
 * Nothing starts on a backup that was put back in part (REQ-CRYPT-062). `bootstrap.ts` calls it twice: before any migration, and once the serving lock is held. It reads the
 * mark as the owner of the keyring, on a connection that it closes before it returns. The serving role cannot read the mark: in a database that was just put back it may
 * have no login or not exist yet, and a right to read it would stay with the server for good.
 */
export async function refuseOpenRestore(cfg: Config): Promise<void> {
  const ring = await createKeyringOwner(cfg).catch((e: unknown) => {
    if ((e as { code?: string }).code === "3D000") return null; // no keyring yet
    throw e;
  });
  const open = await ring
    ?.restoreOpen()
    .catch((e: unknown) => {
      if ((e as { code?: string }).code === "3D000") return null;
      throw e;
    })
    .finally(() => ring.close());
  if (open) {
    throw new StartupRefusal("restore_open", `witan: cannot start. A backup was put back at ${open.at.toISOString()}, and that is not finished.\nFinish it with the server stopped, in the service backup: ${FINISH_RESTORE}`);
  }
}
