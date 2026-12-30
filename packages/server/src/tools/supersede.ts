// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_supersede (REQ-TOOL-801, 802, REQ-WRT-030, 031, 033). Writes a corrected version of a note. A correction of a published version is `pending` to that
// version's own scope (T2), and the version stays as it is until the correction is published. A correction of the caller's own private version is `private`
// (T1) and replaces it at once (T6). It is the write of `brain_remember` with the predecessor named: the same order, one path to the store.
import type { TokenContext } from "../oauth/tokens.js";
import { writeNote, type NoteArgs } from "./remember.js";
import { INVALID_INPUT, INVALID_STATE, NOT_CORRECTABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import type { ToolDeps } from "./shared.js";

export async function brainSupersede(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_supersede", args)) return INVALID_INPUT;
  const { item_id: predecessorId, ...note } = args as Omit<NoteArgs, "target_scope_id"> & { item_id: string };
  const r = await writeNote(d, token, note, predecessorId);
  if ("item" in r) return success({ item: r.item, predecessor_id: predecessorId });
  return r === INVALID_STATE ? NOT_CORRECTABLE : r;
}
