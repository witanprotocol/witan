// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { mintId } from "../ids.js";

/** The ID shared by every record written for one action (REQ-AUD-010 `action_id`, REQ-CRYPT-015): a random ID, never a counter or a time. */
declare const actionIdBrand: unique symbol;
export type ActionId = string & { readonly [actionIdBrand]: true };

export const ACTION_ID_PREFIX = "act_";

/** The one place an `ActionId` is minted. Builders of caused records take the causing action's ID and have no path to this function (Task 12 type test). */
export function newActionId(): ActionId {
  return mintId(ACTION_ID_PREFIX) as ActionId;
}
