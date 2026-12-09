// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin services the page calls (plan Task 0's contract), put together from the slice 3 services as they are built. A method not built yet still
// rejects with `NotBuiltYet` (#122), so the page answers it as an error and never as a success.
import { notBuiltServices, type AdminServices } from "./api.js";
import { cancelAccountSetupCode, createAccount, reissueSetupCode, type AccountAdminDeps } from "./accounts-create.js";

export type AdminServiceDeps = AccountAdminDeps;

export function buildAdminServices(d: AdminServiceDeps): AdminServices {
  const s = notBuiltServices();
  s.accounts.create = (actor, token, input) => createAccount(d, actor, token, input);
  s.accounts.issueSetupCode = (actor, token, handle) => reissueSetupCode(d, actor, token, handle);
  s.accounts.cancelSetupCode = (actor, token, handle) => cancelAccountSetupCode(d, actor, token, handle);
  return s;
}
