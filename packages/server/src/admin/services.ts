// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin services the page calls (plan Task 0's contract), put together from the slice 3 services as they are built. A method not built yet still
// rejects with `NotBuiltYet` (#122), so the page answers it as an error and never as a success.
import { notBuiltServices, type AdminServices } from "./api.js";
import { cancelAccountSetupCode, createAccount, reissueSetupCode } from "./accounts-create.js";
import {
  accountByHandle,
  accountDetail,
  disableAccount,
  enableAccount,
  listPage,
  reenableAccountPassword,
  resetAccount,
  revokeAccountSessions,
  saveRoles,
  searchAccounts,
  type AccountServiceDeps,
} from "./accounts.js";

export type AdminServiceDeps = AccountServiceDeps;

export function buildAdminServices(d: AdminServiceDeps): AdminServices {
  const s = notBuiltServices();
  s.accounts.create = (actor, token, input) => createAccount(d, actor, token, input);
  s.accounts.issueSetupCode = (actor, token, handle) => reissueSetupCode(d, actor, token, handle);
  s.accounts.cancelSetupCode = (actor, token, handle) => cancelAccountSetupCode(d, actor, token, handle);
  s.accounts.list = (actor, q) => listPage(d, actor, q);
  s.accounts.search = (actor, term) => searchAccounts(d, actor, term);
  s.accounts.byHandle = (actor, text) => accountByHandle(d, actor, text);
  s.accounts.detail = (actor, handle) => accountDetail(d, actor, handle);
  s.accounts.disable = (actor, token, handle) => disableAccount(d, actor, token, handle);
  s.accounts.enable = (actor, token, handle) => enableAccount(d, actor, token, handle);
  s.accounts.saveRoles = (actor, token, handle, input) => saveRoles(d, actor, token, handle, input);
  s.accounts.revokeSessions = (actor, token, handle) => revokeAccountSessions(d, actor, token, handle);
  s.accounts.reenablePassword = (actor, token, handle) => reenableAccountPassword(d, actor, token, handle);
  s.accounts.reset = (actor, token, handle, input) => resetAccount(d, actor, token, handle, input);
  return s;
}
