// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin services the page calls (plan Task 0's contract), put together from the slice 3 services as they are built. A method not built yet still
// rejects with `NotBuiltYet` (#122), so the page answers it as an error and never as a success.
import { notBuiltServices, type AdminServices, type AlertId, type KeptInput } from "./api.js";
import type { Sessions } from "../auth/sessions.js";
import { resolveAdminAccess } from "./actor.js";
import { markAlertSeen } from "./alerts.js";
import type { DraftStore } from "./drafts.js";
import { formTarget } from "./forms.js";
import { alertsFor, banners, changeStatus, overview, type ShellServiceDeps } from "./overview.js";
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
} from "./accounts.js";
import { agentDetail, approveAgent, blockAgent, giveAgentGrantAgain, listAgents, saveAgentGrants, unblockAgent } from "./agents.js";
import { listKeys, revokeKey, rotateKey } from "./keys.js";
import { setOrgName, settingsView, setWindow } from "./settings.js";
import { auditPage, chainHead, checkLog, type AuditServiceDeps } from "./audit.js";
import { addMembers, createGroup, deleteGroup, groupDetail, listGroups, removeMember, renameGroup } from "./groups.js";
import { addSteward, createScope, describeScope, listScopes, mapGroup, removeSteward, renameScope, scopeDetail, unmapGroup } from "./scopes.js";

export interface AdminServiceDeps extends ShellServiceDeps {
  /** The page session getters the route wrapper's class decision reads (REQ-SEC-082 items 2 and 3). */
  sessions: AuditServiceDeps["sessions"] & Pick<Sessions, "getPageOrBindingSession" | "getRecoverySession">;
  drafts?: AuditServiceDeps["drafts"] & Pick<DraftStore, "get" | "dropForm">;
}

export function buildAdminServices(d: AdminServiceDeps): AdminServices {
  const s = notBuiltServices();
  s.access = (cookie) => resolveAdminAccess({ sessions: d.sessions, pool: d.pool }, cookie);
  s.banners = () => banners(d);
  s.changeStatus = (actor) => changeStatus(d, actor);
  s.overview = (actor) => overview(d, actor);
  s.alerts.list = (actor) => alertsFor(d, actor);
  s.alerts.markSeen = async (actor, id: AlertId) =>
    (await markAlertSeen(d.pool, actor.handle, id, d.clock.now())) ? { kind: "done", line: "alert_seen" } : { kind: "stale", why: "changed" };
  s.draft = async (actor, key, form): Promise<KeptInput | null> => d.drafts?.get(actor.pageSessionId, key, form)?.input ?? null;
  s.dropDrafts = async (actor, token) => {
    if (!d.drafts) return;
    const target = await formTarget(d.pool, actor.pageSessionId, token);
    if (target) d.drafts.dropForm(actor.pageSessionId, target.kind, target.objectRef);
  };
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
  s.groups.list = (actor) => listGroups(d, actor);
  s.groups.detail = (actor, id) => groupDetail(d, actor, id);
  s.groups.create = (actor, token, input) => createGroup(d, actor, token, input);
  s.groups.rename = (actor, token, id, input) => renameGroup(d, actor, token, id, input);
  s.groups.delete = (actor, token, id) => deleteGroup(d, actor, token, id);
  s.groups.addMembers = (actor, token, id, input) => addMembers(d, actor, token, id, input);
  s.groups.removeMember = (actor, token, id, handle) => removeMember(d, actor, token, id, handle);
  s.scopes.list = (actor) => listScopes(d, actor);
  s.scopes.detail = (actor, id) => scopeDetail(d, actor, id);
  s.scopes.create = (actor, token, input) => createScope(d, actor, token, input);
  s.scopes.rename = (actor, token, id, input) => renameScope(d, actor, token, id, input);
  s.scopes.describe = (actor, token, id, input) => describeScope(d, actor, token, id, input);
  s.scopes.map = (actor, token, id, group) => mapGroup(d, actor, token, id, group);
  s.scopes.unmap = (actor, token, id, group) => unmapGroup(d, actor, token, id, group);
  s.scopes.addSteward = (actor, token, id, handle) => addSteward(d, actor, token, id, handle);
  s.scopes.removeSteward = (actor, token, id, handle) => removeSteward(d, actor, token, id, handle);
  s.agents.list = (actor) => listAgents(d, actor);
  s.agents.detail = (actor, ref) => agentDetail(d, actor, ref);
  s.agents.approve = (actor, token, ref, input) => approveAgent(d, actor, token, ref, input);
  s.agents.saveGrants = (actor, token, ref, input) => saveAgentGrants(d, actor, token, ref, input);
  s.agents.giveAgain = (actor, token, ref, cell) => giveAgentGrantAgain(d, actor, token, ref, cell);
  s.agents.block = (actor, token, ref) => blockAgent(d, actor, token, ref);
  s.agents.unblock = (actor, token, ref) => unblockAgent(d, actor, token, ref);
  s.settings.view = (actor) => settingsView(d, actor);
  s.settings.setWindow = (actor, token, input) => setWindow(d, actor, token, input);
  s.settings.setOrgName = (actor, token, input) => setOrgName(d, actor, token, input);
  s.keys.list = (actor) => listKeys(d, actor);
  s.keys.rotate = (actor, token, input) => rotateKey(d, actor, token, input);
  s.keys.revoke = (actor, token, keyId, input) => revokeKey(d, actor, token, keyId, input);
  s.audit.page = (actor, q) => auditPage(d, actor, q);
  s.audit.check = (actor, input) => checkLog(d, actor, input);
  s.audit.head = (actor) => chainHead(d, actor);
  return s;
}
