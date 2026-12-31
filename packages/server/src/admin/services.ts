// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin services the page calls (plan Task 0's contract), put together from the slice 3 services as they are built. A method not built yet still
// rejects with `NotBuiltYet` (#122), so the page answers it as an error and never as a success.
import {
  notBuiltServices,
  type AdminActor,
  type AdminServices,
  type AgentApproveInput,
  type AgentRef,
  type AlertId,
  type FormKind,
  type FormToken,
  type GrantSetting,
  type GroupId,
  type KeptInput,
  type ScopeCreateInput,
  type ScopeId,
  type SigningKeyId,
  type SigningKeyReason,
} from "./api.js";
import type { PersonHandle } from "../directory/types.js";
import type { Sessions } from "../auth/sessions.js";
import { resolveAdminAccess } from "./actor.js";
import { markAlertSeen } from "./alerts.js";
import type { DraftStore } from "./drafts.js";
import { sameState } from "./commit.js";
import { formTarget } from "./forms.js";
import { alertsFor, banners, changeStatus, overview, type ShellServiceDeps } from "./overview.js";
import { cancelAccountSetupCode, createAccount, CREATE_FORM_REF, reissueSetupCode } from "./accounts-create.js";
import {
  accountByHandle,
  accountDetail,
  disableAccount,
  enableAccount,
  listPage,
  reenableAccountPassword,
  resetAccount,
  revokeAccountSessions,
  removeDisplayName,
  saveRoles,
  searchAccounts,
  setDisplayName,
} from "./accounts.js";
import { agentDetail, approveAgent, blockAgent, giveAgentGrantAgain, listAgents, saveAgentGrants, unblockAgent } from "./agents.js";
import { listKeys, revokeKey, ROTATE_REF, rotateKey } from "./keys.js";
import { ORG_NAME_REF, setOrgName, settingsView, setWindow, WINDOW_REF } from "./settings.js";
import { auditPage, chainHead, checkLog, type AuditServiceDeps } from "./audit.js";
import { addMembers, createGroup, deleteGroup, groupDetail, listGroups, NEW_GROUP_REF, removeMember, renameGroup } from "./groups.js";
import { addSteward, createScope, describeScope, listScopes, mapGroup, NEW_SCOPE_REF, removeSteward, renameScope, scopeDetail, unmapGroup } from "./scopes.js";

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
    (await markAlertSeen(d.pool, actor.handle, id)) ? { kind: "done", line: "alert_seen" } : { kind: "stale", why: "changed" };
  // REQ-ADM-005 item 6, for every form: the page's new token is bound to the object as the page shows it, so a draft submitted in another state is not given back.
  s.draft = async (actor, key, form): Promise<KeptInput | "changed" | null> => {
    const kept = d.drafts?.get(actor.pageSessionId, key, form);
    if (!kept) return null;
    const shown = form.token === undefined ? null : await formTarget(d.pool, actor.pageSessionId, form.token);
    return shown?.kind === form.kind && shown.objectRef === form.objectRef && sameState(form.kind, kept.bound, shown.bound) ? kept.input : "changed";
  };
  s.moved = async (actor, form) => {
    const [shown, posted] = await Promise.all([formTarget(d.pool, actor.pageSessionId, form.token), formTarget(d.pool, actor.pageSessionId, form.posted)]);
    const own = posted?.kind === form.kind && posted.objectRef === form.objectRef ? posted.bound : {};
    return !sameState(form.kind, own, shown?.bound ?? {});
  };
  /**
   * REQ-ADM-005 item 1: the submit of a form that keeps a draft discards that form's drafts first, whatever the outcome, but only when the token is this
   * page session's token for that same form (kind and object): a refused submit carrying another form's token drops nothing (Rex).
   */
  const submitted =
    <A extends unknown[], R>(kind: FormKind, objectRef: (args: NoInfer<A>) => string, run: (actor: AdminActor, token: FormToken, ...args: A) => Promise<R>) =>
    async (actor: AdminActor, token: FormToken, ...args: A): Promise<R> => {
      if (d.drafts) {
        const target = await formTarget(d.pool, actor.pageSessionId, token);
        const ref = objectRef(args);
        if (target && target.kind === kind && target.objectRef === ref) d.drafts.dropForm(actor.pageSessionId, kind, ref);
      }
      return run(actor, token, ...args);
    };
  const fixed = (ref: string) => () => ref;
  const first = (args: readonly unknown[]): string => String(args[0]);
  s.accounts.create = submitted("account.create", fixed(CREATE_FORM_REF), (actor, token, input: Parameters<AdminServices["accounts"]["create"]>[2]) => createAccount(d, actor, token, input));
  s.accounts.issueSetupCode = submitted("account.setup_code", first, (actor, token, handle: PersonHandle) => reissueSetupCode(d, actor, token, handle));
  s.accounts.cancelSetupCode = (actor, token, handle) => cancelAccountSetupCode(d, actor, token, handle);
  s.accounts.list = (actor, q) => listPage(d, actor, q);
  s.accounts.search = (actor, term) => searchAccounts(d, actor, term);
  s.accounts.byHandle = (actor, text) => accountByHandle(d, actor, text);
  s.accounts.detail = (actor, handle) => accountDetail(d, actor, handle);
  s.accounts.disable = (actor, token, handle) => disableAccount(d, actor, token, handle);
  s.accounts.enable = (actor, token, handle) => enableAccount(d, actor, token, handle);
  s.accounts.saveRoles = submitted("account.roles", first, (actor, token, handle: PersonHandle, input: Parameters<AdminServices["accounts"]["saveRoles"]>[3]) =>
    saveRoles(d, actor, token, handle, input),
  );
  s.accounts.setDisplayName = submitted("account.display_name", first, (actor, token, handle: PersonHandle, input: { name: string }) => setDisplayName(d, actor, token, handle, input));
  s.accounts.removeDisplayName = submitted("account.display_name", first, (actor, token, handle: PersonHandle) => removeDisplayName(d, actor, token, handle));
  s.accounts.revokeSessions = (actor, token, handle) => revokeAccountSessions(d, actor, token, handle);
  s.accounts.reenablePassword = (actor, token, handle) => reenableAccountPassword(d, actor, token, handle);
  s.accounts.reset = submitted("account.reset", first, (actor, token, handle: PersonHandle, input: Parameters<AdminServices["accounts"]["reset"]>[3]) =>
    resetAccount(d, actor, token, handle, input),
  );
  s.groups.list = (actor) => listGroups(d, actor);
  s.groups.detail = (actor, id) => groupDetail(d, actor, id);
  s.groups.create = submitted("group.create", fixed(NEW_GROUP_REF), (actor, token, input: { name: string }) => createGroup(d, actor, token, input));
  s.groups.rename = submitted("group.rename", first, (actor, token, id: GroupId, input: { name: string }) => renameGroup(d, actor, token, id, input));
  s.groups.delete = (actor, token, id) => deleteGroup(d, actor, token, id);
  s.groups.addMembers = submitted("group.member_add", first, (actor, token, id: GroupId, input: { handles: PersonHandle[]; term?: string }) => addMembers(d, actor, token, id, input));
  s.groups.removeMember = (actor, token, id, handle) => removeMember(d, actor, token, id, handle);
  s.scopes.list = (actor) => listScopes(d, actor);
  s.scopes.detail = (actor, id) => scopeDetail(d, actor, id);
  s.scopes.create = submitted("scope.create", fixed(NEW_SCOPE_REF), (actor, token, input: ScopeCreateInput) => createScope(d, actor, token, input));
  s.scopes.rename = submitted("scope.rename", first, (actor, token, id: ScopeId, input: { name: string }) => renameScope(d, actor, token, id, input));
  s.scopes.describe = submitted("scope.describe", first, (actor, token, id: ScopeId, input: { description: string }) => describeScope(d, actor, token, id, input));
  s.scopes.map = (actor, token, id, group) => mapGroup(d, actor, token, id, group);
  s.scopes.unmap = (actor, token, id, group) => unmapGroup(d, actor, token, id, group);
  s.scopes.addSteward = (actor, token, id, handle) => addSteward(d, actor, token, id, handle);
  s.scopes.removeSteward = (actor, token, id, handle) => removeSteward(d, actor, token, id, handle);
  s.agents.list = (actor) => listAgents(d, actor);
  s.agents.detail = (actor, ref) => agentDetail(d, actor, ref);
  s.agents.approve = submitted("agent.approve", first, (actor, token, ref: AgentRef, input: AgentApproveInput) => approveAgent(d, actor, token, ref, input));
  s.agents.saveGrants = submitted("agent.grants", first, (actor, token, ref: AgentRef, input: { cells: GrantSetting[] }) => saveAgentGrants(d, actor, token, ref, input));
  s.agents.giveAgain = (actor, token, ref, cell) => giveAgentGrantAgain(d, actor, token, ref, cell);
  s.agents.block = (actor, token, ref) => blockAgent(d, actor, token, ref);
  s.agents.unblock = (actor, token, ref) => unblockAgent(d, actor, token, ref);
  s.settings.view = (actor) => settingsView(d, actor);
  s.settings.setWindow = submitted("setting.window", fixed(WINDOW_REF), (actor, token, input: Parameters<AdminServices["settings"]["setWindow"]>[2]) => setWindow(d, actor, token, input));
  s.settings.setOrgName = submitted("setting.org_name", fixed(ORG_NAME_REF), (actor, token, input: { name: string }) => setOrgName(d, actor, token, input));
  s.keys.list = (actor) => listKeys(d, actor);
  s.keys.rotate = submitted("key.rotate", fixed(ROTATE_REF), (actor, token, input: { reason: SigningKeyReason | null }) => rotateKey(d, actor, token, input));
  s.keys.revoke = submitted("key.revoke", first, (actor, token, keyId: SigningKeyId, input: { reason: SigningKeyReason | null }) => revokeKey(d, actor, token, keyId, input));
  s.audit.page = (actor, q) => auditPage(d, actor, q);
  s.audit.check = (actor, input) => checkLog(d, actor, input);
  s.audit.head = (actor) => chainHead(d, actor);
  return s;
}
