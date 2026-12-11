// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin page (slice 3). Every admin route is registered here, through the admin route wrapper (plan Task 1), against the services contract of
// `src/admin/api.ts`. Nothing is registered yet.
import type { FastifyInstance } from "fastify";
import type { AdminServices, SetupPageService } from "../../admin/api.js";
import type { Sessions } from "../../auth/sessions.js";
import type { Clock } from "../../clock.js";
import type { Config } from "../../config.js";
import { registerSetupAccount } from "../setup-account.js";
import { registerAccountConfirm } from "./account-confirm.js";
import { registerAccounts } from "./accounts.js";
import { registerAgents } from "./agents.js";
import { registerAlerts } from "./alerts.js";
import { registerAudit } from "./audit.js";
import { registerSettings } from "./settings.js";
import { registerGroups } from "./groups.js";
import { registerOverview } from "./overview.js";
import { registerScopes } from "./scopes.js";

export interface AdminDeps {
  cfg: Config;
  sessions: Sessions;
  clock: Clock;
  services: AdminServices;
  /** The public setup page's service (REQ-PRIN-029 item 4), when the build has it. */
  setup?: SetupPageService;
  /** The trusted-proxy matcher of the sign-in throttle: the setup page takes its source as the sign-in page does (REQ-SEC-062). None trusts no proxy. */
  isTrusted?: (address: string) => boolean;
  /** True only in the test build. */
  testBuild?: boolean;
  /** The services are a test fake: allowed only with `testBuild` (plan Task 1). */
  fakeResolver?: boolean;
}

export function registerAdmin(app: FastifyInstance, deps: AdminDeps): void {
  registerOverview(app, deps);
  registerAccounts(app, deps);
  registerAccountConfirm(app, deps);
  registerGroups(app, deps);
  registerScopes(app, deps);
  registerAgents(app, deps);
  registerAlerts(app, deps);
  registerAudit(app, deps);
  registerSettings(app, deps);
  registerSetupAccount(app, deps);
}
