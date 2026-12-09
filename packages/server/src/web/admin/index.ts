// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin page (slice 3). Every admin route is registered here, through the admin route wrapper (plan Task 1), against the services contract of
// `src/admin/api.ts`. Nothing is registered yet.
import type { FastifyInstance } from "fastify";
import type { AdminServices, SetupPageService } from "../../admin/api.js";
import type { Sessions } from "../../auth/sessions.js";
import type { Clock } from "../../clock.js";
import type { Config } from "../../config.js";
import { registerOverview } from "./overview.js";

export interface AdminDeps {
  cfg: Config;
  sessions: Sessions;
  clock: Clock;
  services: AdminServices;
  /** The public setup page's service (REQ-PRIN-029 item 4), when the build has it. */
  setup?: SetupPageService;
  /** True only in the test build. */
  testBuild?: boolean;
  /** The services are a test fake: allowed only with `testBuild` (plan Task 1). */
  fakeResolver?: boolean;
}

export function registerAdmin(app: FastifyInstance, deps: AdminDeps): void {
  registerOverview(app, deps);
}
