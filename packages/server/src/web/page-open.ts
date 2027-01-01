// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Opens the titles and contents of the versions a human page was permitted to read (the approval page and the declassification page share it). The only
// decryption call is `openVersions`, which takes permits only; an integrity failure leaves the version out and is recorded once the page's connection is back.
import type { Permit, PagePermit } from "../authz/permit.js";
import type { PageCtx } from "../authz/page.js";
import { openVersions, type IntegrityReason, type ItemBody } from "../items/sealing.js";
import { loadSealedRows } from "../items/store.js";
import { unchangedOf, type ToolDeps } from "../tools/shared.js";

export type PageOpener = (ctx: PageCtx, permits: readonly (Permit | PagePermit)[]) => Promise<{ bodies: Map<string, ItemBody>; later: () => Promise<void> }>;

export function pageOpener(tools: ToolDeps, reportIntegrity: (reason: IntegrityReason, keyId: string) => Promise<unknown>): PageOpener {
  return async (ctx, permits) => {
    const failures: Array<[IntegrityReason, string]> = [];
    const r = await openVersions(permits, {
      keys: tools.keys,
      ring: tools.ring,
      audit: ctx.audit,
      loadRows: (ids) => loadSealedRows(ctx.client, ids),
      report: async (reason, keyId) => void failures.push([reason, keyId]),
      unchanged: unchangedOf(tools),
    });
    return { bodies: r.opened, later: async () => void (await Promise.all(failures.map(([reason, keyId]) => reportIntegrity(reason, keyId)))) };
  };
}
