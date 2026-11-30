// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// REQ-SEC-068 items 2 and 3, test build only: one harness host is exempt from the SSRF address check, and a
// per-run harness CA is trusted for the CIMD fetch to that host and nowhere else.
import { createHttpsTransport, httpsTransport, type CimdDeps } from "../oauth/cimd.js";
import { defaultLookup, type Lookup } from "../oauth/ssrf-guard.js";

/** A public address (TEST-NET-3) the guard accepts. The seam transport never connects to it. */
const PLACEHOLDER = "203.0.113.1";

export interface HarnessCimdOptions {
  /** The one exempt host name, matched as sent (the URL's host name, never its resolved address). */
  host: string;
  /** PEM of the per-run harness CA. */
  ca: string;
  /** Resolver for every other name (tests inject one). */
  lookup?: Lookup;
}

/**
 * CIMD fetch deps for the test build. For the exempt name the lookup answers a public placeholder, so the
 * guard passes it by name; the transport then connects to the host's real address, trusting only the harness CA.
 * Every other name goes through the unchanged guard and the system trust roots. https, size, time and the
 * redirect refusal stay enforced by `fetchClientMetadata`.
 */
export function harnessCimdDeps(o: HarnessCimdOptions): CimdDeps {
  const host = o.host.toLowerCase();
  const base = o.lookup ?? defaultLookup;
  const withCa = createHttpsTransport({ ca: o.ca });
  return {
    lookup: async (name) => (name === host ? [PLACEHOLDER] : base(name)),
    transport: async (url, address, opts) => {
      if (url.hostname !== host) return httpsTransport(url, address, opts);
      const real = await defaultLookup(host);
      return withCa(url, real.find((a) => !a.includes(":")) ?? real[0] ?? address, opts);
    },
  };
}
