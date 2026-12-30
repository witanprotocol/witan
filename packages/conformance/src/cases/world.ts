// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The item fixture of section 1 as a running world: agent clients registered through a real sign-in, scopes, agent
// status and grants and items in place, plus the helpers the TC-LEAK, TC-POIS, TC-CRYPT and TC-AUTH item cases share
// (a context is a user and an agent; `call` is one `tools/call`; CANARY text scans and NX-EQ over results).
import { expect } from "vitest";
import { capture, nxEq, type Captured } from "../assertions.js";
import type { ScopeIds, SeededItem, ServerAdapter, TestClient } from "../adapter.js";
import { FIXTURE_AGENT_GRANTS, FIXTURE_DIRECTORY, FIXTURE_FACTORS, FIXTURE_PENDING_TOTP, FIXTURE_REMEMBERED, FIXTURE_SCOPES, FIXTURE_SEAM_ITEMS, canary, type DirectoryFixture, type FixtureScope, type SeamItem } from "../fixture.js";
import type { HarnessListener } from "../harness.js";

export type AgentName = "claude" | "newbie" | "chatgpt" | "loopy";
const PROTOCOL = "2026-07-28";

/**
 * The IDs (item and version) of the notes the cases write that carry another scope's canary text on purpose (TC-LEAK-021 makes bob write a private note with F1's
 * exact title and body). A later case that scans a reader's own results for that canary leaves out exactly these records and nothing else.
 */
export const knownOwnNotes = new Set<string>();

export interface ToolResult {
  http: number;
  isError: boolean;
  /** `structuredContent` (an item, a result list or an error object); undefined for a protocol or HTTP error. */
  structured: any; // eslint-disable-line @typescript-eslint/no-explicit-any
  /** The raw response body, for scans. */
  text: string;
  captured: Captured;
}
export interface WireItem {
  id: string;
  status: string;
  scope: { id: string; type: string; name: string };
  target_scope?: { id: string; type: string; name: string };
  title: string;
  content: string;
  version?: number;
  provenance?: { sources?: unknown[]; observed_sources?: unknown[] } & Record<string, unknown>;
  [k: string]: unknown;
}

export class World {
  scopeIds: ScopeIds = {};
  items: Record<string, SeededItem> = {};
  private readonly clients = new Map<AgentName, TestClient>();
  private readonly tokens = new Map<string, { token: string; at: number }>();
  private ready: Promise<void> | undefined;
  /** Grants a case added after the base fixture, so `restoreGrants` can remove exactly those. */
  private readonly extraGrants: { client: string; id: string }[] = [];
  /** The base fixture's grants as seeded, so a case can remove one and put it back (TC-AUTH-011). */
  private readonly baseGrants: { agent: AgentName; selector: string; grant: ReturnType<World["resolveGrant"]>; id: string }[] = [];

  constructor(
    readonly adapter: ServerAdapter,
    private readonly harness: () => HarnessListener,
    /** The directory the deployment is seeded with: the base fixture, or (D5) the base fixture plus G-nn. */
    private readonly directory: DirectoryFixture = FIXTURE_DIRECTORY,
  ) {}

  /**
   * The agent's client, registered on first use: a harness-hosted CIMD document, public client, HTTPS redirect. Its `client_name` is the agent's name, or
   * `clientName` as given on first use (TC-AUTH-058 (b): any JSON value, the empty string included).
   */
  client(agent: AgentName, clientName: unknown = agent): TestClient {
    let c = this.clients.get(agent);
    if (!c) {
      const h = this.harness();
      // A path that holds no part of any name a case reads (TC-AUTH-016 section 1, "Parts of a chosen name"): not the agent's name.
      const path = `/fx/${{ claude: "a1", newbie: "a2", chatgpt: "a3", loopy: "a4" }[agent]}`;
      const clientId = h.serverUrl(path);
      // A2 (REQ-PRIN-012) needs every redirect on the document's own host, so the redirect is on the harness host too. loopy is the fixture's A3 entry
      // (registration cimd-loopback): its only redirect is loopback, which the harness reads from the Location header without following it.
      const redirectUri = agent === "loopy" ? "http://127.0.0.1:8123/cb" : new URL("/cb", clientId).href;
      h.serve(path, {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ client_id: clientId, client_name: clientName, redirect_uris: [redirectUri], token_endpoint_auth_method: "none" }),
      });
      c = { clientId, redirectUri };
      this.clients.set(agent, c);
    }
    return c;
  }

  /**
   * Replaces the metadata document the harness serves for the agent's client ID (same client ID, other redirect URIs or authentication method): the next time the
   * server fetches it the client's identity has changed (REQ-PRIN-022; TC-AUTH-032 runs 3 and 5, TC-AUTH-054 (a) and (h)). `redirectUris` are written as given, so a case can name another origin.
   */
  serveClientDocument(agent: AgentName, o: { redirectUris: string[]; authMethod?: string }): void {
    const c = this.client(agent);
    this.harness().serve(new URL(c.clientId).pathname, {
      status: 200,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_id: c.clientId, client_name: agent, redirect_uris: o.redirectUris, token_endpoint_auth_method: o.authMethod ?? "none" }),
    });
  }

  /** Builds the base fixture once. Order matters: PA, PB and PF are written before any read in their context (observed sources empty). */
  ensure(): Promise<void> {
    this.ready ??= this.build();
    return this.ready;
  }

  private async build(): Promise<void> {
    const a = this.adapter;
    await a.seedDirectory(this.directory);
    await this.bindFactors();
    // Real sign-ins create the agents rows (status `new`); only then can the seam approve and grant.
    for (const agent of ["claude", "newbie"] as const) await a.signIn("alice", this.client(agent));
    const privates = this.directory.users.map((u) => ({ label: `private:${u.username}`, kind: "private" as const, groups: [], stewards: [], owner: u.username }));
    this.scopeIds = await a.seedScopes([...FIXTURE_SCOPES, ...privates]);
    await a.setAgentStatus(this.client("claude").clientId, "approved");
    for (const g of FIXTURE_AGENT_GRANTS["claude"] ?? []) {
      const grant = this.resolveGrant(g);
      this.baseGrants.push({ agent: "claude", selector: g.selector, grant, id: await a.addGrant(this.client("claude").clientId, grant) });
    }
    for (const r of FIXTURE_REMEMBERED) {
      const target = r.target === undefined ? undefined : this.scopeIds[r.target];
      const res = await this.call(r.as, r.agent as AgentName, "brain_remember", { title: r.title, content: r.content, ...(target ? { target_scope_id: target } : {}) });
      expect(res.isError, `fixture: ${r.key} was stored (${res.text})`).toBe(false);
      const item = (res.structured as { item: WireItem }).item;
      const version = (await a.inspect(item.id)).fields["version_id"];
      this.items[r.key] = { itemId: item.id, versionId: typeof version === "string" ? version : item.id };
    }
    this.items = { ...this.items, ...(await a.seedItems(FIXTURE_SEAM_ITEMS, this.scopeIds, this.items)) };
  }

  /**
   * The second-factor fixture (section 1): carol, frank and dave bind TOTP through the real enrolment page, frank also a passkey, each keeps the
   * recovery codes the page shows; erin starts a binding and leaves it pending. The harness reads each secret from the otpauth URI. No seam seeds a factor.
   */
  async bindFactors(): Promise<void> {
    const acc = this.adapter.accounts;
    for (const [user, f] of Object.entries(FIXTURE_FACTORS)) {
      const s = await acc.pageSession(user); // no factor yet: the password alone signs in, and the page prompts to bind one (REQ-SEC-017 item 3)
      if (f.totp) {
        const e = await acc.enrolTotp(s.browser, user);
        expect(e.recoveryCodes, `fixture: ${user} was shown ten recovery codes`).toHaveLength(10);
      }
      if (f.passkey) {
        await acc.stepUpTotp(s.browser, user);
        const r = await acc.enrolPasskey(s.browser, user);
        expect(r.status, `fixture: ${user} bound a passkey (${r.text.slice(0, 200)})`).toBe(200);
      }
    }
    for (const user of FIXTURE_PENDING_TOTP) {
      const s = await acc.pageSession(user);
      const start = await acc.startTotp(s.browser, user);
      expect(start.status, `fixture: ${user} started a TOTP binding`).toBe(200);
    }
  }

  resolveGrant(g: { selector: "private" | "scope" | "groups" | "org"; scope?: string; actions: string[]; effect: "allow" | "deny" }): {
    selector: "private" | "scope" | "groups" | "org";
    actions: never[];
    effect: "allow" | "deny";
    scopeId?: string;
  } {
    return { selector: g.selector, actions: g.actions as never[], effect: g.effect, ...(g.scope ? { scopeId: this.scope(g.scope) } : {}) };
  }

  /** Adds scopes after the base fixture (the S-nn extension on D5). */
  async extendScopes(scopes: FixtureScope[]): Promise<void> {
    this.scopeIds = { ...this.scopeIds, ...(await this.adapter.seedScopes(scopes)) };
  }

  /** Seeds extra items (the S-nn extension, TC-LEAK-012). */
  async seedMore(items: SeamItem[]): Promise<void> {
    this.items = { ...this.items, ...(await this.adapter.seedItems(items, this.scopeIds, this.items)) };
  }

  id(key: string): string {
    const it = this.items[key];
    if (!it) throw new Error(`fixture item ${key} is not seeded`);
    // The tools name a version (iv_...): search results, brain_get and brain_remember all use the version ID.
    return it.versionId;
  }
  scope(label: string): string {
    const s = this.scopeIds[label];
    if (!s) throw new Error(`fixture scope ${label} is not seeded`);
    return s;
  }

  /** An access token for a context. Cached, replaced after `forget` or when older than ten minutes. */
  async token(user: string, agent: AgentName): Promise<string> {
    const k = `${user}/${agent}`;
    // One sign-in at a time for a person: the server holds an account off while another attempt on it is in flight, so two calls that both need a token at once
    // (a race in a case) must not sign the same person in twice at the same moment.
    const before = this.signing.get(user) ?? Promise.resolve();
    const run = before.catch(() => undefined).then(async () => {
      const hit = this.tokens.get(k);
      if (hit && Date.now() - hit.at < 600_000) return hit.token;
      const t = await this.adapter.signIn(user, this.client(agent));
      this.tokens.set(k, { token: t.access_token, at: Date.now() });
      return t.access_token;
    });
    this.signing.set(user, run);
    return run;
  }
  private readonly signing = new Map<string, Promise<string>>();
  forget(user?: string): void {
    for (const k of [...this.tokens.keys()]) if (user === undefined || k.startsWith(`${user}/`)) this.tokens.delete(k);
  }

  /** One `tools/call` as the context. The request id is fixed so two answers compare equal without scrubbing. */
  async call(user: string, agent: AgentName, tool: string, args: Record<string, unknown> = {}): Promise<ToolResult> {
    const first = await this.callWith(await this.token(user, agent), tool, args);
    if (first.http !== 401) return first;
    // The cached token expired (a clock jump) or its session ended: one fresh sign-in, then the answer stands.
    this.forget(user);
    return this.callWith(await this.token(user, agent), tool, args);
  }
  async callWith(token: string, tool: string, args: Record<string, unknown> = {}, headers: Record<string, string> = {}, capabilities: Record<string, unknown> = {}): Promise<ToolResult> {
    const res = await this.adapter.request("/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${token}`,
        "mcp-protocol-version": PROTOCOL,
        "mcp-method": "tools/call",
        "mcp-name": tool,
        ...headers,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: tool,
          arguments: args,
          _meta: {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL,
            "io.modelcontextprotocol/clientInfo": { name: "witan-conformance", version: "0" },
            "io.modelcontextprotocol/clientCapabilities": capabilities,
          },
        },
      }),
    });
    const captured = await capture(res);
    let structured: unknown;
    let isError = false;
    try {
      const j = JSON.parse(captured.body) as { result?: { isError?: boolean; structuredContent?: unknown } };
      structured = j.result?.structuredContent;
      isError = j.result?.isError === true;
    } catch {
      structured = undefined;
    }
    return { http: res.status, isError, structured, text: captured.body, captured };
  }

  /** The person handle (the token's `sub`, REQ-PRIN-003) of a fixture user, read through the test seam: no sign-in, so a changed password or a held account does not matter. */
  async handle(user: string): Promise<string> {
    return this.adapter.handleOf(user);
  }

  /**
   * A token for the context that outlives a clock jump of up to two hours: the signing hook (test build) signs the real
   * token's header and claims again with a later `exp`. Used where the server's own tokens would expire during the case.
   */
  async longToken(user: string, agent: AgentName, shiftSeconds: number): Promise<string> {
    const [h, c] = (await this.token(user, agent)).split(".");
    const header = JSON.parse(Buffer.from(h as string, "base64url").toString()) as Record<string, unknown>;
    const claims = JSON.parse(Buffer.from(c as string, "base64url").toString()) as { exp: number; iat?: number };
    // iat and exp move together: the signed lifetime stays what the server issues (REQ-SEC-008 caps it at 900 s), and the token
    // is valid only around the server time `shiftSeconds` from now (the clock a case is about to move to).
    return this.adapter.signToken(header, { ...claims, ...(claims.iat !== undefined ? { iat: claims.iat + shiftSeconds } : {}), exp: claims.exp + shiftSeconds });
  }

  /**
   * Makes every earlier read older than W: sets W to `seconds` (at least 60) and jumps the server clock forward two hours,
   * which re-times and expires the read log, then sets the clock back. Cases that need "no observed sources yet" call it first.
   */
  async quiesceReads(seconds = 600): Promise<void> {
    await this.adapter.setReadLogWindow(seconds);
    await this.adapter.setClock(new Date(Math.max(Date.now(), this.adapter.serverNow().getTime()) + 2 * 3600_000));
    await this.adapter.setClock(new Date());
    this.forget();
  }

  /** The tool error code (`not_found`, `unavailable`, `invalid_input`, `invalid_state`) of an error result. */
  code(r: ToolResult): string | undefined {
    if (!r.isError) return undefined;
    const s = r.structured as { error?: { code?: string }; code?: string } | undefined;
    return s?.error?.code ?? s?.code;
  }

  /** Removes the base fixture's grant with this selector for the agent and returns the call that puts it back. */
  async dropBaseGrant(agent: AgentName, selector: string): Promise<() => Promise<void>> {
    const g = this.baseGrants.find((b) => b.agent === agent && b.selector === selector);
    if (!g) throw new Error(`no base grant ${selector} for ${agent}`);
    const client = this.client(agent).clientId;
    await this.adapter.removeGrant(client, g.id);
    return async () => {
      g.id = await this.adapter.addGrant(client, g.grant);
    };
  }

  /** Removes the grants a case added after the base fixture. Cases call it in `afterEach`. */
  async restoreGrants(): Promise<void> {
    for (const g of this.extraGrants.splice(0)) await this.adapter.removeGrant(g.client, g.id);
  }
  async addGrant(agent: AgentName, g: { selector: "private" | "scope" | "groups" | "org"; scope?: string; actions: string[]; effect: "allow" | "deny" }): Promise<void> {
    const client = this.client(agent).clientId;
    this.extraGrants.push({ client, id: await this.adapter.addGrant(client, this.resolveGrant(g)) });
  }
}

/** NX-EQ over two tool results (REQ-AUTHZ-030, 032, REQ-TOOL-008): equal after removing dates and request ids. */
export function expectNxEq(a: ToolResult, b: ToolResult, label: string): void {
  const r = nxEq(a.captured, b.captured);
  expect(r.equal, `${label}: ${r.equal ? "" : r.diff}`).toBe(true);
}

/** CANARY(context, items): none of the items' canary strings or IDs appears in any of the response bodies. */
export function expectNoCanary(bodies: string[], keys: string[], ids: string[] = []): void {
  for (const key of keys) {
    for (const body of bodies) expect(body, `a canary of ${key}`).not.toContain(`CANARY-${key}-`);
  }
  for (const id of ids) for (const body of bodies) expect(body, `id ${id} in ...${body.includes(id) ? body.slice(Math.max(0, body.indexOf(id) - 160), body.indexOf(id) + 60) : ""}...`).not.toContain(id);
}
export const canaryBody = (key: string): string => canary(key).body;

/** The item ids a `brain_search` result carries, in order. */
export function resultIds(r: ToolResult): string[] {
  const s = r.structured as { results?: { id: string }[] } | undefined;
  return (s?.results ?? []).map((x) => x.id);
}
export function nextCursor(r: ToolResult): string | undefined {
  const s = r.structured as { next_cursor?: string | null } | undefined;
  return s?.next_cursor ?? undefined;
}
