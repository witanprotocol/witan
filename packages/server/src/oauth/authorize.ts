// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyInstance, FastifyReply } from "fastify";
import type { Pool } from "pg";
import { SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import { csrfOk, issueCsrf } from "../web/signin.js";
import type { Notices } from "../accounts/notices.js";
import { authorizeGate } from "../accounts/signin.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { html, nameBlock, text, type Html } from "../web/html.js";
import { forbiddenPage, page, sendHtml } from "../web/layout.js";
import { humanRoute } from "../web/pages.js";
import { assuranceLevel, getAgent, recordRedemption } from "../agents/registry.js";
import type { Audit } from "../audit/index.js";
import { getOrgId } from "../directory/org.js";
import { resolveClient, UnknownClient, type Client } from "./clients.js";
import type { CimdDeps } from "./cimd.js";
import { matchRedirectUri } from "./redirect.js";
import { hashSecret, newSecret } from "./refresh.js";
import { issuerOf, resourceOf } from "./tokens.js";

export interface AuthorizeDeps {
  cfg: Config;
  pool: Pool;
  clock: Clock;
  sessions: Sessions;
  /** Unread notices are shown once before consent (Task 4). Absent in tests that build no notice page. */
  notices?: Notices;
  /** The sealed person records: with them, a session without a verified factor is accepted only for an account with no bound factor (Kai PI6). */
  accounts?: AccountRecordStore;
  cimd?: CimdDeps;
  audit?: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
}

const CODE_LIFETIME_MS = 60_000;
const CONSENT_LIFETIME_MS = 10 * 60_000;
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
/** The server's own words on the consent page that a case looks for: its declared agent texts of the test build (conformance section 1). */
export const CONSENT_TEXT = {
  a3Warning: "This application runs on your own computer.",
  a4Warning: "This application's identity cannot be confirmed.",
  registered: "registered with this server",
} as const;

type Params = Record<string, string | undefined>;

interface Valid {
  client: Client;
  redirectUri: string;
  challenge: string;
  state: string | undefined;
  resource: string;
}

/** Identifies the request the user is shown, so an approval cannot be applied to a different one. */
function requestHash(v: Valid): string {
  return hashSecret(JSON.stringify([v.client.clientId, v.redirectUri, v.challenge, v.state ?? "", v.resource]));
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

export function registerAuthorize(app: FastifyInstance, deps: AuthorizeDeps): void {
  const { cfg, pool, clock, sessions } = deps;
  const issuer = issuerOf(cfg);

  const errorPage = (reply: FastifyReply, msg: string) =>
    sendHtml(reply, 400, page("Cannot sign in", html`<h1>Cannot sign in</h1><p class="error" role="alert">${msg}</p>`));

  function redirectBack(reply: FastifyReply, status: 302 | 303, v: Pick<Valid, "redirectUri" | "state">, q: Record<string, string>) {
    const u = new URL(v.redirectUri);
    for (const [k, val] of Object.entries(q)) u.searchParams.set(k, val);
    if (v.state) u.searchParams.set("state", v.state);
    u.searchParams.set("iss", issuer);
    return reply.code(status).header("cache-control", "no-store").header("location", u.href).send();
  }

  /** Client and redirect URI first (never redirect to an unverified URI), then the rest. */
  async function validate(
    p: Params,
  ): Promise<{ ok: true; v: Valid } | { ok: false; page: string } | { ok: false; redirect: { redirectUri: string; state: string | undefined; error: string } }> {
    const clientId = str(p["client_id"]);
    const redirectUri = str(p["redirect_uri"]);
    if (!clientId || !redirectUri) return { ok: false, page: "The request is missing client_id or redirect_uri." };
    let client: Client;
    try {
      client = await resolveClient(pool, clientId, deps.cimd);
    } catch (e) {
      if (e instanceof UnknownClient) return { ok: false, page: "This application is not known to Witan." };
      throw e;
    }
    // Slice 1 serves public clients only. A client that declares any other method must not be treated as public (REQ-SEC-003, ruling #62).
    if (client.tokenEndpointAuthMethod !== "none") {
      return {
        ok: false,
        page: `This application asks to authenticate with ${client.tokenEndpointAuthMethod}, which this server does not support yet. It cannot connect.`,
      };
    }
    const match = matchRedirectUri(client.redirectUris, redirectUri);
    if (!match.ok) return { ok: false, page: "The redirect address is not registered for this application." };
    const state = str(p["state"]);
    const back = (error: string) => ({ ok: false as const, redirect: { redirectUri, state, error } });
    if (p["response_type"] !== "code") return back("unsupported_response_type");
    const challenge = str(p["code_challenge"]);
    if (!challenge || p["code_challenge_method"] !== "S256" || !CHALLENGE.test(challenge)) return back("invalid_request");
    const resource = str(p["resource"]) ?? resourceOf(cfg);
    if (resource !== resourceOf(cfg)) return back("invalid_target");
    return { ok: true, v: { client, redirectUri, challenge, state, resource } };
  }

  humanRoute(app, { method: "GET", path: "/authorize", session: "page" }, async (req, reply) => {
    const q = req.query as Params;
    const r = await validate(q);
    if (!r.ok) {
      if ("page" in r) return errorPage(reply, r.page);
      return redirectBack(reply, 302, r.redirect, { error: r.redirect.error });
    }
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    const gate = await authorizeGate(deps.accounts, session);
    if (gate === "unavailable") return sendHtml(reply, 503, page("Sign in", html`<h1>Sign-in is unavailable</h1><p>Try again in a few minutes.</p>`));
    if (gate === "reauth") return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    // Unread notices are shown once before the flow continues (Task 4); Continue returns here.
    const noticePage = deps.notices ? await deps.notices.interstitialFor(session.id, session.handle, req.url) : null;
    if (noticePage) return reply.code(302).header("location", noticePage).send();
    return consentStep(reply, session, r.v);
  });

  const isBlocked = async (clientId: string): Promise<boolean> => (await getAgent(pool, clientId))?.status === "blocked";

  /**
   * What a signed-in human is shown for a valid request: the consent form, or, for a blocked agent, the words that say so and a way back, with no approval
   * (REQ-SEC-086). Both carry a nonce of their own: the way back is the form's `deny`, so the client gets `access_denied`.
   */
  async function consentStep(reply: FastifyReply, session: PageSession, v: Valid) {
    const { client, redirectUri } = v;
    const entry = await getAgent(pool, client.clientId);
    const blocked = entry?.status === "blocked";
    // No redemption can follow, so the reset of a changed entry happens here: an unblock must not be decided on old facts (REQ-PRIN-022).
    if (blocked) await recordRedemption(pool, await getOrgId(pool), client, { now: clock.now(), ...(deps.audit ? { audit: deps.audit } : {}) });
    const csrf = issueCsrf(reply);
    const nonce = newSecret();
    // Expired rows can never be redeemed (the redeeming update requires expires_at > now), so they are pruned as new ones arrive.
    await pool.query("delete from oauth_consents where expires_at <= $1", [clock.now()]);
    await pool.query(
      "insert into oauth_consents (nonce_hash, page_session_id, request_hash, expires_at) values ($1, $2, $3, $4)",
      [hashSecret(nonce), session.id, requestHash(v), new Date(clock.now().getTime() + CONSENT_LIFETIME_MS)],
    );
    const hidden = (name: string, value: string | undefined): Html => (value === undefined ? html`` : html`<input type="hidden" name="${name}" value="${value}">\n`);
    const redirectHost = new URL(redirectUri).host || new URL(redirectUri).protocol;
    const formAction = /^https?:$/.test(new URL(redirectUri).protocol) ? new URL(redirectUri).origin : new URL(redirectUri).protocol;
    // The level is computed here, from the client as it stands now (REQ-PRIN-012), so a client that matches no row of the table (A4) is warned too. A blocked agent
    // gets the same warning (REQ-PRIN-013 item 2) without the advice on approving, which its page does not offer.
    const level = assuranceLevel(client);
    const warning =
      level === "A3"
        ? html`<p class="warning" role="note" data-warning="a3"><strong>${CONSENT_TEXT.a3Warning}</strong> Another program on this computer could pretend to be it${blocked ? "." : " and receive the access you approve. Approve only if you just started this sign-in yourself. It begins with the least access, your private notes only, until an administrator grants more."}</p>\n`
        : level === "A4"
          ? html`<p class="warning" role="note" data-warning="a4"><strong>${CONSENT_TEXT.a4Warning}</strong>${blocked ? "" : " Approve only if you started this sign-in yourself and trust it."}</p>\n`
          : html``;
    // The document host, the return host and a name are values a client supplied: shown as text with every invisible code point marked (REQ-SEC-078).
    // REQ-PRIN-013 item 4: every server fact (warning, host, registration note, return host) comes before a name the client chose, and the name ends the
    // block, in a term and description under the server's label (#93), the name alone in its own element: no quote characters wrap it, so nothing it holds can close a boundary. The heading never holds a name. A client with no name
    // (REQ-PRIN-034 item 4) is called "this application", never by a part of its host. A pre-registered client's name was given by an administrator and
    // stays first. The registry's registration says which client that is, never the shape of the client ID (#128). Before a first connection there is no entry
    // yet: then only the operator's command can have registered a client with no metadata document (REQ-PRIN-035).
    const given = client.source === "registered" && (entry === null || entry.registration === "pre_registered");
    const chosenName = given ? undefined : client.source === "cimd" ? client.declaredName : client.name;
    const chosen = chosenName === undefined ? null : text(chosenName);
    const who =
      client.host !== null
        ? html`This application (client document at <strong>${text(client.host)}</strong>)`
        : given
          ? html`<strong>${text(client.name ?? "This application")}</strong> (${CONSENT_TEXT.registered})`
          : html`This application (client ID <strong>${text(client.clientId)}</strong>)`;
    const name = chosen === null ? html`` : html`${nameBlock(chosen)}\n`;
    const form = html`<form method="post" action="/authorize">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="consent" value="${nonce}">
${hidden("client_id", client.clientId)}${hidden("redirect_uri", redirectUri)}${hidden("code_challenge", v.challenge)}${hidden("code_challenge_method", "S256")}${hidden("state", v.state)}${hidden("resource", v.resource)}${hidden("response_type", "code")}${
      blocked
        ? html`<button type="submit" name="decision" value="deny">Return to the application</button>`
        : html`<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" class="secondary" name="decision" value="deny">Cancel</button>`
    }
</form>`;
    if (blocked) {
      const body = html`<h1>This application is blocked</h1>
<p class="error" role="alert">An administrator has blocked this application, so it cannot connect to your Witan brain. Ask an administrator. Nothing was approved.</p>
${warning}<p>${who} asked to connect. Returning goes to <strong>${text(redirectHost)}</strong>.</p>
${name}${form}`;
      return sendHtml(reply, 403, page("Application blocked", body, { brand: "plain" }), { formAction });
    }
    const body = html`<h1>Allow this application?</h1>
${warning}<p>${who} asks to connect to your Witan brain. After approval it returns to <strong>${text(redirectHost)}</strong>.</p>
<p>This application will act as you. It gets only the access an administrator has granted it in your organisation; approving does not widen that.</p>
${name}${form}`;
    return sendHtml(reply, 200, page("Allow access", body, { brand: "plain" }), { formAction });
  }

  humanRoute(app, { method: "POST", path: "/authorize", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return forbiddenPage(reply);
    // The same check at the decision: a consent page opened before a factor was bound cannot end in a code afterwards.
    if ((await authorizeGate(deps.accounts, session)) !== "ok") return forbiddenPage(reply);
    const body = (req.body ?? {}) as Params;
    const r = await validate(body);
    if (!r.ok) {
      if ("page" in r) return errorPage(reply, r.page);
      return redirectBack(reply, 303, r.redirect, { error: r.redirect.error });
    }
    // The nonce was issued to this page session for exactly this request, and works once.
    const nonce = str(body["consent"]);
    const used = nonce
      ? await pool.query(
          `update oauth_consents set used_at = $4
            where nonce_hash = $1 and page_session_id = $2 and request_hash = $3 and used_at is null and expires_at > $4`,
          [hashSecret(nonce), session.id, requestHash(r.v), clock.now()],
        )
      : null;
    if (used?.rowCount !== 1) {
      return errorPage(reply, "This approval request is no longer valid. Start again from the application.");
    }
    if (body["decision"] !== "approve") return redirectBack(reply, 303, r.v, { error: "access_denied" });
    // Blocked since the page was shown, or a forged approval: the same words, and no code.
    if (await isBlocked(r.v.client.clientId)) return consentStep(reply, session, r.v);
    const code = newSecret();
    const { rowCount } = await pool.query(
      `insert into oauth_codes (code_hash, person_id, client_id, redirect_uri, code_challenge, resource, expires_at, page_session_id, auth_method)
       select $1, p.id, $3, $4, $5, $6, $7, $8, $9 from persons p where p.person_handle = $2`,
      [
        hashSecret(code),
        session.handle,
        r.v.client.clientId,
        r.v.redirectUri,
        r.v.challenge,
        r.v.resource,
        new Date(clock.now().getTime() + CODE_LIFETIME_MS),
        session.id,
        r.v.client.tokenEndpointAuthMethod,
      ],
    );
    if (rowCount !== 1) return errorPage(reply, "Your account could not be found.");
    return redirectBack(reply, 303, r.v, { code });
  });
}
