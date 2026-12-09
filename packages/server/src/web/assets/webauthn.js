// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The passkey step of the sign-in and step-up pages, and passkey sign-in with no account name (slice 2d) (REQ-SEC-074, REQ-SEC-078 item 3). A first-party file: no inline script, no dependency, and nothing here
// turns server text into markup (it only sets textContent and location). The server decides everything; this file moves bytes between it and the browser.
/* global document, window, navigator, atob, btoa, fetch */
(() => {
  const button = document.querySelector("[data-passkey]");
  const status = document.getElementById("passkey-status");
  if (!button || !status) return;
  if (!window.PublicKeyCredential || !navigator.credentials) return; // the button stays hidden: the code field is the way in

  const purpose = button.getAttribute("data-passkey");
  const help = document.getElementById("passkey-help");
  const field = (name) => document.querySelector('input[name="' + name + '"]');
  const csrf = () => (field("csrf") ? field("csrf").value : "");
  const say = (text) => {
    status.textContent = text;
  };
  // One line per state, for every purpose (slice 2d, Uma B2, N4). A refusal with a `next` page goes there instead.
  const LINES = {
    cancelled: "No passkey was used. Try again, or sign in with your username and password.",
    unavailable: "Sign-in is unavailable. Try again in a few minutes.",
    wait: "Too many sign-in attempts. Try again in a few seconds.",
    start: "Passkey sign-in could not start. Try again, or sign in with your username and password.",
  };
  const lineFor = (status) => (status === 503 ? LINES.unavailable : status === 429 ? LINES.wait : LINES.start);
  let running = false;

  const toBytes = (b64url) => {
    const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  };
  const toB64url = (buf) => {
    let bin = "";
    for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const post = (path, body) =>
    fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json", "x-csrf-token": csrf() },
      body: JSON.stringify(body),
    });

  async function run() {
    // While the ceremony runs the button keeps its focus: it is marked busy and a click is ignored, it is never `disabled` (Uma N5).
    if (running) return;
    running = true;
    button.setAttribute("aria-disabled", "true");
    say("");
    try {
      const returnTo = field("return_to") ? field("return_to").value : undefined;
      let optRes;
      let options;
      try {
        optRes = await post("/webauthn/options", purpose === "passkey" ? { purpose, return_to: returnTo } : { purpose });
        if (!optRes.ok) return say(lineFor(optRes.status));
        options = await optRes.json();
      } catch {
        return say(LINES.start);
      }
      const publicKey = {
        challenge: toBytes(options.challenge),
        rpId: options.rpId,
        timeout: options.timeout,
        userVerification: options.userVerification,
      };
      // An absent list stays absent: at a passkey sign-in the browser offers the passkeys it holds for this site.
      if (options.allowCredentials) publicKey.allowCredentials = options.allowCredentials.map((c) => ({ type: "public-key", id: toBytes(c.id), transports: c.transports }));
      say("Waiting for your passkey…");
      let cred;
      try {
        cred = await navigator.credentials.get({ publicKey });
      } catch {
        // Cancelled, timed out or refused on the device: nothing was sent to the server and nothing is counted.
        return say(LINES.cancelled);
      }
      say("");
      if (!cred) return say(LINES.cancelled);
      const r = cred.response;
      const response = {
        id: cred.id,
        rawId: toB64url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          clientDataJSON: toB64url(r.clientDataJSON),
          authenticatorData: toB64url(r.authenticatorData),
          signature: toB64url(r.signature),
          userHandle: r.userHandle ? toB64url(r.userHandle) : undefined,
        },
      };
      let res;
      try {
        res = await post("/webauthn/verify", { purpose, response, return_to: returnTo });
      } catch {
        return say(LINES.start);
      }
      const done = await res.json().catch(() => ({}));
      // A refusal at sign-in names the page of a failed sign-in; the server ended the attempt.
      if (done.next) return window.location.assign(done.next);
      return say(lineFor(res.status));
    } finally {
      running = false;
      button.removeAttribute("aria-disabled");
    }
  }

  button.hidden = false;
  if (help) help.hidden = false;
  button.addEventListener("click", run);
})();
