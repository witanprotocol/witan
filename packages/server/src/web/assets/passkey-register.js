// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The passkey registration step of the factor page (REQ-SEC-074, REQ-SEC-076, REQ-SEC-078 item 3). A first-party file: no inline script, no dependency, and
// nothing here turns server text into markup (it only sets textContent and location). The server decides everything and checks the whole response.
/* global document, window, navigator, atob, btoa, fetch */
(() => {
  const button = document.querySelector("[data-register]");
  const status = document.getElementById("register-status");
  const codes = document.getElementById("register-codes");
  if (!button || !status) return;
  if (!window.PublicKeyCredential || !navigator.credentials) return; // the button stays hidden: an authenticator app is the way in

  const field = (name) => document.querySelector('input[name="' + name + '"]');
  const csrf = () => (field("csrf") ? field("csrf").value : "");
  // The message is text; `kind` picks its style ("error" or "success"), never its markup.
  const say = (text, kind) => {
    status.textContent = text;
    status.className = text ? kind || "error" : "";
    if (text && kind === "error") status.setAttribute("role", "alert");
    else status.setAttribute("role", "status");
  };
  const show = (id) => {
    const el = document.getElementById(id);
    if (el) el.hidden = false;
  };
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
    say("");
    button.disabled = true;
    try {
      const optRes = await post("/webauthn/options", { purpose: "register" });
      if (optRes.status === 409) {
        say("Confirm it is you first, then add the passkey.", "error");
        return show("register-stepup");
      }
      if (!optRes.ok) return say("The passkey could not be added.", "error");
      const o = await optRes.json();
      const publicKey = {
        challenge: toBytes(o.challenge),
        rp: o.rp,
        user: { id: toBytes(o.user.id), name: o.user.name, displayName: o.user.displayName },
        pubKeyCredParams: o.pubKeyCredParams,
        timeout: o.timeout,
        attestation: "none",
        authenticatorSelection: o.authenticatorSelection,
        excludeCredentials: (o.excludeCredentials || []).map((c) => ({ type: "public-key", id: toBytes(c.id), transports: c.transports })),
      };
      const cred = await navigator.credentials.create({ publicKey });
      if (!cred) return say("The passkey could not be added.", "error");
      const r = cred.response;
      const response = {
        id: cred.id,
        rawId: toB64url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          clientDataJSON: toB64url(r.clientDataJSON),
          attestationObject: toB64url(r.attestationObject),
          transports: typeof r.getTransports === "function" ? r.getTransports() : undefined,
        },
      };
      const name = field("passkey_name") ? field("passkey_name").value : "";
      const res = await post("/webauthn/verify", { purpose: "register", response, name });
      const done = await res.json().catch(() => ({}));
      if (!res.ok) return say(done.error === "duplicate" ? "This passkey is already added." : done.error === "stale" ? "Confirm it is you first, then add the passkey." : "The passkey could not be added.", "error");
      // A first binding shows its recovery codes here, once; nothing else of them is kept anywhere.
      if (done.recoveryCodes && codes) {
        codes.textContent = done.recoveryCodes.join("\n");
        codes.hidden = false;
        say("Passkey added. Save these recovery codes now: they are shown only once.", "success");
        for (const el of document.querySelectorAll("[data-stale]")) el.hidden = true;
        show("register-continue");
        return;
      }
      window.location.assign((done.next || "/account/factors") + "?done=passkey_added");
    } catch (e) {
      // The authenticator already holds one of this account's passkeys (the options list them as excluded).
      say(e && e.name === "InvalidStateError" ? "This passkey is already added." : "The passkey could not be added.", "error");
    } finally {
      button.disabled = false;
    }
  }

  button.hidden = false;
  button.addEventListener("click", run);
})();
