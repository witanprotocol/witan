<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->
# Operating a Witan server

What an operator sets, what the server does with it, and the limits to know about. For the first run see the README. For the test-only components of the test image see `test-only-components.md`.

## Sign-in throttling (REQ-SEC-062)

Every failed password attempt makes the next attempt on that account wait longer, and after a number of consecutive failures the account's password sign-in is disabled. The values are settings of the server, never of a request:

| Setting | Default | Meaning |
|---|---|---|
| `WITAN_SIGNIN_WAITS_SECONDS` | `30,60,120,240,480,960,1920,3600` | The wait after each consecutive failure; the last value repeats. In production the longest wait must be at least one hour (3600). |
| `WITAN_SIGNIN_MAX_FAILURES` | `100` (the highest allowed) | The consecutive failures after which password sign-in for the account is disabled. A smaller number is allowed. |
| `WITAN_SIGNIN_SOURCE_FAILURE_LIMIT` | `200` | The failed attempts from one source address, across all accounts, that are tolerated within a day. |
| `WITAN_TRUSTED_PROXIES` | none | The address of each reverse proxy whose `X-Forwarded-For` the server believes (below). |

In this release disabled password sign-in is re-enabled on the host only, by the operator command, which only clears the disable: `witan reenable --user <name>`. The name is matched as the sign-in form matches it: upper and lower case do not matter, and spaces and accents count. Every re-enable is recorded in the audit log. Re-enabling by another admin or by the holder is planned for a later slice.

### Behind a proxy

Without `WITAN_TRUSTED_PROXIES` the server takes the connection's own address as the client, so behind a proxy every person shares one source and one source limit. The compose file in `deploy/compose` gives Caddy the fixed address `172.31.77.10` on a fixed subnet and sets `WITAN_TRUSTED_PROXIES` to that one address. List single addresses, not a whole private range: any host on a listed range can then claim to be any client. If the subnet clashes with a network on your host, change the subnet and the address together.

The optional tunnel profile connects from another address that is not trusted, so behind a tunnel all clients share one source. Put a rate limit at the tunnel provider.

## Passkeys and the host name (REQ-SEC-074 item 9)

A passkey is tied to the host name of `WITAN_PUBLIC_BASE_URL`. Browsers offer passkeys only on `http://localhost` and on HTTPS. If the host name changes, every registered passkey stops working, and each holder signs in with an authenticator app code or a recovery code (recovery, REQ-SEC-077) and registers the passkey again. Decide the host name before people register passkeys; the quickstart stays on `localhost` until HTTPS is set up.

## Which browser on plain `http://localhost`

The session and anti-forgery cookies are `Secure` and use the `__Host-` prefix. On plain `http://localhost` use Chrome, Edge or Firefox: they accept those cookies on localhost. Safari may refuse a `Secure` cookie there, and then sign-in appears to do nothing. To use Safari, or any other browser, serve the server over HTTPS: set `WITAN_HOSTNAME` and `WITAN_PUBLIC_BASE_URL` to an `https://` address and let the Caddy service of the compose file terminate TLS (`https://localhost` works with Caddy's own local certificate). The cookie attributes stay as they are; they are not relaxed for any browser.

## Recovery codes and the hold after a recovery (REQ-SEC-077, 080)

Recovery codes are shown once, when a holder binds the first second factor. Keep them where a person can reach them and an agent cannot, not in a password manager that an agent can use together with the password (R15). A recovery session can only remove second factors, bind a new one and show the new codes; it cannot set or change the password. For 24 hours after a recovery, an admin reset or a removal by the local operator command, a factor bound after that event cannot approve, step up or change the password, and the recovery notice goes to the holder and to every admin of the org. An admin reset and the local operator command of REQ-SEC-079 are planned for a later slice and are not in this release, so a person who has lost both the factors and the codes cannot get the account back yet (the open issue OI-25 covers what remains). In this release only `witan setup` creates accounts and there is no admin page, so a sole admin who loses every second factor and every recovery code has no way back in through the server: the host owner can restore a backup taken before the loss, and nothing else is offered. Keep the codes where they will be found, in more than one place.

## After a restore (R16)

A restore puts back an older state. It can bring back a second factor the holder had removed, recovery codes that were already used, and reset the throttle counters (R16 in `spec/security/threat-model.md`). It also empties the read log, so the server pauses calls that create a version for one observation window after every restore (REQ-SEC-071); reads and confirming proposals go on. Tell the holders of factors that were removed on purpose to remove them again.

## Replicated PostgreSQL

The server's commit bound assumes that a commit is visible within the grace of the wraps it writes. With synchronous standbys, a stalled replica can delay visibility past that grace. Point the server at the primary, and use replicas for backups and reads of your own only.
