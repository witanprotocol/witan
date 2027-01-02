<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->
# Operating a Witan server

What an operator sets, what the server does with it, and the limits to know about. For the first run see the README. For the test-only components of the test image see `test-only-components.md`.

**Your compose files.** The commands in this document name the base file, `deploy/compose/compose.yaml`, which is the plain stack. A deployment that uses the Caddy file or the tunnel profile runs every command that starts, recreates, runs, stops or removes its containers (`up`, `run`, `stop`, `down`) with the same files and profiles it was started with: put `-f deploy/compose/compose.caddy.yaml` after the first file if you use Caddy, and `--profile tunnel` if you use the tunnel. Leaving them out is not harmless. An `up` with the base file alone on a Caddy deployment changes the stack's network under it: the command fails and the server is left not running. To recover, take the stack down with both files (never with `-v`, which would delete the database) and start it with both again. A `stop` or `down` with the base file alone leaves Caddy or the tunnel running. `exec` and `logs` work on running containers and need no files beyond the first. Where a command below says "with your compose files", this is what it means.

**Your project name.** Compose names the stack's containers, network, images and database volume after its project: `compose` when you start from `deploy/compose` and set none, otherwise the name you gave with `-p` or `COMPOSE_PROJECT_NAME`. Every command in this document must run under the project the stack already runs under. A command run under any other project starts, stops or reads a second project beside the stack. Set the name once, in every shell you use for this document: `export COMPOSE_PROJECT_NAME=<name>`, with `compose` as the name if you set none. `docker compose` reads it, so no command below needs `-p`. The database volume is called `<project>_witan-db`; "Upgrading from one alpha to the next" shows how to look it up and never to type it.

## First start: setup is pending

A new install has no account. Until `witan setup --admin <name>` has run, the server logs one line at startup that names that command, and the sign-in page says "Setup is pending". Run it as in the README (step 3): `docker compose -f deploy/compose/compose.yaml exec -T witan witan setup --admin <name>`, with the password on standard input. The server picks up the new account within a few seconds, with no restart, and the note goes away.

## Sign-in throttling (REQ-SEC-062)

Every failed password attempt makes the next attempt on that account wait longer, and after a number of consecutive failures the account's password sign-in is disabled. The values are settings of the server, never of a request:

| Setting | Default | Meaning |
|---|---|---|
| `WITAN_SIGNIN_WAITS_SECONDS` | `30,60,120,240,480,960,1920,3600` | The wait after each consecutive failure; the last value repeats. In production the longest wait must be at least one hour (3600). |
| `WITAN_SIGNIN_MAX_FAILURES` | `100` (the highest allowed) | The consecutive failures after which password sign-in for the account is disabled. A smaller number is allowed. |
| `WITAN_SIGNIN_SOURCE_FAILURE_LIMIT` | `200` | The failed attempts from one source address, across all accounts, that are tolerated within a day. |
| `WITAN_TRUSTED_PROXIES` | none | The address of each reverse proxy whose `X-Forwarded-For` the server believes (below). |

In this release disabled password sign-in is re-enabled on the host only, by the operator command, which only clears the disable: `witan reenable --user <name>`. The name is matched as the sign-in form matches it: upper and lower case and spaces before or after the name do not matter; accents do. Every re-enable is recorded in the audit log. Re-enabling by another admin or by the holder is planned for a later slice.

### Behind a proxy

Without `WITAN_TRUSTED_PROXIES` the server takes the connection's own address as the client, so behind a proxy every person shares one source and one source limit. The plain compose stack (`deploy/compose/compose.yaml` alone) has no proxy in front and leaves it empty; the server then logs one line at startup that says so, which is right for a localhost install. The Caddy file is the proxy case: `deploy/compose/compose.caddy.yaml` defines Caddy, gives it the fixed address `172.31.77.10` on the subnet `172.31.77.0/24` and puts that address first in `WITAN_TRUSTED_PROXIES`, so the two cannot drift apart. List single addresses, not a whole private range: any host on a listed range can then claim to be any client. If the subnet clashes with a network on your host, set `WITAN_PROXY_SUBNET` and `WITAN_PROXY_ADDRESS` (see "Troubleshooting: Pool overlaps"). A proxy of your own that you put in front of the server is yours to list in `WITAN_TRUSTED_PROXIES` (in `deploy/compose/.env`). The Caddy file keeps that list and adds Caddy's address in front of it, so with Caddy the server trusts both. A proxy in front of Caddy, such as a CDN or a cloud load balancer, must also be trusted by Caddy itself: list it under `trusted_proxies` in the global `servers` option of `deploy/compose/Caddyfile`. Otherwise Caddy replaces `X-Forwarded-For` with that proxy's address, and every client behind it shares one source.

The optional tunnel profile connects from another address that is not trusted, so behind a tunnel all clients share one source. Put a rate limit at the tunnel provider.

## The limit on tool calls (REQ-TOOL-014)

The server limits how many tool calls an agent can make, which slows down an agent caught in a loop or misled by a note. It does not stop one: at the default numbers one person can still store up to 2000 notes or changes a day, which is about 0.03 GB of plain text, and the records of up to 10000 calls. Keep watching the disk. An agent of a steward can still return 5 proposals an hour to their writers, and an agent can delete 10 of the person's own private or waiting notes an hour. A request for the link to delete a shared note counts as one of these 10; the note itself is only deleted when a steward confirms on the page. Six limits apply to one person through one agent. The same person through all their agents together gets twice each number.

| Setting | Default | Meaning |
|---|---|---|
| `WITAN_TOOL_CALLS_PER_MINUTE` | `60` | Calls of any tool in one minute. |
| `WITAN_TOOL_CALLS_PER_DAY` | `5000` | The same, in 24 hours. |
| `WITAN_TOOL_WRITES_PER_MINUTE` | `20` | Of those, calls of tools that change something, such as `brain_remember`, `brain_propose` and `brain_reject`. |
| `WITAN_TOOL_WRITES_PER_DAY` | `1000` | The same, in 24 hours. |
| `WITAN_TOOL_REJECTS_PER_HOUR` | `5` | Of those, calls of `brain_reject` in one hour. A steward with a longer queue goes on at `/approvals`, which this limit does not touch. |
| `WITAN_TOOL_DELETES_PER_HOUR` | `10` | Of those, calls of `brain_delete` in one hour. A deletion cannot be undone. The earlier private drafts of a note go with it, and the call counts once. A call for a shared note only makes a link, and counts too. |

Each value is a whole number from 1 to 10000 (100000 for the two day limits), set in `deploy/compose/.env` and read at the start; the limit cannot be turned off. A minute, hour or day begins with the first call that is let through, and when it ends the full number is allowed again, so up to twice the number can fall close together around that moment. Every call that is let through counts the same, whatever it names and whatever it returns. A refused call counts nowhere, so an agent that keeps trying does not make the wait longer.

A refused call gets HTTP status 429 with a `Retry-After` header in seconds. The answer is the same whatever the call named. These limits are not shared between people, so nobody can see from them that others are busy; the places for searches below are shared. An agent can notice that the same person's other agents are.

An older client can send several calls in one request. They are let through together or not at all, so a request with more calls than the limit never gets through, whatever `Retry-After` says. One request holds at most 10 messages of any kind.

The counts are kept in memory and written to the database every five seconds and at shutdown. A restart keeps them; a crash forgets at most the last five seconds. Two servers on one database count apart and write over each other's counts, so a person can use more than the limit, and a restart can give part of it back.

Two agents that use up their numbers use up everything their person has, also for the person's other agents. The pages still work. Blocking an agent stops it at once but does not give the used calls back. To give them back before the time is over:

- For one limit, set a higher value and restart the server. What was used still counts, against the new value.
- For everybody at once, clear the counts. Stop the server first, because it writes its counts again when it stops: `docker compose -f deploy/compose/compose.yaml stop witan`, then `docker compose -f deploy/compose/compose.yaml exec db psql -U witan -d witan -c "delete from tool_call_counts"`, then start the server again.

 Requests without a valid token are refused with 401 and count on no limit here; put a limit for them at the proxy.

## Many searches at once

At most 6 searches run at the same time; the others wait for their turn, and turns go round the people who wait. The other tools and the pages keep the rest of the server's 10 database connections, so they still answer during a burst.

One server has places for 400 searches, waiting and running together, and for 60 of one person. A search without a place gets the answer of the limit above: HTTP status 429, with `Retry-After: 5`. It counts on no limit. One agent can use up the 60 places of its own person, and that person's other agents then get the same answer. The 400 places are shared by everybody on the server, so an agent that is refused with few searches of its own can tell that others are busy. A search that has waited 30 seconds for its turn answers `unavailable`, without a time to try again. After the wait the server decides again whether the call is allowed.

A full queue needs about 14 searches a second to get through within those 30 seconds. On a slower server the searches at its end answer `unavailable`.

These numbers are fixed. What you can size is the processor of the database: a burst takes about as long as its number of searches divided by the searches your server answers in a second.

Measured on one developer machine (18 cores, in use by other work), with the local embedding model and one server:

| Database | Notes | 100 at once | 200 at once | 400 at once |
|---|---|---|---|---|
| All cores | 1000 | 1 s | 1.5 s | 3 s |
| Half a core | 1000 | 2 s | 4 s | 8 s |
| 1 core | 10000 | 6 s | 12 s | not measured |

Every search in the table was answered. If searches answer 429 with `Retry-After: 5` or the log says `context unavailable: search_queue`, give the database more processor time first.

## Opening it to the network

The default compose stack is the database, the key-file step and the server, and the server's port is published on this machine only (`127.0.0.1:3000`). It starts no proxy, uses no ports 80 and 443 and fixes no subnet. Nobody else on the network can reach the sign-in page or `/mcp`. Opening it is your choice, and it is the point where the exposure of a new server starts, so set a real host name and a strong admin password first. While the public address is `localhost` or another loopback address, the pages for creating an account and for showing a setup code warn that the address works only on this computer, so no colleague can reach it. Passkeys are tied to the host name, so choose it before people add one.

**Plain HTTP is for this computer only.** An `http` `WITAN_PUBLIC_BASE_URL` must name `localhost`, an address in `127.0.0.0/8` or `[::1]`. With any other host, and with any other scheme than `https` or `http`, the server does not start, and neither do the `witan` commands: the message names the setting. For any other address use `https`, for example `https://brain.example.com`.

**While the public address is plain HTTP on this computer.** With a `WITAN_PUBLIC_BASE_URL` such as `http://localhost:3000`, the server answers only requests that ask for exactly that host and port; every other request gets 403 and `host_not_allowed`. So open `http://localhost:3000`, not `http://127.0.0.1:3000`, and when you change `WITAN_PORT`, change `WITAN_PUBLIC_BASE_URL` with it. Only the health check, `/healthz`, answers under any name. A server with an `https` public address does not look at this.

- Make the port reachable only from the same computer. The compose file does: it publishes it on `127.0.0.1`.
- Set an `https` public base URL before you put a proxy or a tunnel in front. A proxy that rewrites `Host` to `localhost:3000`, as nginx does by default with the name of its upstream, gets past the check: the server cannot tell such a request from one made on this computer.

The way to open it is the Caddy file, which adds Caddy on ports 80 and 443 (also on this machine only until you say otherwise). Caddy is defined only in `compose.caddy.yaml`, so the base file alone cannot start it.

If you already started the plain stack, take it down first with `docker compose -f deploy/compose/compose.yaml down` (without `-v`, which would delete the database). Adding the second file to a running stack changes its network, and the server can then fail to find the database. A later change of `WITAN_PROXY_SUBNET` does the same: take the stack down with both files before you start it with the new value.

**The address, before you run the command.** With the Caddy file, `WITAN_PUBLIC_BASE_URL` is `https://` plus `WITAN_HOSTNAME` (`localhost` unless you set it), plus `:<WITAN_HTTPS_PORT>` when you set that; a port of 443 is left out. For a trial on this computer there is nothing to set. A value in `deploy/compose/.env` wins: remove it, or make it the `https` address that people use. With an `http://localhost` value left there from the plain stack, the server starts and is healthy, and answers every request through Caddy with 403. With a real host name the server also refuses to start while a database password is still the compose default (see "The database password").

Start it with both compose files:

```sh
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.caddy.yaml up -d --wait
```

The second file defines Caddy, gives it a fixed address and trusts that address as the proxy (see "Behind a proxy"), so Caddy and the trust entry come together or not at all. Stop it with the same two files, or Caddy keeps running next to a stopped server:

```sh
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.caddy.yaml down
```

To open it to the network, set these in `deploy/compose/.env` and run the command above again:

| Setting | Default | Meaning |
|---|---|---|
| `WITAN_BIND` | `127.0.0.1` | The host address Caddy listens on. `0.0.0.0` listens on every IPv4 interface; use `[::]` for IPv6. |
| `WITAN_HTTP_PORT` | `80` | The host port for HTTP. Caddy answers there with a redirect to HTTPS. |
| `WITAN_HTTPS_PORT` | `443` | The host port for HTTPS. |
| `WITAN_HOSTNAME` | `localhost` | The public host name, with its DNS pointing at this machine. Caddy gets its certificate for this name. |
| `WITAN_PUBLIC_BASE_URL` | `http://localhost:3000`; with the Caddy file, `https://` plus `WITAN_HOSTNAME` | The issuer and MCP base URL that clients see. `http` is accepted only for `localhost`, `127.0.0.0/8` and `[::1]`. For HTTPS it is `https://` plus `WITAN_HOSTNAME`, plus `:<WITAN_HTTPS_PORT>` when that is not 443. |

The two port variables are for trying it out on a machine where 80 or 443 is already taken, not for a public server. Caddy inside the container still serves 80 and 443, so it always redirects HTTP to `https://<host>/` on 443, whatever `WITAN_HTTP_PORT` is, and a public certificate from Let's Encrypt can be validated only on public port 80 or 443. With other host ports the certificate is obtained only if a router or firewall forwards the public ports 80 and 443 to them, and the redirect still lands on 443.

Open it only with a real `WITAN_HOSTNAME` and a matching `WITAN_PUBLIC_BASE_URL`, and keep the ports at 80 and 443 so the certificate and the redirect work. Passkeys are tied to that host name (see below), and with `localhost` Caddy uses its own local certificate, which no other machine trusts.

Trying it on other ports (checked with `WITAN_HOSTNAME=localhost`, `WITAN_HTTP_PORT=8080`, `WITAN_HTTPS_PORT=8443`): `https://localhost:8443` works, with Caddy's local certificate that the browser warns about once. `http://localhost:8080` answers with a redirect to `https://localhost/` on port 443, which is the wrong port, so open the HTTPS address directly. The server then takes that same address, port included (`https://localhost:8443`), as `WITAN_PUBLIC_BASE_URL`; a value of your own must be the same. It takes the OAuth issuer, the `/mcp` resource that agents must name, and the passkey origin from it, so without the port agents cannot authorize and passkeys fail, although password sign-in still works. Where a router forwards the public port 443 to another host port, people's address has no port: set `WITAN_PUBLIC_BASE_URL` to it yourself.

The tunnel profile does not use these ports and needs neither Caddy nor the second file. Point the tunnel's public hostname at `http://witan:3000`; `cloudflared` reaches it over the compose network, so it works with `WITAN_BIND` left at `127.0.0.1`. Set `WITAN_PUBLIC_BASE_URL` to the tunnel's `https` address first; with the default address the server refuses every request that comes through it. Everything that arrives through it shares one source address and so one source limit (see "Behind a proxy").

## Troubleshooting: "Pool overlaps"

The plain stack fixes no subnet, so it does not fail this way. Only the Caddy file does: if `docker compose -f ... -f ...compose.caddy.yaml up` stops with `failed to create network ... Pool overlaps with other one on this address space`, another Docker network, for example a second Witan checkout with the Caddy file or the stopped network of an earlier run, already uses the subnet `172.31.77.0/24`. Nothing starts. Choose a free subnet and set two values in `deploy/compose/.env`:

1. `WITAN_PROXY_SUBNET`, the subnet itself, for example `172.31.99.0/24`.
2. `WITAN_PROXY_ADDRESS`, an address inside it that is not the first or last one, for example `172.31.99.10`.

Caddy takes that address and `WITAN_TRUSTED_PROXIES` follows it, so there is nothing else to edit. If the old network is only a leftover, `docker compose down` in that checkout, with the same two files it was started with, frees the subnet.

## Passkeys and the host name (REQ-SEC-074 item 9)

A passkey is tied to the host name of `WITAN_PUBLIC_BASE_URL`. Browsers offer passkeys only on `http://localhost` and on HTTPS. If the host name changes, every registered passkey stops working, and each holder signs in with an authenticator app code or a recovery code (recovery, REQ-SEC-077) and registers the passkey again. Decide the host name before people register passkeys; the quickstart stays on `localhost` until HTTPS is set up.

## Passkey sign-in without a name (REQ-SEC-074 item 8)

The sign-in page offers "Sign in with a passkey" below the password form. A person picks a passkey in the browser's prompt and is signed in without typing a name; the passkey is both the first and the second factor. Only a discoverable passkey (one the authenticator stores, as phones, laptops and password managers do) can be picked without a name. A passkey added before this release on a security key that cannot store passkeys may not appear in that prompt. It still works as the second step after the password.

**Upgrading to this release: stop every older instance first.** Passkey sign-in finds an account through a lookup entry per passkey in the keyring. On its first start this release adds the entries of every passkey bound before it, then marks that step done and does not run it again. An instance of an earlier release that is still running binds passkeys without an entry, and those passkeys then work only after the password. So stop every instance of the earlier release before the first start of this one. The first start refuses, naming the key service, when the key service is not serving; start it again once the key file is in place. A passkey that two accounts' records both hold (only a damaged or tampered store can hold one) gets no entry and raises one integrity alert.

**Names shown to colleagues and earlier releases.** An administrator can give an account a name that colleagues see. An earlier release cannot open the record of an account that has one: that person cannot sign in there, and each such record raises an integrity alert. The record is not damaged and opens again on this release. So never run an earlier release beside this one, and before you go back to one, remove those names on the accounts' pages.

**After a restore.** `witan restore` recomputes the passkey entries from the restored records, as it does for names. A passkey bound after the backup loses its entry and no longer signs in; its holder adds it again. A passkey removed after the backup comes back with the restored record (see "After a restore" below), and until its holder removes it again it signs in on its own, with no password: a passkey removed because a phone or key was lost or stolen lets whoever holds that device in. Tell the holders of passkeys removed after the backup before you open sign-in again, and ask them to remove those passkeys at once.

**The limit that matters is the source limit.** A failed passkey sign-in counts on that sign-in attempt and on the client's address (the source), never on an account, so nobody can lock a person out by trying their passkey. Every refusal ends the attempt, and one address holds at most five open attempts, so the per-source limit (`WITAN_SIGNIN_SOURCE_FAILURE_LIMIT` above) is the real bound on guessing. Behind a reverse proxy, set `WITAN_TRUSTED_PROXIES` (see "Behind a proxy"): without it every person shares the proxy's address and one person's failures make everyone wait.

## Which browser on plain `http://localhost`

The session and anti-forgery cookies are `Secure` and use the `__Host-` prefix. On plain `http://localhost` use Chrome, Edge or Firefox: they accept those cookies on localhost. Safari may refuse a `Secure` cookie there, and then sign-in appears to do nothing. To use Safari, or any other browser, serve the server over HTTPS: set `WITAN_HOSTNAME` and `WITAN_PUBLIC_BASE_URL` to an `https://` address and let the Caddy service of the compose file terminate TLS (`https://localhost` works with Caddy's own local certificate). The cookie attributes stay as they are; they are not relaxed for any browser.

## Recovery codes and the hold after a recovery (REQ-SEC-077, 080)

Recovery codes are shown once, when a holder binds the first second factor. Keep them where a person can reach them and an agent cannot, not in a password manager that an agent can use together with the password (R15). A recovery session can only remove second factors, bind a new one and show the new codes; it cannot set or change the password. For 24 hours after a recovery, an admin reset or a removal by the local operator command, a factor bound after that event cannot approve, step up or change the password, and the recovery notice goes to the holder and to every admin of the org. Another admin can reset a person's factors on the admin page (below). The local operator command of REQ-SEC-079 is not in this release, so a sole admin who loses every second factor and every recovery code has no way back in through the server: the host owner can restore a backup taken before the loss, and nothing else is offered (the open issue OI-25 covers what remains). Keep at least two admins, and keep the codes where they will be found, in more than one place.

**After an admin reset** the account rests on its password alone until its holder adds a new second factor. A password shorter than 15 characters then opens only the page that adds one. A longer password opens the account as usual, also for an administrator or a steward: the page asks for a second factor, and the person can skip it. If someone else may know the password, turn the account off first, reset, and turn it on again only when the person is ready to sign in and add a second factor straight away. After that the person signs out once, which ends every other session of the account. The password itself can be changed 24 hours after the new second factor was added.

## The admin page (REQ-ADM, REQ-PRIN-029 to 031)

**First steps.** After `witan setup`, the first admin signs in, binds an authenticator app or a passkey, and follows "Administration" from Home to `/admin`. Only a signed-in, enabled admin reaches it; a member, a person who still has to bind a factor and a signed-out visitor each get a fixed page that names nothing. Every change on the page is one form, used once, and is written to the audit log; a change that widens access asks for the second factor again when the last one is older than the freshness window, and brings the admin back to the form with what was typed (on the group page, the search and the ticked people). The page sends `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and puts no name or other value in a URL, only IDs.

**New colleagues and setup codes.** An admin creates an account with a name, optionally with groups, and gets a setup code. The code is shown once, in that response, and lives 72 hours; the server never mails it and keeps only its hash in the person's sealed record. Hand it over yourself, over a channel the person already trusts. The person opens `/setup-account`, types the name, the code and a new password, and every admin gets a notice. Ten failed attempts void the code and tell every admin; issue a new one from the account's screen. A code can be cancelled there too. The setup page keeps its own count of failed attempts per account, apart from password sign-in: a failed setup attempt never makes a person's sign-in wait and never counts toward the cap that turns password sign-in off, and failed sign-ins never hold back the setup page. Issuing, replacing or cancelling a code starts that count again. Both pages still share one count per client address (`WITAN_SIGNIN_SOURCE_FAILURE_LIMIT`), so behind one NAT or proxy address, setup failures from that address can still delay sign-in for everyone behind it; set `WITAN_TRUSTED_PROXIES` where a proxy is yours (see "Behind a proxy"). Known limit (#274): a name whose record does not open, together with a lapse of the key service during the same read, gets the page's one refusal where other requests get "unavailable"; it needs an account already in an alert state and a lapse at that moment, which nobody can arrange on purpose.

**The last admin.** The page never removes the admin role from, or turns off, the only enabled admin whose record opens (REQ-PRIN-031 item 3): that action is not offered and is refused if posted. The local command that would let the operator recover a lost sole admin (REQ-SEC-079) is not in this release (see "Recovery codes" above).

**Token signing keys.** An admin rotates the signing key on the page, or revokes one key as compromised, with a reason from a fixed list; on the host the operator does the same with `witan keys rotate --reason <reason>` and `witan keys revoke <key id> --reason <reason>`. Both write the audit record first, then change the keyring with a key log entry, and tell every admin. The command then waits 11 seconds, saying what it waits for, so that no running server still uses the replaced or revoked key when it reports success. Stopping the command during the wait does not undo the change. A rotation keeps the old key as retired for 20 minutes by the database clock, so tokens it signed keep verifying until then; a revocation stops trusting the key on the server that made the change at once, and every other server of the fleet within 10 seconds (each server re-reads the keys every 7 seconds). A server that cannot read the keyring for longer than that (10 seconds since the start of its last good read) stops issuing, accepting and publishing tokens until it reads the keys again, so a revocation it missed is never served from its memory. If a signing key may have been copied, revoke it: a rotation keeps tokens it signed working until they end. After a revocation for `key_exposed` or `host_compromised` the page asks the admin to tell you, and the command tells you, to check the host for signs of a break-in. This release has no way to rotate the org key, so nothing advises it; org key rotation is a follow-up. If the host or the key file may have been read, the org key may be exposed: this release cannot rotate it, so sealed data stays readable to whoever copied it. Data written later is sealed under the same org key, and erasing a person does not remove their data from any copy of the database or backup taken while the key was exposed. Treat that as a breach of the data in the brain.

**Integrity alerts.** The alerts screen lists the server's integrity alerts (REQ-CRYPT-130). They stay at least 90 days after their last occurrence and are then removed by the hourly maintenance step. Their limits:

- An alert is written after the response, outside the request. A crash between the two loses it.
- The serving credentials can add alerts and per-admin seen marks, but cannot change or delete an alert. A party with those credentials can therefore add false alerts or mark an alert as seen for an admin; the mark hides it from no other admin. The owner credentials can delete alerts. The audit log and the key lifecycle log are the tamper-evident records; alerts are a detective aid.
- A version whose status and scope do not belong together stays denied and raises one alert per version per period (REQ-CRYPT-130 item 9).
- This release has no out-of-band channel (such as email): admins learn of alerts, and of notices, only on the admin page and at their next sign-in.

**Finding the note an alert is about.** The alerts screen never says which note it is, because an admin may not be allowed to read it. On the host, with your compose files:

```sh
docker compose -f deploy/compose/compose.yaml exec witan witan alerts
```

If the server does not run, use `run --rm --no-deps witan witan alerts` instead of `exec witan witan alerts`, with the database started. The command changes nothing. It lists every stored alert with its kind, the times it first and last happened, and how often. For a note (a kind that starts with `item_`, and `status_scope`) it adds the version ID and the data key ID, never a title, a place or a person. "No stored note has this ID now" means that the row is gone or that its ID was changed. An alert stays in the list for 90 days after it last happened, also when its cause is gone, and it happens again only when something tries to open the note.

**An alert alone is no reason to restore.** The cause can be gone, and alerts from before a backup come back with it. First ask somebody who may read the note to open it. If it opens, there is nothing to do. If it does not, and the last time in the list moves on, the note is damaged.

A damaged note stays hidden from everyone, and the other notes are not affected. A damaged note that was already hidden, because a note it was built on was deleted, stays on the list "Hidden notes" of its stewards as long as its data key opens. The list does not show its title, and the page tells them to ask you. They can also delete it for good. After that, a backup of the database alone cannot bring it back. Do not repair the row by hand. The way back is a restore from a backup made before the damage, and that takes the whole brain back to that time (see "Backups"); the damage can be older than the first time in the list. Keep the output to yourself: it says which note is damaged, and that is not for every admin to know.

**Drafts.** What an admin typed before a step-up is kept in the server's memory only, for 30 minutes. A restart loses it, and it may end up in a core dump or in swap; turn off core dumps for the server process and use encrypted swap where you can.

**Not built.** The page compares new account, group and scope names by their exact key form; the look-alike check of UTS #39 (a SHOULD) is planned for v0.1, so two names that only look alike are both accepted.

## The read audit: who opened which notes (REQ-CRYPT-073, 074, 131)

Every request that decrypts the title or the content of a note leaves one record, whether an agent asked for it or a person opened a page of the site. If the record cannot be written, the request gives no text: the agent gets `unavailable` and the page says "Unavailable". The server log then has a line that starts with `read audit:`. It names the kind of failure where the server knows it, and `error` where it does not. `period_key` means that the key of this week and the one made in its place both did not open: the keyring is damaged and needs a look, or a restore.

A record says who (the person handle), through which agent (or none, on a page: `agent` is its entry on the admin page, `client_id` the ID the agent signed in with, cut at 200 characters with `"client_id_cut": true`), in which session, when, which versions were decrypted, and what was shown of each: `content`, `title` or `none`. `none` means that the server opened the version but the answer did not carry it, for example because the request failed later. A record never holds a title, content or a name. It is written before the answer is sent, so it can say more than was sent: that something was shown when the connection broke on the way, or `content` for a proposal, a rejection or a withdrawal that was then refused.

Private notes are included. A record never shows a title or text, but with the database you can see that a person opened one of their own private notes, when, and through which AI app. A search lists every note in its results, also those the person did not look at. Tell the people who use this server that these records exist.

**Reading it.** Only you can, on the host. No page, tool or agent shows these records, and an admin cannot see them.

```sh
docker compose exec -T witan witan read-audit --from 2026-12-01T00:00:00Z --to 2026-12-08T00:00:00Z > reads.jsonl
```

- `--from` is included and `--to` is not. Leave both out for everything.
- `--person` takes a person handle, not a name. The address of a person's page on the admin page ends with it (`/admin/accounts/<handle>`).
- The records are in order of their day, not of their time; sort them by `time` if you need to.
- The command writes a `read_audit.read` record to the audit log before it writes anything else. It says which person and which range you asked for. Admins see it in the audit log.
- Treat the output like the log of a door: it says who read what. Delete the file when you are done with it.
- A line with `"damaged": true` is a row that was changed in the database, or whose key is gone (`missing_key`) or damaged (`bad_key`). You get it whatever person or range you asked for, because its handle and its day cannot be trusted, and the command then exits with status 1. The admins get one alert for such a run, which does not say whose record it is or how many there are. A row whose day was changed to a date in the future is not deleted by itself; you may delete it once you have looked at it.
- Exit statuses: 0 done, 1 refused, failed or a damaged row found, 64 wrong arguments.

**What the database shows.** A row has four readable fields: a random ID, the person handle, the day, and the ID of its key. The rest is sealed under a random key of that week, which is kept in the keyring. So a copy of the item store alone shows on which days a person's requests opened notes, and how often, but not which notes, when on that day, or through which agent. Every record is padded, so its size does not show the agent, or how many notes were opened up to about ten; a larger request takes a larger row. Three limits:

- Someone who can change the database can delete rows, and nothing shows it.
- "Not when on that day" holds for a dump. A copy of the database files with the write-ahead log also holds commit times, so it can show the time.
- The running database also holds the read log of the last observation window, which is not sealed, and for a day after a note is deleted which notes and groups it was written from (IDs only); a copy of the database files can hold these IDs for longer.

**A damaged key.** When the key of the current week does not open, the server makes a second one for that week, so reads go on, and the admins get an alert. The records under the damaged key show as `bad_key`. The damaged key is left in place: if you restore it from a keyring backup, they open again.

**How much space it takes.** One row for each request that opened a note, about 1.5 KB on disk with its indexes, kept for about 91 days. The limits on tool calls (see "The limit on tool calls") bound what agents add: at the default numbers one person can cause at most 10,000 rows a day through their agents, about 15 MB. Pages have no such limit. Set an alert on free disk space: when the disk is full, reads stop too.

| Requests that open a note | Rows a day | Disk a day | Disk after 91 days |
|---|---|---|---|
| 10,000 a day (100 people, 100 each) | 10,000 | 15 MB | 1.4 GB |
| 1 a second, all day | 86,400 | 130 MB | 12 GB |
| 100 a second, all day | 8.6 million | 13 GB | 1.2 TB |

**How long it stays.** A record is deleted once 90 full days have passed after its day, and the key of a week once that is true for all its records. The server does this when it starts and every 15 minutes, by the date of the database. `witan backup` takes the records with the item store and the keys with the keyring, so both come back with `witan load`, and what has expired since then is deleted at the next start. A backup of the item store that you keep longer still holds the rows; without the key of their week they stay unreadable, also when you load it with `--keep-keyring`. This release does not delete the records of one person earlier.

## Backups

`witan backup` is the backup of a Witan deployment. It writes two files, first the item store and then the keyring, and seals each one to a public key while it is being written, so nothing is on disk in the open. It leaves out the search index and the read log; the server makes both again. It also leaves out what the server keeps for a day about the sources of a deleted note. **A copy of the whole database volume is not a backup**: it holds the words of every live item and the read log in plain form, both stores in one file, and nothing deletes it in time. Such a copy has one use, as the way back during an upgrade (see "Upgrading from one alpha to the next"). The same goes for a snapshot of the disk or the virtual machine that holds the volume.

It runs in its own compose service, `backup`, which is not part of `up`: each run starts a container, does one thing and ends. Only that service can write to the backup folder. The server cannot, so whoever takes over the server cannot delete or replace the backups in it.

**Five things you need to get a brain back.** Keep the first three in three places:

| What | Where | Without it |
|---|---|---|
| The backup files | off this host | the data is lost |
| The key file `witan-kek` | an offline copy, apart from the backup files | nobody can read the loaded data; the key file is **not** in the backup |
| The private key of the backup | off this host, apart from the backup files | the backup files cannot be opened |
| The erasure log, `witan-erasure-log.jsonl` | with the backup files, always the newest one | notes deleted since the backup can be read again |
| Your settings, `deploy/compose/.env` | with the key file: it holds passwords | you write it again, see below |

If `deploy/compose/.env` is lost, write it again. `WITAN_PUBLIC_BASE_URL` (and `WITAN_HOSTNAME`) must be the same address as before, or every passkey stops working and agents must be connected again. The three passwords may be new ones. Also note which compose files and project name you start with, your ports, proxy settings (`WITAN_BIND`, `WITAN_PROXY_*`, `WITAN_TRUSTED_PROXIES`) and the backup settings.

### Setting it up

The settings go in `deploy/compose/.env`:

| Setting | Default | Meaning |
|---|---|---|
| `WITAN_BACKUP_RECIPIENT` | none | The public key (`age1...`, one key) that every backup is sealed to. Without it `witan backup` refuses to run; it also refuses a private key. |
| `WITAN_ERASURE_BOUND_DAYS` | `30` | How many days a keyring backup may exist, from 1 to 90 (see the next section). |
| `WITAN_BACKUPS_DIR` | `./backups` | The folder for the files, relative to `deploy/compose`. One folder per deployment: a run deletes unfinished and expired files by their names, those of another deployment included. |
| `WITAN_ERASURE_LOG_DIR_HOST` | `./erasure-log` | The folder where the server keeps the erasure log (see "The erasure log"), relative to `deploy/compose`. One folder per deployment. |

1. On a machine that is not the server, make a key pair with [`age`](https://age-encryption.org) 1.3 or newer: `age-keygen -pq -o witan-backup.key`. The file is the private key; keep it off the server. The command prints the public key, which starts with `age1`.
2. Put the public key in `deploy/compose/.env` as `WITAN_BACKUP_RECIPIENT`.
3. Make the folder for the files. It must not be on the database volume. On Linux the user of the service (uid 1000) must be able to write in it: `mkdir -p deploy/compose/backups && sudo chown 1000:1000 deploy/compose/backups && sudo chmod 700 deploy/compose/backups`.
4. Make the first backup, with your compose files and project name. The backup runs in the image of the server, so after you check out another release always start it first with `up -d --build --wait`:

   ```sh
   docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T backup
   ```

5. Run it every day from the scheduler of the host. The server does not schedule it. A line for `cron`, with your own path, compose files and project name:

   ```
   15 3 * * * cd /srv/witan && COMPOSE_PROJECT_NAME=compose docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T backup
   ```

   Keep `run` as it is and do not use `exec`: a run deletes old keyring files also while the server or the database is down. If the runs are further apart than a day, say so, for example once a week: `... run --rm --no-deps -T backup witan backup --every-hours 168`. The command warns when the last backup is older than that.

6. Copy the whole folder off the host after each run, not a fixed list of names, and watch the exit status. Anything but 0 needs you: the message says what failed. The files get their final names only when both are whole; a failed run leaves none of its own behind. Do not rename the files. Each run prints the SHA-256 of both files and the release that made them. Keep that output somewhere else than the files: it tells you which release to check out for a load, and whether a file was changed, even by someone who has the key file.
7. **Test it.** Load a backup on another machine with your offline copy of the key file, as below, and read a note. Do this once now and again after each upgrade. A backup that was never loaded is a hope. **Then take the test away again**: it is a full copy of the brain with its keyring, and it counts under the erasure bound. On that machine run `docker compose -f deploy/compose/compose.yaml down -v`, and delete the backup files, `deploy/compose/secrets/witan-kek` and the private key. Delete the `erasure-log` folder of the test as well, and never give its file to the real brain. A restore there refuses it until you name the restore of the test, but if you do, the notes you deleted in the test lose their keys for good.

The server keeps running during a backup. Keep the clock of the host in sync: the ages of the files go by it.

**A database of your own over TLS.** The tools of the backup trust the same certificate authorities as the server. If you name a private one with `NODE_EXTRA_CA_CERTS`, give the `backup` service that setting and the file too.

### How long a keyring backup may live (REQ-CRYPT-061)

Witan erases by destroying a key. A backup of the keyring still holds that key, so an erased item is really gone only when the last keyring backup from before the erasure is gone. `WITAN_ERASURE_BOUND_DAYS` sets the longest life of a keyring backup: 30 days by default, 90 at most; the admin page shows it. `witan backup` deletes a keyring file that is past the bound, or would pass it before the next run. It does so first, even when the backup then fails. It goes by the start time in the file name, not by the date of the file, so do not rename the files: it cannot judge a renamed one, says so, and exits with an error. A bound you raise later does not apply to files made earlier.

- **If backups keep failing, the last keyring file is still deleted at its bound.** From then on a lost database cannot be recovered. This is why every failure needs attention at once.
- **A clock that jumps ahead does the same.** The command cannot tell a wrong clock from missed runs, and keeping the file would break the date you gave for an erasure. When the newest keyring file is deleted long after its bound, it says "every keyring backup here was past its bound" and exits with an error, also when the new backup worked. Check the clock, then run it again.
- **Copies you moved off the host are yours to destroy.** The command sees only its own folder, without the folders in it, and prints the date by which every copy of the keyring file must be gone. Give the other place a rule that deletes `witan-keyring-*` in time, by the clock of that place and not of this host. The command names a link or a copy under a changed name in its folder but does not delete it.
- **Anything else that holds the keyring counts as a keyring backup** under the same bound: a database replica that is no longer in use, a write-ahead log archive, a `pg_dump` of your own, a copy or snapshot of the volume, a deployment a backup was loaded into as a test.
- **When you retire a deployment, destroy its keyring files by hand.** Once the runs stop, nothing deletes them.
- **The files `witan-items-*` are never deleted by the command, and they can fill the disk.** With a full folder every backup fails, and at the bound the last keyring file goes too. They hold no key, and one without a keyring file that is not older opens nothing, so delete those past the bound, for example every day after the backup: `sudo find deploy/compose/backups -name 'witan-items-*.age' -mtime +30 -delete`.

**Who can make a file that loads.** The public key only hides what is in a file. Inside, every file carries a tag made with your key file, and `witan load` refuses a file without the right tag before anything reaches the database. There is no way to skip this check. So someone who can only write to the backup folder or to your copies cannot slip you a backup of their own. Two limits:

- **It does not protect against someone who has the key file.** The running server has it. After the server or its host was taken over, load only a backup from before that: the later ones can hold what the attacker put into the live database, and loading a backup runs the SQL in it with the rights of the database owner.
- **An old backup stays genuine.** Someone can put an old pair in place of the new one. `witan load` prints when both files were made, and refuses a file whose name says something else; check that the times are the ones you expect.

### The erasure log

A backup from before a delete still holds the key of the deleted note. So that a restore does not bring the note back, the server keeps a list of all deletes in a file outside the database: `witan-erasure-log.jsonl` in `WITAN_ERASURE_LOG_DIR_HOST`. A load or a restore reads it and destroys those keys again.

**Never move, rename or delete an erasure log to get a command to work.** Put every copy you find in the backup folder, under any name that ends in `.jsonl`, and leave it there. `witan load`, `witan restore` and the daily `witan backup` read all of them, and name the ones that are still needed. The server gives its own old file another name when nothing in it is needed any more.

- **What is in it:** IDs, person handles and times. No names and no text of a note. It is not sealed: whoever reads it sees when something was deleted, not what. Every entry has a tag made with your org key, so a changed entry is found. It also names the last `witan restore` before it (`history`), so that the deletes of a test copy can be told from those of the real brain. That does not work for a copy of the volumes that was started elsewhere without `witan restore`. For a note that was shared with a group or the organisation it holds the ID of that place (`scope`). For a private note the field is empty.
- **Who writes it:** the server only. It writes the file again after each delete. If it finds a file there that belongs to another brain, damaged lines, or no end that it can read, it keeps that file as `witan-erasure-log-replaced-<time>.jsonl` and writes a new one. It does the same after a restore that put the deletes of the file under other numbers. If the server finds damage for a delete that it does not know, or cannot tell where the file ended, the admins get an alert too. Look at the kept file, and check that no other Witan server uses this folder (`WITAN_ERASURE_LOG_DIR_HOST`). If it cannot write, the delete still works, the server log says so, the server tries again every hour, and after an hour the admins get an alert ("list of deleted notes not saved outside the database").
- **`witan backup` copies it** to the backup folder as `witan-erasure-log.jsonl`. It never expires. Always keep the newest one: it holds all earlier deletes too. The file is there from the first start after `witan setup`. Its last line says where the list ends, so it has one line until something is deleted. If it is not there, or has a line that does not belong to this brain, the backup waits up to 10 seconds for the server to write it, then says so and exits with 1; the two backup files are written all the same.
- **Copy it off the host at least as often as the backup.** When the host is lost, deletes made after your last copy are not known, and those notes can be read again after a restore. For fewer lost deletes, copy the folder `deploy/compose/erasure-log` itself more often.
- **An older copy looks right.** Nothing can show that a newer one existed. The load prints the highest number and the latest time in the list: check that they are the ones you expect. The load also prints the same for the copy you gave. A copy that is cut off or damaged at its end is noticed.
- **When it says that a line "is taken for what the log has", that is a guess by its number.** If you have a better copy of that file, run `witan restore` with it, also afterwards.
- **Give each file by itself, as it is.** Never put two of them together in one file.
- **It does not protect against someone who has the org key**, that is the key file and the keyring: they can write entries that pass.

**When to run `witan restore` for it.** Leave every file where it is.

- **The admins get the alert "deleted notes may be readable again".** A file knows a delete that the keyring does not: an older keyring was put back without it.
- **`witan backup` ends with `ATTENTION` and exits with 1.** It names each file that is not used yet, and what to add for it. Until you run the restore, it writes the server's file beside its old copy, under another name. When a file in the backup folder has damaged or missing lines that nothing explains, it says so once, and the file is then called `witan-erasure-log-damaged-<time>.jsonl`. A file whose name does not end in `.jsonl`, such as a packed one, keeps its name and is named every day: unpack it, or give it a name that ends in `.jsonl`.
- **You put a database back without `witan load`**, for example with a snapshot of the machine or a copy of the volume. Always run it then, also when nothing looks wrong: the files cannot show that this happened.

**After a machine snapshot both folders are old too.** First put the newest `witan-erasure-log.jsonl` from off this host in the backup folder, under another name. Do not let the next copy off the host write over it.

**One command, with every file that it names.** Stop the server first:

```sh
docker compose -f deploy/compose/compose.yaml stop witan
```

```sh
docker compose -f deploy/compose/compose.yaml run --rm --no-deps backup witan restore \
  --backup-time <the time of the backup> --erasure-log /erasure-log/witan-erasure-log.jsonl
```

The time of the backup is in the name of its files: `witan-items-20261231T024707Z-...` is `2026-12-31T02:47:07Z`. For a snapshot it is the time of the snapshot.

The command reads all files before it changes anything. If something is open, it changes nothing and lists everything at once, with what to add. Run the same command again with that added. If it then asks for more, add that as well:

| It says | Add |
|---|---|
| another file knows deletes that are not used yet | `--erasure-log <that file>`. You can give it more than once. |
| a file has damaged lines, has no line for a number, or has no end that can be read | a better copy, with `--erasure-log`. If there is none: `--erasure-log-lost`. The good lines are still used. Notes deleted under the bad ones can be read, and the audit log records the loss. Without the end of a file nobody can tell whether it had more deletes, so the command then asks for `--erasure-log-lost` also with a better copy, and again in each later run that meets such a file: a newer file can be cut off at the same place. |
| deletes have a number that holds another delete in the log | `--late-copy <the number it shows>`. A note was deleted here since the database was put back, so these deletes go to the end of the list. It shows the IDs of the versions that lose their key. It also shows how far each copy goes: if you expect a later delete, look for a newer copy first. This cannot be undone. |
| deletes are from after a restore that this keyring never went through | one of the two below |

For the last one, look at the action ID and the time it shows. The command cannot tell these two apart:

- **An older backup of this brain was put back before that time.** Then these are real deletes: add `--accept-history <action ID>`.
- **A test copy of this brain wrote the file.** Then its deletes must not be used here, because that destroys the keys of notes for good: add `--leave-history <action ID>`. The command shows the versions that can still be read, and the audit log records the copy as lost. At the end it asks you to move that file out of the folder. This is the only time that you move one.

**When it has ended**, start the server again with `docker compose -f deploy/compose/compose.yaml up -d --wait`. New notes and corrections wait for 8 hours by default. If you also put a backup back, go on with "After a restore" below.

**If a load or a restore stopped half way**, the server does not start, and its log says so. The deletes are already in the keyring then, so this needs no file and no other option:

```sh
docker compose -f deploy/compose/compose.yaml run --rm --no-deps backup witan restore --continue
```

If the item store was not loaded yet, it shows the `witan load ... --continue` command to run instead. Run that one in the same service, with `-T` after `--no-deps`. Until one of them has finished, the audit log may not show this restore, and `witan backup` ends with 1.

If you had left out a test copy with `--leave-history`, move its file out of the folder now, and do not accept it.

**After such a restore the admins can get one alert for each deleted note: "A stored note could not be opened".** The rows of the deleted notes are back, without their keys, and the server reports each one when it builds the search index or when somebody tries to open the note. That is expected; do not put another keyring back for it. A later release removes these rows.

### Clearing the database files: `witan maintain` (REQ-CRYPT-056)

When PostgreSQL deletes a row, the bytes stay in its files until they are written over. That is true for a key that Witan destroys, for example a signing key that was replaced, and for the words that leave the search index when it is built again. PostgreSQL's own clean-up (autovacuum) runs often on these tables, but it can leave such bytes in a page. `witan maintain` writes the tables again without them: the keys, the search index, the records of who read what, the lists of which note was built on which, and the planner statistics of both databases. It then checks each one. Exit status 0 means that this was proven for every table.

Run it **at least once a week**, after a backup. Run it once more after each upgrade, after a restore or a loaded backup (a backup can bring back keys that the restore then destroys again), and, in a release that can erase a person, after each erasure. It runs in the `backup` service, needs no setting of its own, and the server keeps running. With your own path, compose files and project name:

```sh
docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T backup witan maintain
```

(If you use the Caddy file, both files must be named, here and in `cron`: `-f deploy/compose/compose.yaml -f deploy/compose/compose.caddy.yaml`. With one of them the command stops and cleans nothing.)

A line for `cron`, an hour after the backup of the same night, with the same changes:

```
15 4 * * 0 cd /srv/witan && COMPOSE_PROJECT_NAME=compose docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T backup witan maintain
```

- **It never runs beside a backup, a load, a restore or a second `witan maintain`.** It says what is in the way and exits with 1. If your backup takes longer than an hour, leave more time.
- **What waits.** While a table is written again, nobody can read or write it: search, opening a note, saving a note and signing in wait. Nobody can save a note while the list of which note was built on which is written. On a laptop, with rows made for the test, 500,000 keys (106 MB) took half a second and a search index of 100,000 notes (680 MB) took 3 seconds. Your times depend on your disk and your notes; each run prints its own. The server gives up on a statement after 10 seconds, so when a table takes longer than that, requests fail and do not only wait. Choose a quiet hour.
- **Disk space.** The disk of the database needs room for **two copies of the largest of these tables, and some reserve**: the new table, and its copy in the write-ahead log. It also writes about as much to the write-ahead log as the tables with keys and the records of who read what are large. Soon after a load, a restore or another run it asks for more, up to the size of those tables once more, because PostgreSQL can then log their old pages too; when PostgreSQL has vacuumed the tables, the number is lower again. For a quiet table that can take weeks, so if a run is refused for space, run the two `VACUUM` commands below first and try again. They need some room for the write-ahead log too. Before it starts, it prints the largest table and the space it needs. Then it tries whether the space is there: it writes temporary files of that size with a smaller reserve, and removes them at once. If they do not fit, it writes no table and exits with 1; for that moment the disk is full, so the server can refuse a request. The space can still run out later, when other things write to the same disk or when many rows were deleted shortly before, so leave clearly more than the number, and more still if a replication slot keeps the log. Compare the number with your disk yourself (`docker compose -f deploy/compose/compose.yaml exec db df -h /var/lib/postgresql`). If the write-ahead log has a disk of its own, compare the same number with that disk too: the run does not look there, and it asks the disk of the tables for the room of both, so it can refuse a run that would fit. If the two databases are on two PostgreSQL servers, it prints one number for each; if those share a disk, add the two. **A full disk can stop the database**, and it may not start again until you give it more room. When it meets a full disk or an error of the disk, the run ends there with exit status 1 and does not write the tables after it.

  ```sh
  docker compose -f deploy/compose/compose.yaml exec db psql -U witan -d witan -c "VACUUM"
  docker compose -f deploy/compose/compose.yaml exec db psql -U witan -d witan_keyring -c "VACUUM"
  ```

- **When a table is in use.** It waits 2 seconds for a table, lets the others go on, and tries 5 times. A transaction that stays open (a monitoring tool, a `pg_dump` of your own), a replication slot or a standby with `hot_standby_feedback` can stop it. It then prints "not clean", the table, who has it and what to do, and exits with 1. The other tables are done. Do what it says, then run it again.
- **The rights** are those of the rewrite of the planner statistics (see "The rights it needs" further down). The shipped compose file has them.

**A file that no table owns.** When PostgreSQL is killed while it writes a table again (a power cut, the memory limit, a full disk), it leaves the half-written copy on the disk. No table uses that file and nothing removes it, so a key that is deleted later stays readable in it. At its end `witan maintain` looks for such files. When it finds one it prints the folder and the names, for example `18325 in base/16385`, and exits with 1, also at the next run, until the file is gone. There are two ways:

- **A backup, and a load into a new volume** (see "Loading a backup"). Then destroy the old volume.
- **Delete it by hand.** Make a backup. Stop the server (`docker compose -f deploy/compose/compose.yaml stop witan`) and end every other session in the database, such as a tool of your own or an index that is being built. Then run `witan maintain` once more, and **delete only what this run prints**: while another session is still making a table, the file of that table looks the same. Stop the database too (`stop db`), so that it has ended in the normal way. Delete the file and its parts, with the folder and the name that were printed:

  ```sh
  docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint sh db -c \
    'cd "$PGDATA/base/16385" && rm -f 18325 18325.* 18325_*'
  ```

  Start both again with `up -d --wait` and run `witan maintain`. Never use `18325*`: it also matches the files of other tables.

An owner role that is no superuser needs `GRANT EXECUTE ON FUNCTION pg_ls_dir(text, boolean, boolean), pg_stat_file(text, boolean) TO <role>` in both databases for this check. Without it, the command prints a note and does not look.

**What it does not reach.** Treat each of these as a keyring backup, under the same bound (see above):

- **The write-ahead log.** It moves the log on and has a few old files written over. A busy database can have more of them, which PostgreSQL writes over later, and an archive of the log keeps them all.
- **Copies:** replicas (they clear their files when they have followed the log), snapshots and copies of the volume, database dumps, and the backups of Witan until their date.
- **The disk itself.** The old files are deleted, not overwritten. Their blocks stay readable to somebody with the raw disk until something else uses them. Use an encrypted disk.
- **Memory** of the database and of the host.

**Earlier names of groups and places, and earlier details of an account that still exists,** can stay in the database files themselves, without a date by which they are gone. They are sealed, but somebody with the key file and the disk could open them.

The start of the last run that proved everything is in the table `storage_maintenance` of the item store. What is deleted while it runs is cleared by the next run. The server does not warn yet when a run is late, so watch the exit status.

### Loading a backup

Use the release that made the backup. The output of the backup names it; if you no longer have that, use any release that has `witan load`: it refuses the files and names the right one. Tags of releases are never deleted, so you can always check it out. If that release was withdrawn, use it for the load only and do not start its server. Then check out the current release and start that one.

`docker compose run` and `up` keep using an image that is already there, also after a `git checkout`. So **after every checkout the next command needs `--build`**, as below. The database must be new and empty, and the server must not have been started on it: a server that starts on an empty volume makes a new key. Read "After a restore" below first; it names one thing to do before the old deployment goes.

1. Clone the repository if this is a new machine, check out the release (`git fetch --tags && git checkout v<release>`), and make the folders, which are not in git: `mkdir -p deploy/compose/secrets deploy/compose/backups`. Put `deploy/compose/.env` in place, and set your project name (see "Your project name").
2. Put the copy of the key file back as `deploy/compose/secrets/witan-kek`, and the two files of one run in `deploy/compose/backups`, under their own names, with the **newest** `witan-erasure-log.jsonl` you have. If the old host still has its own folder `deploy/compose/erasure-log`, use the file from there: it is the newest. On Linux they must belong to the user of the service:

   ```sh
   sudo install -o 1000 -g 1000 -m 0400 <the copy of the key file> deploy/compose/secrets/witan-kek
   sudo chown -R 1000:1000 deploy/compose/backups
   ```

3. Start **only the database**: `docker compose -f deploy/compose/compose.yaml up -d --wait db`.
4. Load. The private key goes in on standard input and is not stored:

   ```sh
   docker compose -f deploy/compose/compose.yaml run --rm --build --no-deps -T backup witan load \
     --items /backups/witan-items-<...>.age --keyring /backups/witan-keyring-<...>.age \
     --erasure-log /backups/witan-erasure-log.jsonl < witan-backup.key
   ```

   The paths are those inside the container. On the same host the newest file is the server's own: `--erasure-log /erasure-log/witan-erasure-log.jsonl`. The command reads every erasure log in both folders. If one of them is still needed, or something else is open, it loads nothing and lists what to add to the same command; the table in "The erasure log" explains each line.

   **If you have no erasure log**, say so with `--erasure-log-lost` instead: notes deleted after the backup can then be read again, and the audit log records that the copy was lost. If a copy turns up later, put it in the backup folder, stop the server and run `witan restore` with it.

   **If it warns about entries from a restore that the keyring of this backup never went through**, the file you gave knows deletes from after another restore, and they are used. That is right when this brain once went back to an older backup. If the file comes from a test copy, start again with a new, empty volume and add the `--leave-history <action ID>` that the warning shows.

   If it names another release, check that one out and run the same command again. It reads both files to the end and checks them before it changes anything. It refuses a file this deployment did not make, a keyring backup that is older than the item store backup, files of two deployments, and a database that is not empty. Then it loads both, checks that the keyring has the data key of every note version, and runs `witan restore` with the right time by itself.
5. Go on with "After a restore" below: first its step 1, while the release of the backup is still checked out. Then check out the current release if that is another one (read "Upgrading from one alpha to the next" first), and start the server with your compose files: `docker compose -f deploy/compose/compose.yaml up -d --build --wait`.
6. On a new machine, finish the move:
   - Delete the private key of the backup from it; it is only needed for the load.
   - Point the DNS name at the new machine, if you use one, and check that people reach it.
   - Set up the daily backup again (steps 3 to 6 of "Setting it up") and make one now. The backup folder, the `cron` line and the copy off the host did not come with the backup.

**If only the item store is lost and the keyring database is still there, keep the live keyring**: give `--keep-keyring` instead of `--keyring <file>`. The live keyring knows every erasure since the backup, so no erasure log has to be given; an older keyring from a file would bring the erased keys back. If a file in the two folders knows more all the same, the command says what to add. Keys that the live keyring loses are gone for good, so here it also asks about entries from a restore that it never went through.

**If it says that note versions have no data key**, the backup is loaded but `witan restore` has not run, and the exit status is 1. Notes that the erasure log names are not counted. The number is right when that many were deleted after the backup and the erasure log lost their entries; then finish with `docker compose -f deploy/compose/compose.yaml run --rm --no-deps backup witan restore --continue`. Otherwise the keyring is older than the item store and those notes cannot be read: do not go on, and start again with files that fit.

**If a load fails or is stopped half way**, the message says what is in the database and what to do. After a power cut there is no message. Then run the same load again. If it says that a database is not empty, run `witan restore --continue`. If it says that there is no keyring database, or that the keyring holds no org key, start again with a new, empty volume. For any other refusal, remove the cause. **With `--keep-keyring` never delete the volume**: the live keyring is in it.

**If it says that a server was started on the empty item store**, and you keep the live keyring, make only the item store database empty. Do this only when the message says so: it deletes everything in that database. Stop the server first. The keyring is in another database, `witan_keyring`, and stays.

```sh
docker compose -f deploy/compose/compose.yaml exec db psql -U witan -d postgres \
  -c 'drop database witan with (force)' -c 'create database witan'
```

Then run the load that the message names.

## After a restore (R16)

A restore puts back an older state. It can bring back a second factor the holder had removed, recovery codes that were already used, and reset the throttle counters (R16 in `spec/security/threat-model.md`). It also empties the read log, so the server pauses calls that create a version for one observation window after every restore (REQ-SEC-071); reads and confirming proposals go on. Tell the holders of factors that were removed on purpose to remove them again.

A restore from an older backup also undoes every change made after that backup. Besides the removals above, these come back: the rows of notes that were deleted (nobody can read them, because the restore destroys their keys again from the erasure log; without that log they can be read), group memberships, steward and admin roles, scope mappings, agent grants and blocks, names shown to colleagues that were changed or removed, disabled accounts, revoked sessions, rejected and withdrawn proposals (such a proposal is pending again, so a steward can approve it), cancelled setup codes, revoked token signing keys, and changed passwords (the old password works again). `witan restore` does not remove the rows of deleted notes or replace the signing keys, and says so when it ends. Each of those rows can give the admins one alert (see "After such a restore" above).

**Shared notes that were built on a deleted note are not hidden again.** When the delete was made after the backup, the restore destroys the key of the deleted note, but everybody in their place can read and find the notes that were built on it, and these can repeat what the deleted note said. Waiting notes that went back to their writers wait for approval again. Nothing lists these notes, and the stewards do not find them under Hidden notes. Tell the stewards which notes were deleted since the backup, if you know it, and ask them to look for what was built on them: a steward has to delete those notes, and to reject the waiting ones.

**Deleting a shared note.** A steward deletes one with a link that `brain_delete` gives their AI app: the link works once, for 1 hour, only for that person, and only while that app may still read and delete notes in that place. The server makes such links only when `WITAN_PUBLIC_BASE_URL` starts with `https://`, or with `http://` and an address of the computer itself (`localhost`, `127.0.0.1`, `[::1]`), as in a trial. With `http://` and any other address the tool answers that it is unavailable, and the log says why. The notes that were built on the deleted one are hidden or go back to their writers in the same step. That step has a time limit, 60 seconds unless `WITAN_TRANSITION_TIMEOUT_SECONDS` says otherwise. It was tested with 5000 hidden notes and 1000 that go back. The stewards of a hidden note's place find it under Approvals, Hidden notes, and can bring it back there or delete it for good. When it was built on content of another place, a steward of that place may have to agree first. A restore of a backup cancels every link that is still open. It also ends every open request to bring a hidden note back, so the stewards have to ask again.

**"Witan could not finish this" on the delete page:** the server was busy, or too many notes were built on the note. When the link still shows the note, nothing was changed. The log says where it stopped. "delete of a shared note did not finish" says how many notes it had to hide and send back, or "number not known" when it ended before the list was complete; a line "delete confirm unavailable" follows it. "delete page unavailable" means that already the page could not be made. A line that ends in `time_limit`, `db_57014`, `db_25P03` or `db_25P04` means that it took too long.

These times were measured on a busy laptop:

| What was built on the deleted note | Time |
|---|---|
| 3000 private notes of one writer, each written after reading all earlier ones. They stay | under 1 second |
| 5000 shared notes that are hidden and 1000 waiting notes that go back | 6 to 14 seconds |
| a chain of 4000 shared notes, in which each one was built on the one before it | 5 seconds |
| 5000 waiting notes that go back | 33 seconds |

Waiting notes cost the most, because each one gets a new key wrap. Anyone who can read the note can propose many notes built on it, and this release has no limit on how many one person may have waiting. With far more than 5000 a delete can reach the 60 seconds; the log then gives the number. Longer chains were not tested.

When a delete keeps running into the limit, trying again does not help. With a long chain, let a steward first delete a note about halfway along it, or nearer to its end when that does not finish either. The notes after it are hidden by that, and the next delete passes over them. With many waiting notes, let the stewards of the places they wait for reject them first.

While a large delete runs, other changes can wait for it, and some can be answered with "unavailable" for a few seconds. Reading goes on. Trying again after the delete works.

**A keyring that was damaged or incomplete for a time.** Notes that were withdrawn, rejected or sent back in that time can stay unreadable after you put the right keyring back. Their text and their keys are still there. Do not delete them: a later release of `witan restore` makes them readable again.

**A delete that cannot be finished.** Before the server destroys the data key of a deleted note, it checks that the key belongs to that note. When it cannot show that, it destroys nothing: the note is gone for everybody, the admins get one integrity alert ("The stored data of a note does not match what Witan recorded about it"), and the server log has one line for each try, with the action ID and which check failed. The delete stays in progress and is tried again every hour and at each start; no command or button ends it. It means that the item store was changed by hand or is damaged. Restore the item store and keep the live keyring. If the note comes back with the restore, the person deletes it again.

The audit log is restored with the item store, so after the restore it no longer lists what was done after the backup. Before you put the backup back, while the deployment being replaced can still be read, run `witan audit export --open-details > <file>` and keep the file outside the deployment. The read audit goes back in the same way: run `docker compose exec -T witan witan read-audit > <file>` first as well, or the record of who opened what since the backup is lost. `witan load` refuses a keyring file that is older than the item store file. If a keyring is older all the same, for example after a restore by other means, `witan read-audit` reports the records whose key is missing as `missing_key` and exits with status 1, for up to 90 days; that is expected. Without the exported audit log, the removals and the IDs of revoked signing keys must come from records outside the deployment: the admins, and the shell history of the host for `witan keys revoke`.

After `witan restore`, in this order:

1. With the server still stopped, revoke again every signing key that was revoked after the backup, one command each: `docker compose run --rm --no-deps witan witan keys revoke <key id> --reason <reason>` (with your compose files, before you check out another release). Do not rotate instead: a rotation keeps the old key retired for 20 minutes, so tokens it signed keep verifying until then (see "Token signing keys" above). A key that was created and revoked after the keyring backup is not in the restored set, and the command refuses it with "no signing key in the set has that key ID"; that is fine. Each command waits 11 seconds before it reports success. With every server stopped you need not wait: once it says that the key is revoked in the key store, you can stop it.
2. Start the server (with `up -d --build --wait` when you have checked out another release since the last start), where only you can reach it if you can (the other removals can only be redone on the admin page, and no setting in this release closes sign-in, so a restored account can sign in meanwhile). Have an admin sign in and redo the other removals from the exported log.
3. Only then tell people the server is back. Tell everyone who changed their password after the backup to change it again.

## The sealed directory and the upgrade from slice 2b (REQ-CRYPT-111 to 129, REQ-SEC-081)

From slice 2c on, account names, password hashes and group names are no longer stored as plain text. Each account's name and password hash live in its sealed record; a name is found through a keyed lookup entry in the keyring; a group name is sealed with the organisation key. A database dump, a volume snapshot or a backup of the item store alone therefore holds none of them. This is true for a new install from its first day. On a deployment upgraded from slice 2b it is true from the upgrade on: copies made before the upgrade, and a volume snapshot taken soon after it, can still hold them (see "Before you upgrade" below). A deployment that ran slice 2b is upgraded once, by the server itself, on its first start of this release. You do not run a command.

**Upgrading from slice 2b: what to do, in order.**
1. Stop the server: `docker compose stop witan` (with your compose files).
2. Copy the database volume (`witan-db`) and the key file, with the server stopped. This copy still holds account names and password hashes in plain text, so keep it as secret as the key file. It is a way back for this upgrade and not a backup to keep (see "Backups"). It is your only way back if the upgrade fails: the earlier release cannot open a database that this release has already migrated.
3. Check out the new release, then build and start it: `docker compose up -d --build` (with your compose files). The first start takes longer and the server answers nothing until it is done, not even the health check. Watch `docker compose logs -f witan` for the line `the account directory upgrade is finished`.
4. Check that you and one other person can sign in.
5. Destroy every copy made before the upgrade: the copy of step 2 as soon as the upgrade is good, and at the latest at the erasure bound (30 days by default), and every older `pg_dump` file, volume backup, disk or VM snapshot and host backup that includes the `witan-db` volume. If one of them may have left your control, ask people to change their passwords (see below).

**Before you upgrade: old copies still hold names and password hashes in plain text (REQ-CRYPT-129 item 11).** The upgrade seals the live database. It cannot change copies made earlier: database dumps, volume snapshots, backups of the item store, and the write-ahead log (WAL) segments that PostgreSQL keeps or archives. Those still hold account names, group names and password hashes as they were. The WAL segments that are still on the live volume are not wiped either: PostgreSQL recycles and overwrites them over time, so a volume snapshot taken soon after the upgrade can still hold the old values. Do one of these with each copy: destroy it, or keep it as secret as the key file. The physical rewrite removes the old values from the live data files and from the planner statistics; it cannot reach database server logs written earlier, WAL archives, replicas, or storage that keeps freed blocks. Those belong to your own retention rules.

**Old copies can also hold words of items.** That is a separate change of v0.1, for every deployment that ran an earlier release: see "Planner statistics of the search index" below.

*Who to ask to change their password.* Ask people to change their password (they use `/account/password`, REQ-SEC-081) if any such copy has been, or may have been, outside your control, for example stored with a provider you do not control, sent to a contractor, or kept on a laptop that was lost. If every old copy stayed under your control, nobody has to change a password because of the upgrade. The upgrade never asks anyone to. Not everyone can do it yet. A person can change their password only in a session that they started with a second factor, and only when their second factor is not inside its 24-hour wait after being added or recovered. A person with no second factor cannot change their password at all: they must first add one (signed in with their password, on `/account/factors`) and wait 24 hours. A factor bound under the earlier release carries no such wait: slice 2b recorded no binding time, so after the upgrade that factor can authorise a password change at once.

**What the upgrade does.** On the first start the server seals every account name, password hash and group name, then starts as usual. In detail: before the server listens it checks that no two account names are the same once case and letter forms are ignored (`Erin` and `ERIN`, a decomposed and a composed `é`) and that every account record opens. It then seals each account's name and password hash and each group name, drops the plain text columns, rewrites the storage that held them (`VACUUM FULL` of `users`, `groups` and the statistics catalogs, then a checkpoint; it first waits for whatever can still see the old rows, see "What holds the rewrite" below), appends one `deployment.upgrade` audit record and writes the sealed directory marker. The server does not serve a single request until all of that has ended. People sign in afterwards with the same names and passwords. Nothing asks them to change a password. The server logs one line when the upgrade starts (with the number of accounts, no names) and one when it ends.

**What you need.** The owner database credentials the server already uses for its migrations, and the key file. The owner role must be a superuser, or the database owner (or, on PostgreSQL 17 and later, hold the MAINTAIN privilege on `pg_statistic` and `pg_statistic_ext_data`), and have the privileges of `pg_checkpoint` (a grant with INHERIT, the default; a grant `WITH INHERIT FALSE` makes the role a member that still cannot run a checkpoint), and its rewrite session needs messages in English (see "The rights it needs" under "Planner statistics of the search index" below). The shipped compose file already has these rights: the database role `witan` is its superuser. A role without them is refused before anything is written, and the message names the missing right. The time of the first start grows with the number of accounts and with the size of the `users` and `groups` tables. If you use `docker compose up --wait` or a health check with a short timeout, it may report a failure although the upgrade is still running; the shipped healthcheck allows five minutes before failures count. If the start is stopped or fails, start it again; it continues where it stopped.

**If it stops.** A crash, a stop or a refused start leaves the upgrade resumable. Start the server again: it continues where it was and writes one `deployment.upgrade` record in all. Two servers started together make one set of records; the second one refuses with a message that says another start is upgrading, and a container restart policy starts it again after the first has finished.

**A refusal and what to do about it.** The messages name person handles, never a name.
- *Two accounts share one name form.* The message names the handles of each group. Keep one account of each group, give the others a new name, and start this release again. The refusal runs before any change, so you can repeat this until no group is left. List the names that look alike (this catches case; for accent forms compare the handles in the message):
  `docker compose exec db psql -U witan -d witan -c "select p.person_handle, u.username from users u join persons p on p.id = u.person_id where lower(u.username) in (select lower(username) from users group by 1 having count(*) > 1) order by lower(u.username)"`
  Rename one account, with one handle from the message and a name nobody uses:
  `docker compose exec db psql -U witan -d witan -c "update users set username = 'erin-2' where person_id = (select id from persons where person_handle = '<handle>')"`
  Tell the person their new name. Do not start the earlier release to rename: this one has already begun to migrate the database.
- *A record does not open.* The message names the handle and says restore. A record that was altered, whose key is missing or that was swapped for another cannot be sealed over. Restore from a backup that holds both stores (`witan restore`) and start again.
- *The key file or the key encryption key is missing.* The upgrade cannot open any record without it. Put the key file back and start again.
- *The marker is present and the plain text columns are back.* The sealed directory is authoritative: the server ignores the columns, raises one integrity alert and serves.

**An account whose record does not open while the server runs.** If an account's sealed record is rolled back, deleted, swapped or altered, that person cannot sign in (the page answers as for a wrong password), and the server raises one integrity alert that names no one. The server cannot repair this. The only way back is a restore (`witan restore`) from a backup that holds both stores, which sets the account's floor to its restored record. Putting a row back by hand, copying a row from another account, or editing the record is not a way back and the server will keep refusing it.

**A 2b record row deleted before the upgrade.** An account whose record row was deleted with database access before the upgrade becomes an account with no second factors and an empty record. The 2b release could not tell a deleted row from an account that never bound a factor (the deletion limit R16), and the upgrade cannot either. It is carried across and is undetectable.

**Restoring after the upgrade.** `witan restore` refuses an item store that still holds a plain text account name, password hash or group name only when the keyring it restores holds the sealed directory marker (a plain text item store next to a sealed keyring is a mismatch), and it refuses before it writes anything. If both stores are restored from before the upgrade, there is no marker and nothing is refused: the database holds plain text names and password hashes again until the next start finishes the upgrade, and the rule about copies ("Before you upgrade" above) applies again to that database and to every copy of it. For a restore of a sealed store it sets every account's generation floor to its restored record and recomputes the lookup entries from the records, so an account is not locked out by a floor from a later time or let in by an older copy. A record that does not open keeps its floor and its entry and stays fail closed, and the restore names its handle. Two restored records with one name keep the entry the keyring held and raise an alert. `witan reenable` needs the key file now, because it finds an account through its sealed record.

**Equal work, and what it does not hide.** A sign-in for a name that does not exist sends the same database statements before the password check as one for a name that does, and does the same hash work. The remaining difference is the time of a database read that the server cannot make equal; the throttles, the generic answer and the alerts are the controls, and this limit is stated, not removed.

**A lookup entry made by a creation that did not finish** (a crash between the keyring write and the item store commit) blocks its name for 900 seconds, a fixed grace. After that a sweep removes an entry that has no record, and the name can be used again. The grace is not a setting.

**Group names of erased people.** A group whose name names a person keeps that name when the person is erased (REQ-SEC-045). Name groups by what they do, not by who is in them.

## Planner statistics of the search index (REQ-CRYPT-012, from v0.1)

**What earlier releases wrote.** Every build before v0.1 (slices 2a to 2c) let PostgreSQL keep planner statistics on the search index. Each time `ANALYZE` ran (autovacuum runs it by itself), the most common words of item text, private items included, and sampled embedding values were written to the `pg_statistic` catalog, and so to the write-ahead log (WAL) and to every physical backup, although the search index itself is kept out of them. From v0.1 (database migration 0061) the search index has no statistics of item text or embeddings.

**What the first start of v0.1 does.** The migration turns those statistics off and removes the collected ones at once, in one transaction. The removed rows stay in the catalog's files until the catalog is rewritten, so the server then rewrites it (`VACUUM FULL` of `pg_statistic` and `pg_statistic_ext_data`), checks that the old rows really left the files, switches to a new WAL segment when the owner role may, and forces a checkpoint. It does not serve a single request until it has proved that; a start that stops or is refused before then does the rewrite again on the next start. The server logs one line when the rewrite starts and one when it ends. A new install has nothing to remove and skips the rewrite, so it needs none of the rights below.

**The rights it needs.** The same as the directory upgrade (see "What you need" above): a superuser, or the database owner (or, on PostgreSQL 17 and later, the MAINTAIN privilege on `pg_statistic` and `pg_statistic_ext_data`), with the privileges of `pg_checkpoint` (a grant with INHERIT, the default). The rewrite's own session also needs messages in English: the server proves the rewrite by the count of kept rows that PostgreSQL reports, and reads that count only in English. That is automatic for a superuser, for a role granted `SET` on the parameter `lc_messages` (`GRANT SET ON PARAMETER lc_messages TO <role>`, PostgreSQL 15 and later; the server then switches its session to `C`), for a role with `ALTER ROLE <role> SET lc_messages = 'C'`, and on a server whose `lc_messages` is English, as in the shipped image. The shipped compose file has all of this. Without it the server refuses to start and the message names what is missing. The statistics are already off and the collected ones removed from the live catalog by then; grant the right and start again, and the server finishes the rewrite.

**What holds the rewrite, and how to release it.** A rewrite copies every row version that some transaction may still see, so the server first waits, up to 60 seconds, until nothing can still see the removed rows. These can: a long transaction in the same database, for example a `pg_dump` that was running during the upgrade; a transaction that has written something and stays open, in any database of the same PostgreSQL server; a replication slot, for example one used for change data capture; a prepared transaction; and a standby with `hot_standby_feedback` on (one connected without a slot is named as a session with no database). If one still holds after the wait, the server refuses to start and names it (a session by its process ID and application name, a slot or a prepared transaction by its name). A transaction that has read `pg_stats` or `pg_statistic` (or, for the directory upgrade, `users` or `groups`) and stays open, for example a monitoring session idle in a transaction, blocks the rewrite as well: after 10 seconds the server refuses to start and names the table and the session that holds it. End that transaction, advance or drop that slot, commit or roll back that prepared transaction, or turn off `hot_standby_feedback` on that standby until the server has started, then start again. The server never names a query or its text.

**Backups taken soon after, standbys and whole WAL files.** After the rewrite the server switches to a new WAL segment and forces a checkpoint, so a backup taken from the primary afterwards starts past the old rows. Two cases need care:
- A backup taken on a standby is clean only after that standby has replayed a checkpoint in a later WAL segment than the upgrade's. Take the first backup after the upgrade from the primary, or wait until the standby has replayed the next checkpoint.
- Where the owner role may not switch the WAL (often so on a managed PostgreSQL service; the server then logs a line that says so), an administrator can run `select pg_switch_wal(); checkpoint;` once after the first start.
Volume snapshots and copies of whole WAL files (`pg_basebackup -X fetch`) taken soon after the upgrade can still hold old rows in WAL files that PostgreSQL has not overwritten yet, as for the directory upgrade above. WAL archives that span the upgrade hold them.

**PostgreSQL upgrades and restores.** Start this release once before you upgrade PostgreSQL to a new major version, or run `pg_upgrade --no-statistics`; `pg_upgrade` otherwise carries the old statistics across. A `pg_upgrade` that fails can leave a dump with statistics in its output folder: delete it. Restoring a whole dump made with statistics before v0.1 into a new database: its migration table predates 0061, so the first start runs it and removes them, but they reach the WAL in between; restore such a dump with `pg_restore --no-statistics`. Never import statistics from such a dump into a store that already runs v0.1: nothing removes them then. If that has happened, run as the owner role `alter table search.entries alter column tsv type tsvector, alter column embedding type vector;` and `insert into storage_rewrite_pending (what) values ('search_statistics') on conflict do nothing;`, then restart the server with your compose files: it rewrites the catalog as on the upgrade. Dumps made after the upgrade hold no statistics of item text or embeddings, also when made with `--statistics`.

**Old copies.** Copies made before the first start of v0.1 still hold the old statistics: `pg_basebackup` and other physical backups, volume, disk and VM snapshots, WAL archives, replicas, and database dumps made with statistics. Treat each one as the copies of the directory upgrade above: destroy it, or keep it as secret as the key file.

**Supported PostgreSQL versions.** The server is tested on PostgreSQL 17 and 18, with pgvector.

## The search index after an upgrade

The server keeps each word of an item in its search index, also a word joined to another by a sign ("brakes/gears", an e-mail address, a web address). You do not run a command to get this: after an upgrade from a release without this, the first start builds the index again. Until a build has finished, `brain_search` answers `unavailable`; with a remote embedding provider each build sends it the text of every item. Stop every server of the old release before you start the new one: two releases on one database keep rebuilding each other's index, and an item written by the old one can be missing words while search says it is ready. A restart does not repair that: build the index by hand (below). The same holds for a change of embedding model: stop every server first, because one that still runs with the old model adds items with vectors of that model.

**When the index is built again.** The server does it by itself after a crash of the database, after a build that did not finish, after a change of embedding model, after an upgrade that changes the form of the index, and at the first start after `witan restore`. Any other start keeps the index: it only checks that every item has its row, removes rows of items that are gone, and sends nothing to the embedding provider. Several servers on one database build it once between them.

**Building it by hand.** The check at the start compares which items have a row, not what the row holds. It does not see a row that an old server, or one with another model, wrote while the new one was running, a row whose content was changed by hand, or a provider that puts another model behind the same address and name. After one of those, with only the new servers running, mark the index as not ready; the next search starts the build:

`docker compose -f deploy/compose/compose.yaml exec db psql -U witan -d witan -c "delete from search.state"`

## Replicated PostgreSQL

The server's commit bound assumes that a commit is visible within the grace of the wraps it writes. With synchronous standbys, a stalled replica can delay visibility past that grace. Point the server at the primary, and use replicas for backups and reads of your own only.

## The database password

The compose file in `deploy/compose` sets three database passwords to fixed defaults, so that the quickstart needs no configuration. They are public, because they are in the repository:

| Setting (`deploy/compose/.env`) | Default | What it protects |
|---|---|---|
| `POSTGRES_PASSWORD` | `witan-local-dev` | The owner role `witan`: it creates the databases, runs the migrations and the startup checks, and can change or delete anything in them. |
| `WITAN_APP_DB_PASSWORD` | `witan-app-local-dev` | The role `witan_app`, which the running server uses under row-level security. |
| `WITAN_INDEXER_DB_PASSWORD` | `witan-indexer-local-dev` | The roles that rebuild the search index. |

**What the exposure is.** The `db` service publishes no port, so other machines cannot reach the database. That is all "not published" protects. Programs on this host can still reach the database container's own address on the compose network (on Linux, and on Docker Desktop alternatives such as OrbStack), and the database accepts any password-holder from there. With the default password, any local user or program on the host who finds that address connects as the owner role `witan`. The containers that reach it by design are the server and the key-file step, and Caddy and the tunnel when they run. The default is acceptable for an evaluation on a machine you alone use. Change all three before you share the host, publish the database port, put another container on the stack's network, or hold anything you cannot lose.

**What the password gives.** The owner role reads and changes every table. Most data is sealed under the key file (account names and password hashes, item text, keys), and a holder of the password cannot read those without it (see the README). But the search index holds the words and the vectors of every live item in plain form, and the read log is not encrypted by the server either; both rest on database access control and on volume encryption, if you use it (`spec/security/crypto/key-management.md`, "Search projection" and "Read log store"; `SECURITY.md`). So the owner password guards reading as well as deleting and corrupting. The two other passwords give the same kind of access to the roles that run the server and rebuild the index.

**What the server checks.** When `WITAN_PUBLIC_BASE_URL` is not `localhost` or a loopback address, the server refuses to start while any of the three still has the compose default, and names which. It does not check any other value. In particular, `deploy/compose/.env.example` ships `POSTGRES_PASSWORD=change-me`, which is just as public as the default and is not refused; if you copy that file, replace it, and add the two other lines, which the example does not have.

**Change them on a new install, before the first start.** Put three long random values in `deploy/compose/.env` (`openssl rand -hex 24` makes one). Use only letters and digits: the compose file puts `POSTGRES_PASSWORD` into a connection URL without escaping it, and a `$` in a `.env` value is read as a variable.

```sh
POSTGRES_PASSWORD=<random value one>
WITAN_APP_DB_PASSWORD=<random value two>
WITAN_INDEXER_DB_PASSWORD=<random value three>
```

**Change them on an existing install.** `POSTGRES_PASSWORD` is read only when the database is created, so editing `.env` alone does not change the password of the existing database. The key-file step then fails first, with `kek-init: could not check whether this brain already has a key, so it created nothing.` (see `docker compose -f deploy/compose/compose.yaml logs kek-init`), and the server does not start. That message is about the connection, not about a lost key. Change the role first, then `.env`:

1. Stop the server with your compose files: `docker compose -f deploy/compose/compose.yaml stop witan`, with the Caddy file added after the first on a Caddy deployment.
2. Change the owner role's password inside the database. `\password` asks for the new one twice and keeps it out of your shell history:

   ```sh
   docker compose -f deploy/compose/compose.yaml exec db psql -U witan -d witan
   witan=# \password witan
   ```

3. Set the same value as `POSTGRES_PASSWORD` in `deploy/compose/.env`, together with new values for the other two.
4. Start again with your compose files: `docker compose -f deploy/compose/compose.yaml up -d --wait`, or, on a Caddy deployment, `docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.caddy.yaml up -d --wait`. Do not use the base file alone on a Caddy deployment: the server would not come back (see "Your compose files"). The server sets the passwords of `witan_app` and the indexer roles to the values in `.env` at every start, so those two need no step of their own.

The key file and the sealed data do not change, and nobody has to sign in again. The `.env` file is ignored by Git; keep it as secret as the key file.

## Upgrading from one alpha to the next

An upgrade from one alpha to the next is not supported (`SECURITY.md`): nothing promises that the data, the key file or the settings of one alpha open in the next, and a fix reaches you only in the next alpha. The way to try anyway, and to be able to go back, is below. It is for an instance you can afford to lose; do not do it to a deployment with data you cannot recreate.

**Before.** Read the release notes of the new alpha for changed settings. Stop everything that holds the data and copy it, so that the copy is whole. This copy is the way back for this one upgrade. It is not a backup (see "Backups"):

1. Stop every instance of the old release, not only this stack: an instance of the old release that keeps running against the database writes what the new release may not expect (one example is in "Passkey sign-in without a name"). Take the stack down with `down`, not `stop`. `down` removes the containers and the stack's network, so the new release starts on a network of its own. A stopped container keeps the old network, and the new release may define that network differently (alpha.2 fixed a subnet; the plain stack of later releases fixes none), and Compose before v2.37.0 can then fail on the next `up`. `down` keeps the database volume and the Caddy certificates: only `down -v` deletes them, so never add `-v`. Run it from the checkout of the old release, before you switch tags, with that release's own compose files, the same project name the stack runs under (see "Your project name"), and `--profile '*'` so that the tunnel container goes too:
   - Release alpha.2 and earlier: the base file only, which defines Caddy itself, so `docker compose -f deploy/compose/compose.yaml --profile '*' down` also removes Caddy. Those releases have no `compose.caddy.yaml`; naming it makes Compose exit with an error and the database keeps running.
   - From the release that adds `compose.caddy.yaml` on: the same command for a stack without Caddy, and `docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.caddy.yaml --profile '*' down` for a stack started with the Caddy file (without the second file Caddy keeps running).

   Check with `docker compose -f deploy/compose/compose.yaml ps` that nothing of the stack is still running before you go on.
2. Copy the key file `deploy/compose/secrets/witan-kek` (or the folder `WITAN_SECRETS_DIR` names) to a place outside the checkout, and `deploy/compose/.env` if you have one. Without the key file nobody can read the data, and `git clean -x` deletes it.
3. Copy the database volume. Both databases (`witan` and `witan_keyring`) are in the one volume, `<project>_witan-db`. With the stack stopped, look its name up from your project and do not type it:

   ```sh
   DB_VOLUME=$(docker volume ls -q --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME:?set it first, see Your project name}" --filter label=com.docker.compose.volume=witan-db)
   echo "$DB_VOLUME"
   ```

   It must print exactly one name. If it prints nothing, or more than one, stop and fix the project name before you go on: a copy of the wrong volume is no way back. Then copy it:

   ```sh
   docker run --rm -v "$DB_VOLUME":/data:ro -v "$PWD":/backup alpine tar czf /backup/witan-db.tgz -C /data .
   ```

   Never use `down -v` to stop: it deletes the volume. Keep the copy as secret as the key file; it holds everything the database holds, the keyring and the words in the search index included. **Destroy it when the upgrade is good, and at the latest at the erasure bound (30 days by default)**: it holds the keyring, so what is erased after it was made can be read from it.

**Upgrade.** If you changed the subnet in alpha.2's `deploy/compose/compose.yaml`, as alpha.2's "Pool overlaps" advice said, `git checkout` refuses to switch tags over that edit. Carry it over instead. Write down the subnet and Caddy's address you chose, put the file back with `git restore --source=HEAD --staged --worktree deploy/compose/compose.yaml` (after the `down` of step 1; plain `git checkout -- <file>` restores from the index and leaves a staged edit in place), and set the two values in `deploy/compose/.env` as `WITAN_PROXY_SUBNET` and `WITAN_PROXY_ADDRESS`. The Caddy file of this release reads them, and the trusted proxy follows the address. Carry any other edit of a tracked file over the same way, or the checkout refuses.

In the checkout, move to the new tag and start with your compose files and profiles. A stack of alpha.2 or earlier that you reach through Caddy (a host name, or ports 80 and 443) needs the Caddy file now: Caddy was part of the base file there, and the base file of this release no longer starts it. Add `-f deploy/compose/compose.caddy.yaml` after the first file, and `--profile tunnel` if you ran the tunnel. For a Caddy stack the command is:

```sh
git fetch --tags && git checkout v0.1.0-alpha.N
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.caddy.yaml up -d --build --wait
```

Without Caddy, drop the second file. With your project name set as above, this starts the stack you stopped, not a second one. Unless you set `WITAN_PROXY_SUBNET` and `WITAN_PROXY_ADDRESS`, the Caddy file uses the address `172.31.77.10` and the subnet `172.31.77.0/24`, the defaults of alpha.2; with them it uses your values. Either way the server trusts the address Caddy gets.

**What to expect.**
- **A server with a plain `http` address for another host does not start.** If `WITAN_PUBLIC_BASE_URL` starts with `http://` and its host is not `localhost`, an address in `127.0.0.0/8` or `[::1]`, an existing server stops starting with this release, and so do the `witan` commands, the backup included. Before you upgrade, change it to the `https` address that people use (see "Opening it to the network"). Passkeys are tied to the host name, so keep the same name where you can.
- **A server can start, be healthy and answer every request with 403 `host_not_allowed`.** On a plain `http` address it answers only the exact host and port of `WITAN_PUBLIC_BASE_URL`. This is what you see when only `WITAN_PORT` was changed (set the address with the same port), and behind a proxy or a tunnel with no `https` address set (set it). The Caddy file takes the `https` address by itself when none is set; with a real host name the server then refuses to start while a database password is still the compose default.
- **When the address changes, connect every agent again.** The OAuth issuer and the `/mcp` resource come from `WITAN_PUBLIC_BASE_URL`, so tokens from the old address stop working.
- The first start runs the migrations of both databases, and they only go forward. Nothing stops the old release from starting on a database that the new one has migrated: it runs no migration, raises no error and serves on a schema it was not written for, and what it writes the new release does not expect. Never start the old release on that database. After the first start the copy of step 3 is the only way back.
- The server serves nothing until the migrations and its startup checks have ended, and the first start can take minutes (the health check allows five). Watch `docker compose -f deploy/compose/compose.yaml logs -f witan` for the line `witan: listening`.
- A start can refuse. The message names the failed check and nothing is served. Typical causes are a missing or different key file, and a database password that no longer matches `.env`.
- Whether sessions, passkeys, agent approvals and settings carry over is not promised. After it starts, sign in as two people, check the agents under `/admin/agents`, and run `witan audit verify` in the server container (see `docs/audit-log.md`).
- **A database role that took over only half of the deployment is refused at migration 0082**, with `must be owner of table entries`. This is a role that owns the schemas `public` and `search` but has only grants on the schema `readlog`. Make it the owner of `readlog` too, with its tables and functions. As a superuser, in the database `witan`, with your role in place of `<role>`:

  ```sql
  do $$
  declare r record;
  begin
    alter schema readlog owner to <role>;
    alter function readlog.ensure_partitions() owner to <role>;
    alter function readlog.purge() owner to <role>;
    for r in select c.oid::regclass as t from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'readlog' and c.relkind in ('r', 'p') loop
      execute format('alter table %s owner to <role>', r.t);
    end loop;
  end $$;
  ```

  Then start the server again.

**If it fails and you want the old release back.** Stop the new stack with the new release's compose files (the `down` below names the Caddy file; leave it out if you did not use Caddy), put the volume copy back, put the old tag back and rebuild the old images. After the checkout use the compose files of the old release: for alpha.2 and earlier that is the base file only, which defines Caddy itself (the Caddy file does not exist there). alpha.2 does not read `WITAN_PROXY_SUBNET` or `WITAN_PROXY_ADDRESS`; if you had changed its subnet, make the same edit in its `compose.yaml` again after the checkout. Without the rebuild Compose reuses the images it built for the new release (`<project>-witan`, `<project>-kek-init`), and every later command runs the new release on the restored copy, which then migrates it forward again.

First look the volume up, in the shell where you set your project name:

```sh
DB_VOLUME=$(docker volume ls -q --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME:?set it first, see Your project name}" --filter label=com.docker.compose.volume=witan-db)
echo "$DB_VOLUME"
```

It must print exactly one name. If it prints nothing, or more than one, stop and fix the project name: the next block removes that volume. The block has its guard in it and every line runs only if the line before it succeeded, so a failed lookup, a `down` that failed or a volume that is still in use (a one-off container may still mount it) stops it before anything is removed or unpacked. Do not run a later line by hand after a failure; fix the cause and start the block again. The copy `witan-db.tgz` is not touched by a failure.

```sh
[ -n "$DB_VOLUME" ] && [ "$(printf '%s\n' "$DB_VOLUME" | wc -l)" -eq 1 ] &&
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.caddy.yaml --profile '*' down &&
docker volume rm "$DB_VOLUME" &&
docker volume create --label com.docker.compose.project="$COMPOSE_PROJECT_NAME" --label com.docker.compose.volume=witan-db "$DB_VOLUME" &&
docker run --rm -v "$DB_VOLUME":/data -v "$PWD":/backup alpine tar xzf /backup/witan-db.tgz -C /data
```

When that block has ended without an error, put the old tag back and rebuild:

```sh
git checkout v0.1.0-alpha.M
docker compose -f deploy/compose/compose.yaml build
```

Then follow "After a restore (R16)", with the old release's images and the key file of the copy put back if it changed. The restore command starts the database itself, so do not add `--no-deps`; run it with the server stopped, and only then start the server, in both cases with the compose files of the old release (for alpha.2 and earlier the base file only, which defines Caddy itself):

```sh
docker compose -f deploy/compose/compose.yaml run --rm witan witan restore --backup-time <the time of the copy, RFC 3339>
```

If the old release already keeps an erasure log, it also asks for it: add `--erasure-log /erasure-log/witan-erasure-log.jsonl`, and what else it names (see "The erasure log").

If you do not need the data, the simpler way back is a new deployment: `down -v`, then the quickstart of the new alpha. `down -v` leaves the folders `deploy/compose/erasure-log` and `deploy/compose/backups`; delete them when nobody needs that brain any more.
