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

## The sealed directory and the upgrade from slice 2b (REQ-CRYPT-111 to 129, REQ-SEC-081)

From slice 2c on, account names, password hashes and group names are no longer stored as plain text. Each account's name and password hash live in its sealed record; a name is found through a keyed lookup entry in the keyring; a group name is sealed with the organisation key. A database dump, a volume snapshot or a backup of the item store alone therefore holds none of them. A new install starts this way. A deployment that ran slice 2b is upgraded once, by the server itself, on its first start of this release.

**What the upgrade does.** Before the server listens it checks that no two account names are the same once case and letter forms are ignored (`Erin` and `ERIN`, a decomposed and a composed `é`) and that every account record opens. It then seals each account's name and password hash and each group name, drops the plain text columns, rewrites the storage that held them (`VACUUM FULL` of `users`, `groups` and the statistics catalogs, then a checkpoint), appends one `deployment.upgrade` audit record and writes the sealed directory marker. The server does not serve a single request until all of that has ended. People sign in afterwards with the same names and passwords. Nothing asks them to change a password.

**What you need.** The owner database credentials the server already uses for its migrations, and the key file. The owner role must be the database owner or a superuser, and a member of `pg_checkpoint`. A role without these is refused before anything is written, and the message names the missing right. Plan for a start that takes longer than usual: the time grows with the number of accounts and with the size of `users` and `groups`.

**If it stops.** A crash, a stop or a refused start leaves the upgrade resumable. Start the server again: it continues where it was and writes one `deployment.upgrade` record in all. Two servers started together make one set of records; the second one refuses with a message that says another start is upgrading, and a container restart policy starts it again after the first has finished.

**A refusal and what to do about it.** The messages name person handles, never a name.
- *Two accounts share one name form.* The message names both handles. Rename one with one owner SQL statement keyed by the person handle, for example `update users set username = 'erin-2' where person_id = (select id from persons where person_handle = '<handle>')`, and start again. Nothing was changed. The earlier release is not the way back on a database that this release has already migrated, so do not start it to rename.
- *A record does not open.* The message names the handle and says restore. A record that was altered, whose key is missing or that was swapped for another cannot be sealed over. Restore from a backup that holds both stores (`witan restore`) and start again.
- *The key file or the key encryption key is missing.* The upgrade cannot open any record without it. Put the key file back and start again.
- *The marker is present and the plain text columns are back.* The sealed directory is authoritative: the server ignores the columns, raises one integrity alert and serves.

**A 2b record row deleted before the upgrade.** An account whose record row was deleted with database access before the upgrade becomes an account with no second factors and an empty record. The 2b release could not tell a deleted row from an account that never bound a factor (the deletion limit R16), and the upgrade cannot either. It is carried across and is undetectable.

**Copies made before the upgrade (REQ-CRYPT-129 item 11).** Every item store dump, volume snapshot and backup made before the upgrade still holds the plain text names and the password hashes, and the upgrade cannot reach them. Destroy them, or keep them as secret as the key file. If such a copy may have left your control, ask the holders to change their passwords (the page is `/account/password`, REQ-SEC-081). The physical rewrite removes the old values from the live files and from the planner statistics of the database; it cannot reach database server logs written earlier, WAL archives, replicas, or storage that keeps freed blocks. Those are outside what a server can do and belong to your own retention rules.

**Restoring after the upgrade.** `witan restore` refuses an item store that still holds a plain text account name, password hash or group name (a backup from before the upgrade), before it writes anything. For a restore of a sealed store it sets every account's generation floor to its restored record and recomputes the lookup entries from the records, so an account is not locked out by a floor from a later time or let in by an older copy. A record that does not open keeps its floor and its entry and stays fail closed, and the restore names its handle. Two restored records with one name keep the entry the keyring held and raise an alert. `witan reenable` needs the key file now, because it finds an account through its sealed record.

**Equal work, and what it does not hide.** A sign-in for a name that does not exist does the same reads and the same hash work as one for a name that does. The remaining difference is the time of a database read that the server cannot make equal; the throttles, the generic answer and the alerts are the controls, and this limit is stated, not removed.

**A lookup entry made by a creation that did not finish** (a crash between the keyring write and the item store commit) blocks its name for 900 seconds, a fixed grace. After that a sweep removes an entry that has no record, and the name can be used again. The grace is not a setting.

**Group names of erased people.** A group whose name names a person keeps that name when the person is erased (REQ-SEC-045). Name groups by what they do, not by who is in them.

## Replicated PostgreSQL

The server's commit bound assumes that a commit is visible within the grace of the wraps it writes. With synchronous standbys, a stalled replica can delay visibility past that grace. Point the server at the primary, and use replicas for backups and reads of your own only.
