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

In this release disabled password sign-in is re-enabled on the host only, by the operator command, which only clears the disable: `witan reenable --user <name>`. The name is matched as the sign-in form matches it: upper and lower case and spaces before or after the name do not matter; accents do. Every re-enable is recorded in the audit log. Re-enabling by another admin or by the holder is planned for a later slice.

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

From slice 2c on, account names, password hashes and group names are no longer stored as plain text. Each account's name and password hash live in its sealed record; a name is found through a keyed lookup entry in the keyring; a group name is sealed with the organisation key. A database dump, a volume snapshot or a backup of the item store alone therefore holds none of them. This is true for a new install from its first day. On a deployment upgraded from slice 2b it is true from the upgrade on: copies made before the upgrade, and a volume snapshot taken soon after it, can still hold them (see "Before you upgrade" below). A deployment that ran slice 2b is upgraded once, by the server itself, on its first start of this release. You do not run a command.

**Upgrading from slice 2b: what to do, in order.**
1. Stop the server: `docker compose stop witan`.
2. Back up the database volume (`witan-db`) and the key file. This backup still holds account names and password hashes in plain text, so keep it as secret as the key file. It is your only way back if the upgrade fails: the earlier release cannot open a database that this release has already migrated.
3. Start the new release: `docker compose up -d`. The first start takes longer and the server answers nothing until it is done, not even the health check. Watch `docker compose logs -f witan` for the line `the account directory upgrade is finished`.
4. Check that you and one other person can sign in.
5. Destroy every copy made before the upgrade: the backup of step 2 once you no longer need it, and every older `pg_dump` file, volume backup, disk or VM snapshot and host backup that includes the `witan-db` volume. If one of them may have left your control, ask people to change their passwords (see below).

**Before you upgrade: old copies still hold names and password hashes in plain text (REQ-CRYPT-129 item 11).** The upgrade seals the live database. It cannot change copies made earlier: database dumps, volume snapshots, backups of the item store, and the write-ahead log (WAL) segments that PostgreSQL keeps or archives. Those still hold account names, group names and password hashes as they were. The WAL segments that are still on the live volume are not wiped either: PostgreSQL recycles and overwrites them over time, so a volume snapshot taken soon after the upgrade can still hold the old values. Do one of these with each copy: destroy it, or keep it as secret as the key file. The physical rewrite removes the old values from the live data files and from the planner statistics; it cannot reach database server logs written earlier, WAL archives, replicas, or storage that keeps freed blocks. Those belong to your own retention rules.

**Old copies can also hold words of items.** That is a separate change of v0.1, for every deployment that ran an earlier release: see "Planner statistics of the search index" below.

*Who to ask to change their password.* Ask people to change their password (they use `/account/password`, REQ-SEC-081) if any such copy has been, or may have been, outside your control, for example stored with a provider you do not control, sent to a contractor, or kept on a laptop that was lost. If every old copy stayed under your control, nobody has to change a password because of the upgrade. The upgrade never asks anyone to. Not everyone can do it yet. A person can change their password only in a session that they started with a second factor, and only when their second factor is not inside its 24-hour wait after being added or recovered. A person with no second factor cannot change their password at all: they must first add one (signed in with their password, on `/account/factors`) and wait 24 hours. A factor bound under the earlier release carries no such wait: slice 2b recorded no binding time, so after the upgrade that factor can authorise a password change at once.

**What the upgrade does.** On the first start the server seals every account name, password hash and group name, then starts as usual. In detail: before the server listens it checks that no two account names are the same once case and letter forms are ignored (`Erin` and `ERIN`, a decomposed and a composed `é`) and that every account record opens. It then seals each account's name and password hash and each group name, drops the plain text columns, rewrites the storage that held them (`VACUUM FULL` of `users`, `groups` and the statistics catalogs, then a checkpoint; it first waits for whatever can still see the old rows, see "What holds the rewrite" below), appends one `deployment.upgrade` audit record and writes the sealed directory marker. The server does not serve a single request until all of that has ended. People sign in afterwards with the same names and passwords. Nothing asks them to change a password. The server logs one line when the upgrade starts (with the number of accounts, no names) and one when it ends.

**What you need.** The owner database credentials the server already uses for its migrations, and the key file. The owner role must be a superuser, or the database owner (or, on PostgreSQL 17 and later, hold the MAINTAIN privilege on `pg_statistic` and `pg_statistic_ext_data`), and have the privileges of `pg_checkpoint` (a grant with INHERIT, the default; a grant `WITH INHERIT FALSE` makes the role a member that still cannot run a checkpoint). The shipped compose file already has these rights: the database role `witan` is its superuser. A role without them is refused before anything is written, and the message names the missing right. The time of the first start grows with the number of accounts and with the size of the `users` and `groups` tables. If you use `docker compose up --wait` or a health check with a short timeout, it may report a failure although the upgrade is still running; the shipped healthcheck allows five minutes before failures count. If the start is stopped or fails, start it again; it continues where it stopped.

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

**What earlier releases wrote.** Every release before v0.1 let PostgreSQL keep planner statistics on the search index. Each time `ANALYZE` ran (autovacuum runs it by itself), the most common words of item text, private items included, and sampled embedding values were written to the `pg_statistic` catalog, and so to the write-ahead log (WAL) and to every physical backup, although the search index itself is kept out of them. From v0.1 (database migration 0061) the search index has no statistics of item text or embeddings.

**What the first start of v0.1 does.** The migration turns those statistics off and removes the collected ones at once, in one transaction. The removed rows stay in the catalog's files until the catalog is rewritten, so the server then rewrites it (`VACUUM FULL` of `pg_statistic` and `pg_statistic_ext_data`), checks that the old rows really left the files, switches to a new WAL segment when the owner role may, and forces a checkpoint. It does not serve a single request until it has proved that; a start that stops or is refused before then does the rewrite again on the next start. The server logs one line when the rewrite starts and one when it ends. A new install, or a deployment whose search index is empty and has never been analysed, has nothing to remove and skips the rewrite, so it needs none of the rights below.

**The rights it needs.** The same as the directory upgrade (see "What you need" above): a superuser, or the database owner (or, on PostgreSQL 17 and later, the MAINTAIN privilege on `pg_statistic` and `pg_statistic_ext_data`), with the privileges of `pg_checkpoint` (a grant with INHERIT, the default). The shipped compose file has them. Without them the server refuses to start and the message names the missing right. The statistics are already off and the collected ones removed from the live catalog by then; grant the right and start again, and the server finishes the rewrite.

**What holds the rewrite, and how to release it.** A rewrite copies every row version that some transaction may still see, so the server first waits, up to 60 seconds, until nothing can still see the removed rows. These can: a long transaction in the same database, for example a `pg_dump` that was running during the upgrade; a replication slot, for example one used for change data capture; a prepared transaction; and a standby with `hot_standby_feedback` on. If one still holds after the wait, the server refuses to start and names it (a session by its process ID and application name, a slot or a prepared transaction by its name). End that transaction, advance or drop that slot, commit or roll back that prepared transaction, or turn off `hot_standby_feedback` on that standby until the server has started, then start again. The server never names a query or its text.

**Backups taken soon after, standbys and whole WAL files.** After the rewrite the server switches to a new WAL segment and forces a checkpoint, so a backup taken from the primary afterwards starts past the old rows. Two cases need care:
- A backup taken on a standby is clean only after that standby has replayed a checkpoint in a later WAL segment than the upgrade's. Take the first backup after the upgrade from the primary, or wait until the standby has replayed the next checkpoint.
- Where the owner role may not switch the WAL (often so on a managed PostgreSQL service; the server then logs a line that says so), an administrator can run `select pg_switch_wal(); checkpoint;` once after the first start.
Volume snapshots and copies of whole WAL files (`pg_basebackup -X fetch`) taken soon after the upgrade can still hold old rows in WAL files that PostgreSQL has not overwritten yet, as for the directory upgrade above. WAL archives that span the upgrade hold them.

**PostgreSQL upgrades and restores.** Start this release once before you upgrade PostgreSQL to a new major version, or run `pg_upgrade --no-statistics`; `pg_upgrade` otherwise carries the old statistics across. A `pg_upgrade` that fails can leave a dump with statistics in its output folder: delete it. Restoring a dump made with statistics before v0.1 writes the old rows back. The next start removes them again, but they reach the WAL in between, so restore such a dump with `pg_restore --no-statistics`. Dumps made after the upgrade hold no statistics of item text or embeddings, also when made with `--statistics`.

**Old copies.** Copies made before the first start of v0.1 still hold the old statistics: `pg_basebackup` and other physical backups, volume, disk and VM snapshots, WAL archives, replicas, and database dumps made with statistics. Treat each one as the copies of the directory upgrade above: destroy it, or keep it as secret as the key file.

**Supported PostgreSQL versions.** The server is tested on PostgreSQL 17 and 18, with pgvector.

## Replicated PostgreSQL

The server's commit bound assumes that a commit is visible within the grace of the wraps it writes. With synchronous standbys, a stalled replica can delay visibility past that grace. Point the server at the primary, and use replicas for backups and reads of your own only.
