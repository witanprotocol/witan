<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->
# Security policy

## Status: alpha, for evaluation only

Witan is in alpha (`v0.1.0-alpha.4`). It is for evaluation. Do not put real data, real people's accounts or anything you cannot lose into it. The default compose file listens on this machine only: the server binds to `127.0.0.1` and starts no proxy. Opening it to other machines (the second compose file `compose.caddy.yaml` with the `WITAN_BIND` setting) or using the `tunnel` profile, which gives the server a public HTTPS name, is your choice, and then anyone who can reach it can try it. Do not do either with data you care about. Alpha builds have had no independent security audit.

## Report a vulnerability privately

Please do not open a public issue, pull request or discussion for a security problem.

Use GitHub private vulnerability reporting for this repository: open the **Security** tab and choose **Report a vulnerability**. That is the only reporting channel. No email address is listed.

If the button is missing, private reporting is not switched on yet. Open a public issue that says only that you want to report a security problem, with no details, and a maintainer will open a private channel.

What to include:

- What you found and where: the component, the file or endpoint, and the version or image tag.
- Steps to reproduce, or a short proof of concept. A failing request or a short script is best.
- What an attacker gains: for example reading another person's items, acting as another principal, or bypassing the audit log.
- Your configuration if it matters (compose file changes, embedder setting).
- Whether you want to be credited, and under what name.

Please test only against your own instance. Do not access, change or keep data that is not yours.

## What to expect

- We acknowledge a report within a few working days. This is a small project, so we give no guaranteed response time.
- We tell you whether we accept it as a vulnerability, and we keep you informed while we fix it.
- We agree a disclosure date with you. We publish a GitHub security advisory with the fix and credit you, if you want that.
- There is no bug bounty. We cannot pay for reports.

## Supported versions

Only the newest alpha release is supported. There are no backports: a fix goes into the next alpha.

Upgrading from one alpha to the next is not supported. Nothing promises that data, keys or configuration of one alpha open in the next. After an upgrade you may need to recreate the deployment and its data. Keep the key file and a backup if you care about a test instance, but do not rely on either carrying over.

## Known limitations

A restore (`witan load`, or the stores put back by hand and then `witan restore`) returns the brain to the state of the backup, so it brings back access that was removed after the backup: group memberships, steward and admin roles, agent grants and blocks, disabled accounts, revoked sessions, rejected proposals, removed second factors, revoked token signing keys and changed passwords. Notes deleted after the backup stay unreadable only when the operator gives the restore the newest copy of the erasure log, or keeps the live keyring. Shared notes that were built on such a deleted note are not hidden again: they can be read and found again, and a steward has to delete them. `witan restore` does not replace the token signing keys (REQ-CRYPT-115); it prints what it did not do. See "After a restore" in `docs/operators.md`.

## Scope

In scope: the reference server, the schemas and specification, the conformance suite, and the container image and compose files we publish. This includes the shipped defaults: findings against the default compose file, against a deployment opened with `WITAN_BIND`, and against the `tunnel` profile are all in scope.

Findings that need database read or write access, a database dump, a backup or a copy of the database volume, but not the key file, are in scope wherever the specification claims a control against them (adversaries CA1 to CA4 in `spec/security/crypto/key-management.md` section 1.1): sealed data, including account names, password hashes, second factors and group names, read without the key file (REQ-CRYPT-024, REQ-CRYPT-111, REQ-CRYPT-129); a sealed value that still opens after it was moved or changed (REQ-CRYPT-022, REQ-CRYPT-122); an earlier copy of a person record that opens below its generation floor (REQ-CRYPT-128); and a change to the audit log that verification does not report (REQ-AUD-030, REQ-AUD-032, REQ-AUD-040). In the shipped compose file one database owner holds both the item store and the keyring, so a party with those credentials is the writer of both stores in residual risks R16 and R17, and what those two state is not a vulnerability.

Findings about what the server writes are in scope even when reading it needs access to the host or the container: for example item content, query text, tokens or names in logs (REQ-CRYPT-070), even with the key file where the specification says so.

Out of scope: findings that need access to the host, the server container or the key file, which the operator already holds (a way to gain that access from the network is in scope); what the specification states it does not protect against, in the residual risks of `spec/security/threat-model.md` section 7 and in `spec/security/crypto/key-management.md` section 1.3, for example plaintext of live items in the search projection, and access data changed directly in the database (grants, memberships, roles, account status, or whether a version is published or withheld); deletion and erasure (REQ-ERA-010, REQ-CRYPT-053, REQ-CRYPT-054, REQ-CRYPT-061), which are not built in this release: no delete or erasure path exists in the web page or the command line, and reports about it are out of scope until it ships; and a problem in a third-party dependency that is not reachable through Witan (report it to that project).
