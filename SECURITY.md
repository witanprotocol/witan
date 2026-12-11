<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->
# Security policy

## Status: alpha, for evaluation only

Witan is in alpha (`v0.1.0-alpha.1`). It is for evaluation. Do not put real data, real people's accounts or anything you cannot lose into it. The shipped compose file publishes Caddy on ports 80 and 443 on every host interface, and it offers a `tunnel` profile that gives the server a public HTTPS name. So anyone on your network can reach the server, and anyone on the internet can if you use the tunnel or have a public address. Block those ports with a firewall or bind them to `127.0.0.1`, and do not use the `tunnel` profile unless you accept that exposure. Alpha builds have had no independent security audit.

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

## Scope

In scope: the reference server, the schemas and specification, the conformance suite, and the container image and compose files we publish. This includes the shipped defaults: findings against the compose file's published ports (80 and 443) and its `tunnel` profile are in scope.

Findings that need database read or write access, a database dump, a backup or a copy of the database volume, but not the key file, are in scope wherever the specification claims a control against them (adversaries CA1 to CA4 in `spec/security/crypto/key-management.md` section 1.1): sealed data, including account names, password hashes, second factors and group names, read without the key file (REQ-CRYPT-024, REQ-CRYPT-111, REQ-CRYPT-129); a sealed value that still opens after it was moved or changed (REQ-CRYPT-022, REQ-CRYPT-122); an earlier copy of a person record that opens below its generation floor (REQ-CRYPT-128); and a change to the audit log that verification does not report (REQ-AUD-030, REQ-AUD-032, REQ-AUD-040). In the shipped compose file one database owner holds both the item store and the keyring, so a party with those credentials is the writer of both stores in residual risks R16 and R17, and what those two state is not a vulnerability.

Findings about what the server writes are in scope even when reading it needs access to the host or the container: for example item content, query text, tokens or names in logs (REQ-CRYPT-070), or the data of a deleted version or an erased person that still opens from the live stores after the deletion or erasure reports complete, even with the key file (REQ-CRYPT-053, REQ-CRYPT-054).

Out of scope: findings that need access to the host, the server container or the key file, which the operator already holds (a way to gain that access from the network is in scope); what the specification states it does not protect against, in the residual risks of `spec/security/threat-model.md` section 7 and in `spec/security/crypto/key-management.md` section 1.3, for example plaintext of live items in the search projection, and access data changed directly in the database (grants, memberships, roles, account status, or whether a version is published or withheld); erased data that a keyring backup within the erasure bound still opens (REQ-CRYPT-061); the limits `docs/audit-log.md` states for `witan restore`; and a problem in a third-party dependency that is not reachable through Witan (report it to that project).

## Known limitations

`witan restore` does not yet replay the erasure log (REQ-SEC-042), so a restore can bring erased data back. This is not built in this release and is documented in `docs/audit-log.md`. A report of it is a duplicate.
