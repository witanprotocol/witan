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

Findings that need database read or write access are in scope wherever the specification claims a control against a database reader or writer: the sealed records and their bindings (REQ-CRYPT-022, REQ-CRYPT-128), the sealed account directory, and the audit chain. A leaked dump, a backup or SQL access that breaks one of those claims is a vulnerability.

Out of scope: findings that need access to the host, the server container or the key file, which the operator already holds, and the residual risks the threat model lists (`spec/security/threat-model.md`), where the specification claims nothing; and a problem in a third-party dependency that is not reachable through Witan (report it to that project).
