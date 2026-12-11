<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->
# Security policy

## Status: alpha, for local evaluation only

Witan is in alpha (`v0.1.0-alpha.1`). Run it on your own machine, on localhost, to evaluate it. Do not put real data, real people's accounts or anything you cannot lose into it, and do not expose it to the internet. Alpha builds have had no independent security audit.

## Report a vulnerability privately

Please do not open a public issue, pull request or discussion for a security problem.

Use GitHub private vulnerability reporting for this repository: open the **Security** tab and choose **Report a vulnerability**. That is the only reporting channel. No email address is listed.

If the button is missing, private reporting is not switched on yet. Open a public issue that says only that you want to report a security problem, with no details, and a maintainer will open a private channel.

What to include:

- What you found and where: the component, the file or endpoint, and the version or image tag.
- Steps to reproduce, or a short proof of concept. A failing request or a short script is best.
- What an attacker gains: for example reading another person's items, acting as another principal, or bypassing the audit log.
- Your configuration if it matters (compose file changes, identity provider, embedder setting).
- Whether you want to be credited, and under what name.

Please test only against your own instance. Do not access, change or keep data that is not yours.

## What to expect

- We acknowledge a report within a few working days. This is a small volunteer project, so we give no guaranteed response time.
- We tell you whether we accept it as a vulnerability, and we keep you informed while we fix it.
- We agree a disclosure date with you. We publish a GitHub security advisory with the fix and credit you, if you want that.
- There is no bug bounty. We cannot pay for reports.

## Supported versions

Only the newest alpha release is supported. There are no backports: a fix goes into the next alpha.

Upgrading from one alpha to the next is not supported. Nothing promises that data, keys or configuration of one alpha open in the next. After an upgrade you may need to recreate the deployment and its data. Keep the key file and a backup if you care about a test instance, but do not rely on either carrying over.

## Scope

In scope: the reference server, the schemas and specification, the conformance suite, and the container image and compose files we publish.

Out of scope: a deployment you changed to be reachable from the internet, a problem in a third-party dependency that is not reachable through Witan (report it to that project), and findings that need access to the host, the key file or the database credentials, which an operator already holds.
