# Contributing to Witan

Thank you for helping. This file covers how to contribute and the one rule every contribution must follow: a Developer Certificate of Origin (DCO) sign-off on every commit you contribute.

## How to contribute

1. For anything bigger than a typo, open an issue first so we can agree on the approach.
2. Fork the repository and create a branch.
3. Make your change. Keep each pull request to one topic.
4. Sign off every commit (see below).
5. Open a pull request against `main` and describe what changed and why.

Specification changes follow the writing rules in the spec: normative text uses RFC 2119 keywords and a stable requirement ID (for example `REQ-RET-003`). An ID is never reused.

## Licensing of contributions (inbound = outbound)

You contribute under the same license that already covers the files you change. There is no separate contributor license agreement.

- The specification under `spec/` (prose, code samples and conformance cases), JSON schemas, examples, code and conformance test material: Apache License 2.0 (`LICENSE`).
- Other documentation (`README.md`, `CONTRIBUTING.md`, `docs/`, brand copy): Creative Commons Attribution 4.0 International (`LICENSE-CC-BY-4.0`).

The exact path map is in [`docs/licensing.md`](docs/licensing.md). If you add a new file, it takes the license of the path it lives in. Do not add code or text you copied from elsewhere unless its license allows it and you say so in the pull request.

## Developer Certificate of Origin

Every commit you contribute must carry a `Signed-off-by` line. By adding it you certify the DCO 1.1, reproduced here from <https://developercertificate.org/>:

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

### How to sign off

Add `-s` when you commit:

```sh
git commit -s -m "Describe the change"
```

Git appends a line built from your `user.name` and `user.email`:

```
Signed-off-by: Jane Doe <jane.doe@example.com>
```

Set them once with `git config --global user.name "Jane Doe"` and `git config --global user.email "jane.doe@example.com"`.

### Use your real identity

The sign-off must use your real name (the name you are known by, not an anonymous handle) and an email address you can be reached at. The sign-off email should match the commit author email. We cannot accept anonymous contributions.

### Fixing a missing sign-off

If the DCO check fails on your pull request:

- Last commit only: `git commit --amend -s --no-edit`, then `git push --force-with-lease`.
- Several commits: `git rebase --signoff main`, then `git push --force-with-lease`.

Only you can sign off your own work. Nobody else may write a `Signed-off-by` line for you. Please also put your line at the end of the pull request description, because the description becomes the commit message on `main`. If you do not, a maintainer copies the line from your commits, unchanged.

The check applies to every commit from an outside contributor. Maintainer and agent work is certified by the owner's `Signed-off-by` line on the squash commit that lands it on `main`. Commits from bots such as Dependabot are skipped by the DCO app, and a person reviews them before they merge. After each merge, a second check confirms that the new commit on `main` carries the sign-off it needs (see [`docs/licensing.md`](docs/licensing.md)).

### AI-assisted contributions

You may use AI tools. You are still the contributor: you must review the change, be able to make the DCO certification for it, and add your own sign-off. A tool may add a `Co-Authored-By` trailer, but that is not a sign-off, and a tool must never add a `Signed-off-by` line on your behalf.

## Code of conduct and security

Be respectful and assume good intent. Please do not report security problems in public issues; report them privately as described in `SECURITY.md`.
