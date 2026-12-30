# Licensing

This page says which license covers which part of the repository, where the open-source part ends, which dependency licenses we accept, and how contributions are checked. It is a summary for humans. The license texts themselves are in `LICENSE` and `LICENSE-CC-BY-4.0`; if this page and a license text disagree, the license text wins.

## The two licenses

| License | SPDX ID | File | Covers |
|---|---|---|---|
| Apache License 2.0 | `Apache-2.0` | `LICENSE` | The specification (prose, code samples, examples and conformance cases), schemas, code, SDKs, the reference server, the conformance suite, build and configuration files |
| Creative Commons Attribution 4.0 International | `CC-BY-4.0` | `LICENSE-CC-BY-4.0` | Other documentation: `README.md`, `CONTRIBUTING.md`, `docs/` and brand copy |

The specification is Apache-2.0 as a whole, prose included, in the same way as the Model Context Protocol specification. One license for the spec means implementers can copy requirement text, examples and test cases into software without tracking a second set of terms, and they get the Apache-2.0 patent grant (section 3) for the spec too.

Copyright notices read `Copyright 2026 The Witan Authors`. "The Witan Authors" means the people and organisations who contributed to this repository, as recorded in its git history. Each contributor keeps the copyright in their own contribution.

## Path map

| Path | License | Notes |
|---|---|---|
| `spec/**` | Apache-2.0 | The whole specification, including prose, code samples, JSON examples, `spec/README.md` and the conformance case files. |
| `schemas/**` | Apache-2.0 | JSON schemas, `schemas/examples/`, and `schemas/README.md`. |
| `conformance/**` (future) | Apache-2.0 | The conformance suite. The conformance case files move here from `spec/security/` later. |
| Source code, SDKs and the reference server (future, for example `packages/**`, `server/**`) | Apache-2.0 | |
| `docs/**` | CC-BY-4.0 | Project documentation and brand copy, including this page. |
| `README.md`, `CONTRIBUTING.md` and other Markdown at the repository root | CC-BY-4.0 | Documentation. `CLAUDE.md` is the exception (see below). |
| `NOTICE` | Apache-2.0 | Notice file read under Apache-2.0 section 4(d). |
| `CLAUDE.md`, `.claude/**`, `.github/**`, build and configuration files | Apache-2.0 | Tooling and configuration. |
| `LICENSE`, `LICENSE-CC-BY-4.0` | Their own terms | The license texts are not relicensed by this repository. |

A new file takes the license of the path it is added to. A file that should be different needs an SPDX header (see below) and a line in this table.

## Paths that need care

1. **Conformance case files.** `spec/security/conformance-cases.md` and `spec/security/crypto/conformance-cases.md` are Apache-2.0 like the rest of `spec/`, so test code can be derived from them freely. They move under `conformance/` when the suite is built; the license does not change when they move.
2. **Code samples and JSON examples.** Samples inside the spec and the copies under `schemas/examples/` are all Apache-2.0. Implementers may copy from either.
3. **Spec text copied into documentation.** A passage of the spec quoted in `docs/` or the README keeps its Apache-2.0 license. Say where it comes from. Do not move documentation text into `spec/` unless its author contributed it, because that changes its license from CC-BY-4.0 to Apache-2.0.
4. **Text quoted from other standards.** The spec quotes the BCP 14 (RFC 2119, RFC 8174) keyword boilerplate and refers to MCP, W3C PROV and other standards. Quoted text stays under its own terms. Do not copy larger passages from other specifications without checking their license.

## How to attribute

**The specification (Apache-2.0).** When you redistribute the spec or a modified copy, include a copy of `LICENSE`, keep the copyright notices, mark files you changed, and include `NOTICE` (Apache-2.0 section 4). A suggested credit line:

> Based on the Witan Protocol Specification, Copyright 2026 The Witan Authors, licensed under the Apache License 2.0.

**Other documentation (CC-BY-4.0).** When you share or adapt it, attribute it like this:

> From the Witan project documentation, by The Witan Authors, licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Source: this repository.

Say whether you changed it. CC-BY-4.0 does not license patents or trademarks (section 2(b)(2)).

## Open-core boundary

Witan is open source first. Some later products are not:

- **Open (this repository, Apache-2.0 and CC-BY-4.0):** the specification, schemas, conformance suite, SDKs, the self-hostable reference server and the documentation.
- **Proprietary (never in this repository):** enterprise extras and the hosted service.

Rules that keep the boundary clean:

1. Proprietary code lives in separate repositories. It is never committed here, not even behind a flag.
2. Proprietary code may depend on the open packages. The open packages never depend on proprietary code, services or license keys.
3. The open reference server implements the whole specification and must pass the full conformance suite on its own. Nothing required by the spec is held back for a paid product.
4. Extension points (pluggable storage, indexing and authorisation engines) are the seam. Proprietary extras plug in through the same public interfaces anyone else can use.
5. When proprietary products ship Apache-2.0 code from this repository, they keep its license and `NOTICE`, as Apache-2.0 section 4 requires.
6. **Never relicense.** What is released here under Apache-2.0 or CC-BY-4.0 stays available under those licenses. Contributions come in under the DCO with no license agreement that would allow a later change of license, so this promise does not rest on goodwill alone.

## Trademarks

The licenses do not grant rights to the Witan name or logos (Apache-2.0 section 6, CC-BY-4.0 section 2(b)(2)). A trademark policy will follow.

## Dependency licenses

This applies to every dependency that ends up in a published package, container image or the reference server, including transitive ones. The reference server is Apache-2.0 and is also embedded in proprietary products, so a dependency must not impose copyleft or use restrictions on either.

**Allowed without review:**
`Apache-2.0`, `MIT`, `MIT-0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Zlib`, `BlueOak-1.0.0`, `CC0-1.0`, `Python-2.0`.
`CC-BY-4.0` and `CC-BY-3.0` only for data, fonts or documentation, never for code.

**Review before adding (ask a maintainer, record the outcome in the pull request):**
`MPL-2.0` (allowed if used unmodified as a separate package; changes to its files stay MPL-2.0), `EPL-2.0`, `LGPL-2.1`, `LGPL-3.0`, `Unlicense`, `WTFPL`, `Artistic-2.0`, `CC-BY-SA-4.0` (documentation only), any dual license, any license not on these lists, and any package with no license or marked `UNLICENSED`.

**Not allowed:**
`GPL-2.0`, `GPL-3.0`, `AGPL-3.0`, `SSPL-1.0`, `BUSL-1.1`, `Elastic-2.0`, `EUPL-1.2`, `OSL-3.0`, `CPAL-1.0`, the Commons Clause, the JSON License, `CC-BY-NC-*`, `CC-BY-ND-*`, PolyForm licenses, and any license that limits field of use, commercial use or who may use the software.

Development-only tools that are never shipped (linters, test runners) may use any open-source license, but not one from the "Not allowed" list if it would end up in a build output.

**Container images:** base images contain operating system packages under GPL and other licenses. That is normal, but published images must use a well-known base image (for example a distroless or Debian slim image) and record its name and digest, so the source of those packages can be found.

**Checks the builders can run:**

- In pull requests: GitHub's dependency review action (`actions/dependency-review-action`) with `allow-licenses` set to the allowed list above, failing the check on anything else.
- Locally: `npx license-checker-rseidelsohn --production --onlyAllow "Apache-2.0;MIT;MIT-0;BSD-2-Clause;BSD-3-Clause;ISC;0BSD;Zlib;BlueOak-1.0.0;CC0-1.0;Python-2.0"` from the package root (pin the tool version in the script).
- For each release: an SPDX software bill of materials from `npm sbom --sbom-format spdx`, attached to the release.

## Contribution check (DCO)

Outside contributors sign off every commit (see `CONTRIBUTING.md`). The repository is public. The DCO app is installed at the first outside contribution; until then nothing checks pull requests automatically. Maintainer and agent work is certified by the owner's `Signed-off-by` line on the squash commit, before and after the app is installed. The planned enforcement:

- **The DCO GitHub app** (`github.com/apps/dco`), made a required status check on `main`. It checks every commit in a pull request and skips merge commits and bot accounts. Settings in `.github/dco.yml`:

  ```yaml
  require:
    members: false
  allowRemediationCommits:
    individual: true
    thirdParty: false
  ```

  `members: false` means the app skips only commits that an organization member authored and signed (shown as Verified on GitHub). An unsigned commit by a member still fails the check ("Commit by organization member is not verified"). Outside contributors are checked on every commit. Maintainer and agent work is certified on the squash commit. Individual remediation lets an author fix a missing sign-off with a follow-up commit. Third-party remediation stays off, because nobody may sign off for someone else.
- **Bots** (for example Dependabot) are skipped by the app. Their pull requests still need a maintainer's review.
- **Open choice at install (decision #307).** Agent commits are unsigned today, so with the app as a required check an agent pull request would fail. At install the owner chooses between signing agent commits (a signing key registered on GitHub) and an own CI job that skips the owner's and agents' commits and checks the squash commit after merge. Open one agent pull request first to see what the app does. Not settled.
- **Fallback** if the repository moves to a host or foundation without the app: a CI job that fails when any commit between the base and head of a pull request lacks a `Signed-off-by` line matching its author.

**Check after merge.** The DCO app looks only at pull request commits, so it never sees the squash commit on `main`. The `signoff` workflow (`.github/workflows/signoff.yml`, running `scripts/check-signoff.mjs`) checks the newest commit on each push to `main`. It fails when the commit has no `Signed-off-by` trailer, or when no `Signed-off-by` line matches its author by name or email address (the DCO app needs both): the owner's line for maintainer and agent work, the contributor's own line for outside work. A commit authored by a bot needs only the trailer. A skip instruction in the message (such as `[skip ci]`) stops this workflow too, so look for one before merging.

For outside work, the squash message carries the `Signed-off-by` lines of the pull request's commits. They must be in the pull request description, which becomes the message, each on a line of its own, with nothing before it. A maintainer may copy them there unchanged, all of them if there are several authors, and never writes a line the contributor did not write. If the commits carry no sign-off, do not merge; ask the contributor to sign off (see `CONTRIBUTING.md`).

`main` is not rewritten. A failed run stays red, and a later signed-off commit that names the failed commit repairs the record:

- The contributor signed off on the pull request commits and the line was lost in the squash: a maintainer records this, with the pull request number and the commit SHA, and adds no line in the contributor's name.
- The contributor did not sign off: only they can repair it, with their own signed-off commit saying `I, <name> <email>, hereby add my Signed-off-by to this commit: <full sha>`. If they cannot or will not, the work is reverted.
- A maintainer's own line is missing: the maintainer adds the same statement for themselves.

The check reads only the newest commit and its author, so it does not see co-authors, or outside work committed under a maintainer's name.

Commits made before the check is switched on are not rechecked.

## SPDX headers and REUSE

We follow the REUSE specification (https://reuse.software/spec-3.3/) so that every file states its license in a machine-readable way.

- **Source code:** each file starts with
  ```
  // SPDX-FileCopyrightText: 2026 The Witan Authors
  // SPDX-License-Identifier: Apache-2.0
  ```
  Add the header when the file is created. Do not add a full license boilerplate block.
- **JSON schemas and examples:** JSON has no comments, so these are covered by a `REUSE.toml` file at the repository root instead of headers. Do not add license fields inside schemas.
- **Specification and documentation Markdown:** covered by `REUSE.toml`. No per-file headers are needed, because every file under `spec/` and `docs/` follows its directory default.
- **License files:** REUSE expects copies in `LICENSES/Apache-2.0.txt` and `LICENSES/CC-BY-4.0.txt`. The root `LICENSE` stays for GitHub's license detection.

Proposed `REUSE.toml` (the last matching entry wins):

```toml
version = 1

[[annotations]]
path = "**"
SPDX-FileCopyrightText = "2026 The Witan Authors"
SPDX-License-Identifier = "Apache-2.0"

[[annotations]]
path = ["docs/**", "*.md"]
SPDX-FileCopyrightText = "2026 The Witan Authors"
SPDX-License-Identifier = "CC-BY-4.0"

[[annotations]]
path = "CLAUDE.md"
SPDX-FileCopyrightText = "2026 The Witan Authors"
SPDX-License-Identifier = "Apache-2.0"
```

`spec/**` and `schemas/**` fall under the first entry. `reuse lint` in CI then reports any file without licensing information.
