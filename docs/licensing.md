# Licensing

This page says which license covers which part of the repository, where the open-source part ends, which dependency licenses we accept, and how contributions are checked. It is a summary for humans. The license texts themselves are in `LICENSE` and `LICENSE-CC-BY-4.0`; if this page and a license text disagree, the license text wins.

## The two licenses

| License | SPDX ID | File | Covers |
|---|---|---|---|
| Apache License 2.0 | `Apache-2.0` | `LICENSE` | Code, schemas, examples, conformance test material, build and configuration files |
| Creative Commons Attribution 4.0 International | `CC-BY-4.0` | `LICENSE-CC-BY-4.0` | Specification prose and documentation |

Copyright notices read `Copyright 2026 The Witan Authors`. "The Witan Authors" means the people and organisations who contributed to this repository, as recorded in its git history. Each contributor keeps the copyright in their own contribution.

## Path map

| Path | License | Notes |
|---|---|---|
| `spec/**/*.md` | CC-BY-4.0 | Specification prose. See the exceptions below for code samples and conformance cases. |
| `spec/security/conformance-cases.md`, `spec/security/crypto/conformance-cases.md` | Apache-2.0 | Conformance cases are test material. See "Paths that need care". |
| `docs/**` | CC-BY-4.0 | Project documentation, including this page. |
| `schemas/**` | Apache-2.0 | JSON schemas, `schemas/examples/`, and `schemas/README.md`. |
| `conformance/**` (future) | Apache-2.0 | The conformance suite. |
| Source code, SDKs and the reference server (future, for example `packages/**`, `server/**`) | Apache-2.0 | |
| `README.md`, `CONTRIBUTING.md` and other Markdown at the repository root | CC-BY-4.0 | Documentation. |
| `NOTICE` | Apache-2.0 | Required notice file for Apache-2.0 (section 4(d)). |
| `CLAUDE.md`, `.claude/**`, `.github/**`, build and configuration files | Apache-2.0 | Tooling and configuration. |
| `LICENSE`, `LICENSE-CC-BY-4.0` | Their own terms | The license texts are not relicensed by this repository. |

A new file takes the license of the path it is added to. A file that should be different needs an SPDX header (see below) and a line in this table.

## Paths that need care

1. **Conformance cases written as prose.** `spec/security/conformance-cases.md` and `spec/security/crypto/conformance-cases.md` are normative text and also the source of the conformance suite. They are listed as Apache-2.0 so test code can be derived from them without mixing in CC-BY-4.0 attribution terms. Until they carry an SPDX header, readers may assume the `spec/` default (CC-BY-4.0). The cleanest long-term fix is to move them under `conformance/`.
2. **Code samples and JSON examples inside the spec.** Every example in the spec is also stored under `schemas/examples/`, which is Apache-2.0. Implementers should copy from there. We intend to also offer code samples embedded in spec prose under Apache-2.0, so they can be pasted into software; this needs a one-line statement in `spec/README.md`.
3. **Text quoted from other standards.** The spec quotes the BCP 14 (RFC 2119, RFC 8174) keyword boilerplate and refers to MCP, W3C PROV and other standards. Quoted text stays under its own terms. Do not copy larger passages from other specifications without checking their license.

## How to attribute the specification

When you share or adapt the specification under CC-BY-4.0, attribute it like this:

> Witan Protocol Specification, by The Witan Authors, licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Source: this repository.

Say whether you changed it. CC-BY-4.0 does not license patents or trademarks (section 2(b)(2)).

## Open-core boundary

Witan is open source first. Some later products are not:

- **Open (this repository, Apache-2.0 and CC-BY-4.0):** the specification, schemas, conformance suite, SDKs and the self-hostable reference server.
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

Every commit needs a `Signed-off-by` line (see `CONTRIBUTING.md`). Recommended enforcement:

- **The DCO GitHub app** (`github.com/apps/dco`), made a required status check on `main`. It checks every commit in a pull request and skips merge commits and bot accounts. Settings in `.github/dco.yml`:

  ```yaml
  require:
    members: true
  allowRemediationCommits:
    individual: true
    thirdParty: false
  ```

  `members: true` means maintainers sign off too; nobody is exempt. Individual remediation lets an author fix a missing sign-off with a follow-up commit. Third-party remediation stays off, because nobody may sign off for someone else.
- **Bots** (for example Dependabot) are skipped by the app. Their pull requests still need a maintainer's review, and a maintainer who edits a bot's branch signs off their own commits.
- **Fallback** if the repository moves to a host or foundation without the app: a CI job that fails when any commit between the base and head of a pull request lacks a `Signed-off-by` line matching its author.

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
- **Specification and documentation Markdown:** covered by `REUSE.toml`. Files that differ from their directory default (the conformance case files) also get an HTML comment header such as `<!-- SPDX-License-Identifier: Apache-2.0 -->` so the license travels with the file.
- **License files:** REUSE expects copies in `LICENSES/Apache-2.0.txt` and `LICENSES/CC-BY-4.0.txt`. The root `LICENSE` stays for GitHub's license detection.

Proposed `REUSE.toml` (the last matching entry wins):

```toml
version = 1

[[annotations]]
path = "**"
SPDX-FileCopyrightText = "2026 The Witan Authors"
SPDX-License-Identifier = "Apache-2.0"

[[annotations]]
path = ["spec/**.md", "docs/**", "*.md"]
SPDX-FileCopyrightText = "2026 The Witan Authors"
SPDX-License-Identifier = "CC-BY-4.0"

[[annotations]]
path = ["CLAUDE.md", "spec/security/conformance-cases.md", "spec/security/crypto/conformance-cases.md"]
SPDX-FileCopyrightText = "2026 The Witan Authors"
SPDX-License-Identifier = "Apache-2.0"
```

`reuse lint` in CI then reports any file without licensing information.
