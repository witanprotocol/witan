<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->
# Third-party notices

The Witan reference server container image includes the components below in addition to the dependencies listed in `pnpm-lock.yaml`. Their licence texts are kept in `deploy/third-party/` in this repository and are copied unchanged into the image at `/opt/witan/licenses/`.

## Base image and operating system packages

- The image is built on the official Node.js image (`node:26.13.1-slim`), which is Debian. Its operating system packages keep their own licences, in `/usr/share/doc/*/copyright` inside the image, and Node.js keeps its own in `/usr/local/LICENSE`. The source of the Debian packages is available from Debian (<https://www.debian.org/distrib/packages>, <https://sources.debian.org/>); the base image's own build files are at <https://github.com/nodejs/docker-node>. Witan changes none of them.
- Two more Debian packages, `libgssapi-krb5-2` and `libldap2`, are installed with what they need; the PostgreSQL client library below uses them.

## PostgreSQL client tools (pg_dump, pg_restore, libpq)

- Used by `witan backup` and `witan load`. The two programs and the client library `libpq` are copied unchanged from the image `pgvector/pgvector` that the Dockerfile names, whose PostgreSQL packages come from the PostgreSQL project's Debian repository (<https://apt.postgresql.org>).
- Portions Copyright (c) 1996-2026, The PostgreSQL Global Development Group. Portions Copyright (c) 1994, The Regents of the University of California.
- Licence: the PostgreSQL Licence. The packages' own copyright files, which list every part, are in the image at `/opt/witan/licenses/postgresql/`.

## npm packages

- The production dependencies of the server are installed from the npm registry at the versions in `pnpm-lock.yaml`. Every package that ships a licence file keeps it next to its code in `/app/node_modules`.
- `/opt/witan/licenses/npm-licenses.txt` collects the licence and notice files of every npm package in the image. It is generated when the image is built (`deploy/gen-npm-licenses.mjs`), and the build fails for a package that has no licence text.
- Three packages ship no licence file, only a statement in their README or manifest. Their MIT texts are kept in `deploy/third-party/npm/` (copied into the image at `/opt/witan/licenses/npm/`), taken from the licence statement of each package at the version in the lock file, and included in `npm-licenses.txt`:
  - `abstract-logging` 2.0.1, MIT, by James Sumners (the package names the MIT licence and links to it; it states no year, so none is given).
  - `pg-types` 2.2.0, MIT, Copyright (c) 2014 Brian M. Carlson.
  - `pgpass` 1.0.5, MIT, Copyright (c) 2013-2016 Hannes Hörl.
- The same directory holds the MIT texts of the packages that ship none for another reason: `onnxruntime-node` and `onnxruntime-common` (the text of the section below) and the Linux binary packages of `@node-rs/argon2`.

## Rust code in @node-rs/argon2

- Passwords are hashed with Argon2id by `@node-rs/argon2` 2.2.2, whose Linux binaries (`@node-rs/argon2-linux-x64-gnu` and `-arm64-gnu`) are compiled Rust. The npm package carries only its own MIT licence (Copyright (c) 2020-present LongYinan). The crates built into the binary, with their versions, licences and licence texts, are listed in `deploy/third-party/rust/@node-rs__argon2@2.2.2.txt` (copied into the image at `/opt/witan/licenses/rust/`). They are MIT, Apache-2.0 or both, with ISC (`libloading`) and the Unlicense (`memchr`, alternative to MIT). The Argon2 algorithm port (`argon2-rust`) is MIT and records in its NOTICE that the reference implementation is offered under CC0 1.0 or Apache-2.0.
- The list was made from the upstream `Cargo.lock` at the package's tag with `cargo tree` for both Linux targets. A new version of the package needs the list made again; the image build fails until a file for that version exists.

## Embedding model: all-MiniLM-L6-v2

- Used by the local embedder (`WITAN_EMBEDDER=local`, the default) to turn text into vectors for search.
- Created by the sentence-transformers authors. Model repository: <https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2>, taken at revision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`. The model card at that revision declares the licence `apache-2.0`.
- Files used: `onnx/model.onnx` (SHA-256 `6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452`) and `tokenizer.json` (SHA-256 `be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037`). They are fetched at image build, checked against these digests, and never changed by Witan.
- Licence: Apache License, Version 2.0. The full text is in `deploy/third-party/tokenizers/LICENSE` (the same standard text, unchanged). The model repository at that revision has no separate LICENSE or NOTICE file.

## ONNX Runtime (onnxruntime-node 1.31.1, onnxruntime-common 1.31.1)

- Runs the embedding model on the CPU. The image holds the `onnxruntime-node` package and its dependency `onnxruntime-common`, both at 1.31.1. The Linux build contains a telemetry client that Witan switches off and checks every release for; see `docs/embedding.md`.
- Copyright (c) Microsoft Corporation. Source: <https://github.com/microsoft/onnxruntime>, tag `v1.31.1`.
- Licence: MIT. Microsoft's notices for the material it includes from third parties are in `deploy/third-party/onnxruntime/ThirdPartyNotices.txt` (unchanged, identical to the copy inside the official onnxruntime 1.31.1 release; it contains a character the Witan writing rules would not use, kept as published).
- The binary includes the Eigen library, which is licensed under the Mozilla Public License 2.0 (MPL-2.0). The MPL-2.0 binds only Eigen's own files, which Witan has not changed. The source of Eigen is at <https://gitlab.com/libeigen/eigen>, and the source of the ONNX Runtime build that includes it is at <https://github.com/microsoft/onnxruntime/tree/v1.31.1>.
- The image installs `onnxruntime-node` with its install script switched off (`ONNXRUNTIME_NODE_INSTALL=skip`) and carries only the CPU binary of its own architecture. It carries no CUDA, TensorRT or DirectML provider files.

```text
MIT License

Copyright (c) Microsoft Corporation

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## @huggingface/tokenizers (0.2.0)

- Turns text into word pieces for the embedding model.
- Source: the npm package `@huggingface/tokenizers` at version 0.2.0, licence field `Apache-2.0`.
- Licence: Apache License, Version 2.0. The full text, copied unchanged from the package, is in `deploy/third-party/tokenizers/LICENSE`. The package ships no NOTICE file.

## Unicode Character Database: CaseFolding.txt (Unicode 17.0.0)

- The data file is used at build time only: `scripts/gen-casefold.mjs` turns `scripts/data/CaseFolding.txt` (statuses C and F) into `packages/server/src/accounts/casefold-table.ts`, the full case folding of the account name key form (REQ-PRIN-027). The file is checked in unchanged, with its SHA-256 pinned in the script (`ff8d8fef...c4183`). The file itself is not copied into the container image; the table generated from it is part of the server source, and the compiled table ships in `dist/` and so in the image, where the licence text below sits in `/opt/witan/licenses/`.
- Copyright (c) 1991-2025 Unicode, Inc. Source: <https://www.unicode.org/Public/17.0.0/ucd/CaseFolding.txt>.
- Licence: the Unicode License v3 (<https://www.unicode.org/license.txt>), a permissive licence for Unicode data files. The licence text, with the copyright line of the data file, is in `deploy/third-party/unicode/LICENSE`.

## Password blocklist data (packages/server/data/blocklist.txt)

- The shipped list of common passwords that Witan refuses as new passwords (REQ-SEC-064). Read from the file when the server starts, held in memory, never sent anywhere.
- Derived from `Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt` in SecLists, <https://github.com/danielmiessler/SecLists>, commit `1a7bb9127eca9e6ff2fc0301c597fe6e16a0cb56`. That file is the 100,000 most common passwords published by the UK National Cyber Security Centre in 2019, built from Have I Been Pwned's Pwned Passwords. Credit to Troy Hunt and the NCSC. SHA-256 of the source file: `c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0`.
- This copy keeps only the entries of 8 or more code points, in the source order, with a header that names the commit. Nothing else is changed.
- Licence of SecLists: MIT, Copyright (c) 2018 Daniel Miessler. The text is next to the data file in `packages/server/data/blocklist.LICENSE` (copied into the image with the data) and is unchanged from the pinned commit. Whether the NCSC original carries a further right is a point for the lawyer (Otto's report, BP-22); decision #148 ships the list.

```text
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
