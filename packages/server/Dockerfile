# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Build from the repository root: docker build -f packages/server/Dockerfile .

# The local embedding model (ruling #152): fetched here at a pinned revision, checked against pinned SHA-256 digests, never committed and never
# fetched while the server runs. The server checks the same digests again at startup.
FROM node:26.13.1-slim AS model
WORKDIR /fetch
COPY deploy/fetch-model.mjs ./
RUN node fetch-model.mjs /models/all-MiniLM-L6-v2

FROM node:26.13.1-slim AS build
ARG WITAN_TEST_SEAM=0
ENV WITAN_TEST_SEAM=${WITAN_TEST_SEAM}
RUN npm install -g pnpm@11.21.0
WORKDIR /repo
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/server/package.json packages/server/
COPY packages/conformance/package.json packages/conformance/
# onnxruntime-node would fetch CUDA and TensorRT provider files at install; the embedder runs on the CPU only. pnpm refuses the package's own
# `--onnxruntime-node-install=skip` flag, so the environment variable the install script reads for the same setting is used (and pnpm-workspace.yaml
# does not allow the package's install script to run at all).
RUN ONNXRUNTIME_NODE_INSTALL=skip pnpm install --frozen-lockfile --filter server...
COPY packages/server packages/server
RUN pnpm --filter server build
# Release contents: package metadata without its scripts (the image runs `node dist/index.js` and no script, and the build script names the test
# build's switch, which TC-AUTH-034 forbids anywhere in the image), production node_modules, dist, both migration folders and the data folder (the password blocklist and its licence). No src, no test, no tsconfig.
RUN pnpm --filter server deploy --prod --legacy /deploy \
 && mkdir /out \
 && cp -r /deploy/node_modules /out/ \
 && node -e 'const fs = require("fs"); const p = JSON.parse(fs.readFileSync("/deploy/package.json", "utf8")); delete p.scripts; fs.writeFileSync("/out/package.json", JSON.stringify(p, null, 2) + "\n");' \
 && cp -r packages/server/dist packages/server/migrations packages/server/migrations-keyring packages/server/data /out/
# The licence texts of every npm package in /out (its own files, or the checked text in deploy/third-party/npm/); a package with neither fails the build,
# and so does a new version of @node-rs/argon2 until its Rust crate attributions in deploy/third-party/rust/ are checked.
COPY deploy/gen-npm-licenses.mjs /gen/
COPY deploy/third-party/npm /gen/third-party/npm
COPY deploy/third-party/rust /gen/third-party/rust
RUN mkdir /licenses && node /gen/gen-npm-licenses.mjs /out/node_modules /gen/third-party/npm /licenses/npm-licenses.txt
# The onnxruntime-node package bundles the binaries of every platform (Windows DirectML included); keep only this image's own.
RUN case "$(dpkg --print-architecture)" in amd64) ort=x64 ;; arm64) ort=arm64 ;; *) echo "unsupported architecture" >&2; exit 1 ;; esac \
 && for d in $(find /out/node_modules -type d -path '*/onnxruntime-node/bin/napi-v6'); do \
      find "$d" -mindepth 1 -maxdepth 1 ! -name linux -exec rm -rf {} + \
      && find "$d/linux" -mindepth 1 -maxdepth 1 ! -name "$ort" -exec rm -rf {} + ; \
    done

FROM node:26.13.1-slim
# Set by the release workflow with --build-arg; a local build says so instead of claiming a release.
ARG WITAN_VERSION=0.0.0-local
ARG WITAN_REVISION=unknown
# `licenses` names Witan's own code; the image also holds third-party components under their own licences, whose texts are in /opt/witan/licenses/
# (THIRD_PARTY_NOTICES.md names them), and the base image's Debian packages keep theirs in /usr/share/doc/*/copyright.
LABEL org.opencontainers.image.title="Witan reference server" \
      org.opencontainers.image.description="Reference server of the Witan Protocol, the governed company brain. Third-party licences: /opt/witan/licenses/ in the image." \
      org.opencontainers.image.version="${WITAN_VERSION}" \
      org.opencontainers.image.revision="${WITAN_REVISION}" \
      org.opencontainers.image.source="https://github.com/witanprotocol/witan" \
      org.opencontainers.image.documentation="https://github.com/witanprotocol/witan/blob/v${WITAN_VERSION}/THIRD_PARTY_NOTICES.md" \
      org.opencontainers.image.licenses="Apache-2.0" \
      dev.witanprotocol.third-party-licenses="/opt/witan/licenses/"
# The onnxruntime binary has a telemetry client that uploads when a CA bundle exists; the server also switches it off in process.
ENV NODE_ENV=production ORT_DISABLE_TELEMETRY=1
WORKDIR /app
COPY --from=build /out /app
# The embedding model with its licence and attribution next to the weights, and the third-party licence texts (THIRD_PARTY_NOTICES.md names them).
COPY --from=model /models /opt/witan/models
COPY deploy/third-party/tokenizers/LICENSE /opt/witan/models/all-MiniLM-L6-v2/LICENSE
COPY deploy/third-party /opt/witan/licenses
COPY LICENSE LICENSE-CC-BY-4.0 NOTICE THIRD_PARTY_NOTICES.md /opt/witan/licenses/
COPY --from=build /licenses/npm-licenses.txt /opt/witan/licenses/
# The `witan` command (BP-32): the operator commands of the docs run as written, `docker compose exec witan witan audit verify`. A one-line wrapper on PATH,
# made here as root; the image's package.json keeps its `bin` entry but nothing links it, because the files are copied and not installed.
RUN printf '#!/bin/sh\nexec node /app/dist/cli/witan.js "$@"\n' > /usr/local/bin/witan && chmod 755 /usr/local/bin/witan
USER node
EXPOSE 3000
CMD ["node", "dist/index.js"]
