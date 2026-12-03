# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Build from the repository root: docker build -f packages/server/Dockerfile .
FROM node:26.13.1-slim AS build
ARG WITAN_TEST_SEAM=0
ENV WITAN_TEST_SEAM=${WITAN_TEST_SEAM}
RUN npm install -g pnpm@11.21.0
WORKDIR /repo
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/server/package.json packages/server/
COPY packages/conformance/package.json packages/conformance/
RUN pnpm install --frozen-lockfile --filter server...
COPY packages/server packages/server
RUN pnpm --filter server build
# Release contents: package metadata, production node_modules, dist and both migration folders. No src, no test, no tsconfig.
RUN pnpm --filter server deploy --prod --legacy /deploy \
 && mkdir /out \
 && cp -r /deploy/node_modules /deploy/package.json /out/ \
 && cp -r packages/server/dist packages/server/migrations packages/server/migrations-keyring /out/

FROM node:26.13.1-slim
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /out /app
USER node
EXPOSE 3000
CMD ["node", "dist/index.js"]
