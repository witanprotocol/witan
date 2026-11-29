// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from "@testcontainers/postgresql";

/** Read from the one pin Dependabot tracks, so tests run on the image users run. */
export const PGVECTOR_IMAGE = (() => {
  const compose = readFileSync(new URL("../../../../deploy/compose/compose.yaml", import.meta.url), "utf8");
  const image = /^\s+image: (pgvector\/pgvector:\S+)$/m.exec(compose)?.[1];
  if (!image) throw new Error("no pgvector image in deploy/compose/compose.yaml");
  return image;
})();

export async function startPostgres(): Promise<StartedPostgreSqlContainer> {
  return new PostgreSqlContainer(PGVECTOR_IMAGE).start();
}
