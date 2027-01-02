// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Injected requests name the public base URL of the test configurations (`http://localhost:3000`) as their host, as a client that reaches the server there does
// (REQ-CRYPT-080). Without this they name `localhost:80`. A test that gives its own `host` header or `authority` keeps it.
import { subscribe } from "node:diagnostics_channel";
import type { FastifyInstance, InjectOptions } from "fastify";

subscribe("fastify.initialization", (message) => {
  const { fastify } = message as { fastify: FastifyInstance };
  const inject = fastify.inject.bind(fastify) as (opts: InjectOptions) => ReturnType<FastifyInstance["inject"]>;
  fastify.inject = ((opts: InjectOptions | string) => inject({ authority: "localhost:3000", ...(typeof opts === "string" ? { url: opts } : opts) })) as FastifyInstance["inject"];
});
