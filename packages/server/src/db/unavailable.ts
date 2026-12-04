// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/** Postgres connection-level failures: the request cannot be answered, so 503 and no body content. */
export function isDbUnavailable(err: unknown): boolean {
  if (typeof err !== "object" || err === null) return false;
  const e = err as { code?: unknown; message?: unknown };
  const code = typeof e.code === "string" ? e.code : "";
  return (
    code.startsWith("08") ||
    code === "57P01" ||
    code === "57P02" ||
    code === "57P03" ||
    code === "57014" || // statement_timeout: the server cancelled a stalled statement
    ["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EPIPE"].includes(code) ||
    (typeof e.message === "string" &&
      /Query read timeout|Connection terminated|timeout exceeded when trying to connect|Client has encountered a connection error/.test(
        e.message,
      ))
  );
}
