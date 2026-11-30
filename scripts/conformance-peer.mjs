// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A second host for TC-AUTH-014 (e): it sits on an address the server's SSRF guard permits and counts every TCP
// connection made to it, so a server that follows a cross-host redirect is caught by the redirect rule alone.
// PEER_PORT takes the connections (closed at once); PEER_STATS_PORT answers GET /stats and POST /reset over HTTP.
import { createServer as http } from "node:http";
import { createServer as tcp } from "node:net";

const bind = process.env.PEER_BIND ?? "0.0.0.0";
let connections = 0;
tcp((s) => {
  connections += 1;
  s.on("error", () => {});
  s.destroy();
}).listen(Number(process.env.PEER_PORT ?? 8444), bind);
http((req, res) => {
  if (req.method === "POST" && req.url === "/reset") {
    connections = 0;
    res.writeHead(200).end();
  } else if (req.method === "GET" && req.url === "/stats") res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ connections }));
  else res.writeHead(404).end();
}).listen(Number(process.env.PEER_STATS_PORT ?? 8445), bind);
