# Witan

**Witan Protocol: the governed company brain.**

An open protocol, shipped as an MCP extension, and a self-hostable reference server, for one shared company brain that AI agents read and write under the company's own access rules.

> **Status: alpha (`v0.1.0-alpha.4`).** A first reference server exists and runs. It is for **evaluation only**. Do not put real company data in it. The default compose file listens on this machine only. Expect breaking changes, and do not expect upgrades from one alpha to the next to be supported. The spec is a v0.1 draft and not stable. Not everything in the design below is built yet: see [What works in this alpha](#what-works-in-this-alpha).

## Why

Teams now use several AI tools at once: Claude, ChatGPT, Copilot and agents they build themselves. Each tool keeps its own memory, and none of them knows who in the company may see what. People repeat themselves, and any shared memory that ignores access rules becomes a leak.

Witan gives those tools one shared brain that you host, with one overriding rule: **no one ever sees an item, or any part of an item, they are not allowed to see.** Any access check that fails, errors or is uncertain denies.

Witan is not another memory store and not a search engine over your files. It holds only knowledge that people and agents write and approve.

## How it works

1. **Write.** A person asks their AI tool to remember something. The item is private to that person, who can use it at once.
2. **Approve.** A steward of the target team confirms it on a small approval page that no agent can drive. (A steward can confirm their own proposal: the page says "You wrote this. No one else will review it.", the audit record carries `self`, and the published version's provenance carries `self_approved: true`. This is not four-eyes review.) Agents can propose; they can never approve.
3. **Find.** Everyone in that team can now find the item from whichever AI tool they use, with its provenance: who wrote it, through which agent, who approved it, and which sources it cites.
4. **Everyone else finds nothing.** To someone outside the team, the item does not exist: no error that hints at it, no count that includes it, no title in someone else's citations.

Every request is checked for two principals: what the person may see, and what that agent has been granted. Results are filtered before anything reaches the model.

The design targets:

- **Stock MCP clients** such as Claude and ChatGPT, through a plain set of MCP tools over remote MCP with OAuth, with no client changes. This is a design goal. At alpha.1 only the OAuth flow that Claude Code uses was exercised (by script, see the quickstart); Claude, ChatGPT and other clients are untested.
- **Custom agents** that negotiate the Witan extension for richer history and metadata.
- **Small businesses:** one `docker compose up`, built-in users and groups.
- **Enterprises:** sign-in with Entra ID through OIDC, scopes mapped to Entra groups, group membership checked live so removals take effect within about 15 minutes. Okta is in the spec but not tested in v0.1.

## What works in this alpha

The reference server runs from this repository with Docker. In the alpha you can:

- Set up the first admin from the command line, then sign in on the web, with a second factor (authenticator app or passkey) and recovery codes.
- Use the admin page at `/admin`: create colleagues (each gets a one-time setup code you hand over yourself), groups and scopes, approve or block connected agents, rotate the token signing key, and read the audit log.
- Read what is in the brain on the Brain pages, without an AI app: lists, search and one page for each note, showing only what you may read. See [`docs/brain-pages.md`](docs/brain-pages.md).
- Connect an MCP client at `/mcp`, sign it in through the server's OAuth page, and approve it as an agent on the admin page.
- Run the conformance suite ([`packages/conformance/`](packages/conformance)) with `scripts/conformance-run.sh`. It builds its own test images of the server and starts its own deployments, so it cannot be pointed at the quickstart server. It needs Docker Engine 25.0.3 or newer, bash, Git with the full history (the tagged clone above has it), `openssl`, `curl`, `python3`, and Node 26 with pnpm 11: run `pnpm install --frozen-lockfile` at the repository root first. It downloads Chromium for Playwright and is tested in CI on Linux only.

Not in the alpha: Entra ID or Okta sign-in, SCIM, email notices (the server sends none), and a hosted service. Erasing a person and rollback are not built, and only ten of the eleven protocol tools exist (`brain_remember`, `brain_search`, `brain_get`, `brain_propose`, `brain_withdraw`, `brain_list_scopes`, `brain_list_pending`, `brain_reject`, `brain_supersede`, `brain_delete`). A person can delete their own private and waiting notes for good with `brain_delete`; copies in a backup stay as long as the backup does. The code on `main` also lets a steward delete a shared note for good: `brain_delete` gives a link, and the steward confirms on a page. The shared notes that were built on it are hidden then. A steward can bring each of them back on the website, or delete it for good; when it was built on content of another place, a steward of that place may have to agree first. No release has this yet. In a release, the only way to remove a shared note is `docker compose -f deploy/compose/compose.yaml down -v`, which deletes the whole database. The folders `deploy/compose/backups` and, with the code on `main`, `deploy/compose/erasure-log` stay, and a backup in there still holds the note: delete them too. The full v0.1 surface and what it leaves out is in [`docs/scope.md`](docs/scope.md).

## Quickstart (alpha, evaluation only)

You need Docker with Compose, and Git. The first build downloads images and the embedding model, so allow about 3 to 5 minutes on a fast connection, most of it the embedding model download. Later starts take seconds.

**Choose the address early.** By default Witan is at `http://localhost:3000`, which works only on the computer it runs on: colleagues cannot be invited until it has a web address. Passkeys are tied to the host name, so a passkey added at one host name stops working at another. See "Opening it to the network" in [`docs/operators.md`](docs/operators.md).

1. **Get the alpha.** Clone the repository at the release tag:

   ```sh
   git clone --branch v0.1.0-alpha.4 https://github.com/witanprotocol/witan.git
   cd witan
   ```

2. **Start the stack.** This builds the server image and starts the database, the key-file step and the server:

   ```sh
   docker compose -f deploy/compose/compose.yaml up -d --build --wait
   ```

   The server listens on `http://localhost:3000`, on this machine only. Until step 3 has run, its log says that setup is pending (`docker compose -f deploy/compose/compose.yaml logs witan`) and the sign-in page says so too. Opening it to the network with a real host name uses the optional second compose file `compose.caddy.yaml` (Caddy on ports 80 and 443, with `WITAN_BIND=0.0.0.0`), and the optional `tunnel` profile (Cloudflare Tunnel) is another way; both are your choice as operator, see "Opening it to the network" in [`docs/operators.md`](docs/operators.md). Do not do either with real data in an alpha. The pre-built image `ghcr.io/witanprotocol/witan:v0.1.0-alpha.4` is published with the release; this quickstart builds from source.

3. **Create the first admin.** The password is read from standard input, at least 15 characters. Replace the name and the password:

   ```sh
   printf '%s' 'a long passphrase of your own' | docker compose -f deploy/compose/compose.yaml exec -T witan witan setup --admin alice
   ```

   Setup prints a reminder to **back up the key file** at `deploy/compose/secrets/witan-kek`. Without it nobody can read the data and Witan cannot recover it. `git clean -x` deletes it. Backups of the data are a separate step: `witan backup`, see "Backups" in [`docs/operators.md`](docs/operators.md).

4. **Sign in and add a second factor.** Open `http://localhost:3000/signin` in Chrome, Edge or Firefox (Safari may refuse the sign-in cookies on plain `http://localhost`; see [`docs/operators.md`](docs/operators.md)). Sign in as the admin, bind an authenticator app or a passkey at `/account/factors`, and save the recovery codes shown once. "Administration" in the bar at the top opens `/admin`.

5. **Connect an agent over MCP.** Point an MCP client that supports remote servers with OAuth at `http://localhost:3000/mcp`. The client opens the server's sign-in page; sign in and choose "Approve". For Claude Code that takes two commands, run in the same folder:

   ```sh
   claude mcp add --transport http witan http://localhost:3000/mcp
   claude mcp login witan
   ```

   The first command adds the server for this folder only; put `--scope user` after `add` to use Witan in every folder. Until you log in, Claude Code shows it as needing authentication. The second command opens the sign-in page in your browser; sign in there and choose "Approve". Without a browser on this machine, use `claude mcp login --no-browser witan`: it prints the address to open, and you paste the redirect URL back. Over SSH, first forward the port from your own computer (`ssh -L 3000:localhost:3000 <server>`), because the address is on `localhost`.

   The server has no open client registration. At alpha.1 the OAuth flow that Claude Code uses, with its published client metadata document, was tested end to end and needs no `witan setup client`, as long as the server container can reach claude.ai over HTTPS (the interactive step of the `claude` command itself was not tested). A client that publishes no such document needs `witan setup client` first (see [`docs/audit-log.md`](docs/audit-log.md)).

6. **Approve the agent.** A newly connected agent starts as `new` and can use only that person's private notes. To give it more, open `/admin/agents` as admin, find it under "New", and choose "Approve and set access". For Claude Code, choose "Choose scopes and actions": the shared-scopes preset is not available to an agent that connects from localhost. A note an agent writes with `brain_remember` stays private to the person. An agent can propose a note to a scope it was granted with `brain_propose`; a steward of that scope confirms it under "Approvals" in the bar at the top (`/approvals`), a page the agent cannot use. To let it correct shared notes with `brain_supersede`, also allow "Propose corrections" for that scope; a steward confirms a correction in the same place. Admins are stewards of the organisation scope. The alpha does not require a second person: a steward can confirm their own proposal.

**If something fails.** If port 3000 is busy, set `WITAN_PORT` and `WITAN_PUBLIC_BASE_URL` (with the same port) in `deploy/compose/.env` and use that port in the addresses above. The plain stack fixes no subnet and uses no ports 80 or 443. If you use the Caddy file and see a "Pool overlaps" error, or its ports are busy, see "Troubleshooting: Pool overlaps" and "Opening it to the network" in [`docs/operators.md`](docs/operators.md).

To stop, run `docker compose -f deploy/compose/compose.yaml down`. If you started it with the Caddy file, run `down` with the same two `-f` files, or Caddy keeps running; if you used the tunnel profile, add `--profile tunnel` for the same reason. Every later `up` or `run` needs the same files and profiles too (see "Your compose files" in [`docs/operators.md`](docs/operators.md)). Add `-v` to also delete the database (the key file stays in `deploy/compose/secrets` and the next setup reuses it).

Operating notes (throttling, proxies, passkeys, backup and restore, key rotation) are in [`docs/operators.md`](docs/operators.md). Report a security problem as described in [`SECURITY.md`](SECURITY.md), not in a public issue.

## What is in this repository

| Path | What it holds |
|---|---|
| [`spec/`](spec/README.md) | The v0.1 draft specification: item model, scopes, write and approval flow, the MCP tools, retrieval rules, provenance, erasure, and open issues. Start with [`spec/README.md`](spec/README.md). |
| [`spec/security/`](spec/security/) | The principal and permission model, threat model with known limits, leakage, poisoning and sign-in test cases, and in [`spec/security/crypto/`](spec/security/crypto/) the encryption, key management and operator access design. |
| [`schemas/`](schemas/README.md) | JSON Schema 2020-12 definitions for items, provenance, errors and every tool, with examples checked against them. |
| [`packages/server/`](packages/server) | The TypeScript reference server (Node, PostgreSQL), run by the compose file in [`deploy/compose/`](deploy/compose). |
| [`packages/conformance/`](packages/conformance) | The conformance suite, run with `scripts/conformance-run.sh`. |
| [`docs/scope.md`](docs/scope.md) | What v0.1 is and is not. |
| [`docs/licensing.md`](docs/licensing.md) | Which license covers which path. |
| [`docs/brain-pages.md`](docs/brain-pages.md) | For the people who use a server: reading notes in the browser. |
| [`docs/operators.md`](docs/operators.md) | Sign-in throttling, proxies, passkeys, recovery and restore, for operators. |

Known limits in v0.1, stated up front: timing and ranking side channels may hint at hidden items, and Witan does not detect prompt injection inside content. See [`spec/security/threat-model.md`](spec/security/threat-model.md).

## Built on existing standards

MCP 2026-07-28 and its authorization (OAuth 2.1), OpenID AuthZEN 1.0, OpenID Connect, W3C PROV and JSON Schema 2020-12, with SCIM 2.0, RFC 8693 token exchange and OpenTelemetry where the spec needs them. Witan adds only what no existing standard covers: the governed item model, approval outside the agent, retrieval that fails closed, and erasure rules.

## What comes next

A design-partner beta (`v0.1.0-beta.1`) follows the alpha, and a Python SDK follows the TypeScript one. Every leakage and poisoning test must pass before v0.1 is called done.

## Contributing

Feedback on the spec and on how the alpha behaves is the most useful contribution right now. Please open an issue before anything larger than a typo.

Outside contributors sign off every commit with a Developer Certificate of Origin sign-off (`git commit -s`). There is no contributor license agreement. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

- The specification (including its prose, examples and conformance cases), schemas and code: [Apache License 2.0](LICENSE).
- Other documentation, such as this README and `docs/`: [Creative Commons Attribution 4.0](LICENSE-CC-BY-4.0).

The exact path map is in [`docs/licensing.md`](docs/licensing.md). The open-source parts will never be relicensed.

## The name

A witan was the council of wise people who advised Anglo-Saxon kings. Witan gives your AI tools counsel only from knowledge your company has approved.
