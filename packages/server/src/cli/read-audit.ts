// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan read-audit [--from <RFC 3339>] [--to <RFC 3339>] [--person <handle>]` (REQ-CRYPT-131): the local operator reads who opened which notes. It runs on the
// host with the owner's database login and the key file and starts no network listener. The audit record `read_audit.read` commits first; without it nothing is
// written. Then one JSON line for each record of the range, with every field and no name, title or scope looked up. A row that does not open is written as
// damaged whatever the range and the person asked for: its handle and its day cannot be trusted, so neither may hide it, and the handle is not shown.
import { pathToFileURL } from "node:url";
import { LocalOperatorUnavailable } from "../audit/actor.js";
import { writeAlertNow } from "../alerts/raise.js";
import { actions, AuditUnavailable, localOperatorActor, withAuditedTx } from "../audit/index.js";
import { openSetupAudit } from "../audit/setup.js";
import { isRfc3339 } from "../audit/vocabulary.js";
import { failureClass } from "../authz/context.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal, unlockKeys } from "../crypto/key-service.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { createPool } from "../db/pool.js";
import type { PersonHandle } from "../directory/types.js";
import { readAuditOpener } from "../items/read-audit.js";
import { createKeyringOwner } from "../keyring/store.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";

const USAGE = "usage: witan read-audit [--from <RFC 3339>] [--to <RFC 3339>] [--person <person handle>]";

export class ReadAuditUsage extends Error {}

export interface ReadAuditCommand {
  /** From this time on. */
  from?: string;
  /** Before this time. */
  to?: string;
  person?: string;
}

/** Strict: each option at most once, two real RFC 3339 times, a handle and not a name. Anything else is a usage error, never silently dropped. */
export function parseReadAuditArgs(argv: readonly string[]): ReadAuditCommand {
  const usage = (m: string): never => {
    throw new ReadAuditUsage(`${m}\n${USAGE}`);
  };
  const out: ReadAuditCommand = {};
  for (let i = 0; i < argv.length; i += 2) {
    const a = argv[i] as string;
    if (a !== "--from" && a !== "--to" && a !== "--person") return usage(a.startsWith("-") ? `unknown option: ${a}` : `unexpected argument: ${a}`);
    const key = a.slice(2) as keyof ReadAuditCommand;
    if (out[key] !== undefined) return usage(`${a} was given twice`);
    const v = argv[i + 1];
    if (v === undefined) return usage(`${a} needs a value`);
    if (key === "person" ? !/^[a-z2-7]{26}$/.test(v) : !isRfc3339(v)) return usage(key === "person" ? "--person needs a person handle (26 letters and digits), not a name" : `${a} needs an RFC 3339 time, for example 2026-12-01T00:00:00Z`);
    out[key] = v;
  }
  if (out.from !== undefined && out.to !== undefined && Date.parse(out.from) >= Date.parse(out.to)) return usage("--from must be before --to");
  return out;
}

export interface ReadAuditDeps {
  cfg: Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
}

class Refused extends Error {}
/** One line of plain ASCII: a damaged row holds whatever its writer put there, and it must not reach the operator's terminal as control or bidi characters. */
const lineOf = (v: object): string => JSON.stringify(v).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
const PAGE = 1000;

/** Runs the command and returns the process exit status: 0 done, 1 refused, failed or a damaged row found, 64 usage. */
export async function runReadAudit(argv: readonly string[], deps: ReadAuditDeps): Promise<number> {
  let cmd: ReadAuditCommand;
  try {
    cmd = parseReadAuditArgs(argv);
  } catch (e) {
    if (!(e instanceof ReadAuditUsage)) throw e;
    deps.err(e.message);
    return EXIT.usage;
  }
  const refuse = (why: string): number => {
    deps.err(`read-audit refused: ${why}`);
    return EXIT.failed;
  };
  let pool: ReturnType<typeof createPool> | undefined;
  let recorded = false;
  const closers: Array<() => Promise<void>> = [];
  try {
    await refuseOrdinaryOwner(ownerUrls(deps.cfg));
    const auditKeys = await ownerAuditKeys(deps.cfg, deps.clock, { log: deps.err });
    if (!auditKeys) throw new Refused("the keyring holds no audit key for this brain");
    pool = createPool(deps.cfg);
    const opened = openSetupAudit({ cfg: deps.cfg, clock: deps.clock, log: deps.err, pool }, auditKeys);
    closers.push(opened.close);
    const keys = await unlockKeys(deps.cfg, deps.clock, { log: deps.err });
    closers.push(() => keys.close());
    const ring = await createKeyringOwner(deps.cfg);
    closers.push(() => ring.close());

    const entry = actions.readAuditRead({
      actor: localOperatorActor(),
      ...(cmd.person !== undefined ? { subject: cmd.person as PersonHandle } : {}),
      ...(cmd.from !== undefined ? { from: cmd.from } : {}),
      ...(cmd.to !== undefined ? { to: cmd.to } : {}),
    });
    await withAuditedTx(opened.audit, pool, async (_client, tx) => void (await tx.append(entry)));
    recorded = true;

    const openRecord = readAuditOpener({ ring, keys, onBadKey: (keyId) => ring.log({ event: "unwrap_failed", at: deps.clock.now(), keyId, reason: "auth_failed", trigger: "read" }).catch(() => undefined) });
    const from = cmd.from === undefined ? -Infinity : Date.parse(cmd.from);
    const to = cmd.to === undefined ? Infinity : Date.parse(cmd.to);
    let damaged = 0;
    let after: { day: string; id: string } = { day: "-infinity", id: "" };
    for (;;) {
      // Every row is read and opened, and the range and the person are applied to what opened: a filter in the query would trust the fields a damaged row holds.
      const { rows } = await pool.query<{ record_id: string; person_handle: string; day: string; key_id: string; sealed: Buffer; expired: boolean }>(
        `select record_id, person_handle, day::text, key_id, sealed, day < (now() at time zone 'UTC')::date - 90 as expired
           from read_audit where (day, record_id) > ($1::date, $2) order by day, record_id limit ${PAGE}`,
        [after.day, after.id],
      );
      for (const r of rows) {
        const o = await openRecord({ recordId: r.record_id, person: r.person_handle, day: r.day, keyId: r.key_id, sealed: r.sealed });
        // Past its retention and not yet deleted by the server: no live record, and its key may be destroyed already.
        if (r.expired && (o.ok || o.reason === "missing_key")) continue;
        if (!o.ok) {
          damaged += 1;
          deps.out(lineOf({ record_id: r.record_id, damaged: true, reason: o.reason }));
          // REQ-CRYPT-002: the admins hear of it too, once for the run, and not whose record it is or how many there are.
          if (damaged === 1) await writeAlertNow(pool, { kind: "read_audit", subject: { type: "none" } }, deps.clock.now()).catch(() => deps.err("read-audit: the alert for the admins could not be written"));
          continue;
        }
        const b = o.body;
        const at = Date.parse(b.time);
        if (at < from || at >= to || (cmd.person !== undefined && r.person_handle !== cmd.person)) continue;
        deps.out(lineOf({ record_id: r.record_id, time: b.time, person: r.person_handle, agent: b.agent, ...(b.client_id !== undefined ? { client_id: b.client_id } : {}), ...(b.client_id_cut ? { client_id_cut: true } : {}), session: b.session, versions: b.versions, day: r.day, key_id: r.key_id }));
      }
      const last = rows[rows.length - 1];
      if (!last || rows.length < PAGE) break;
      after = { day: last.day, id: last.record_id };
    }
    if (damaged > 0) {
      deps.err(`read-audit: ${damaged} damaged ${damaged === 1 ? "record" : "records"}: changed, or without the key. The person and the day of a damaged record cannot be trusted, so it is written whatever you asked for.`);
      return EXIT.failed;
    }
    return EXIT.ok;
  } catch (e) {
    if (e instanceof Refused || e instanceof StartupRefusal) return refuse(e.message);
    if (e instanceof LocalOperatorUnavailable) return refuse("the operating system user running this command cannot be named");
    if (e instanceof AuditUnavailable) return refuse("the audit log is unavailable, and no record is shown without its audit record");
    return refuse(`the key file, the keyring or the database could not be used (${failureClass(e)})${recorded ? "; the output above is not complete" : ""}`);
  } finally {
    for (const close of closers.reverse()) await close().catch(() => undefined);
    await pool?.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runReadAudit(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((e: unknown) => {
      console.error(e instanceof Error ? e.message : e);
      exitAfterFlush(EXIT.failed);
    });
}
