// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan alerts` (#209, REQ-CRYPT-130 items 1, 2 and 5): lists every stored integrity alert for the person who runs the server. It is the only place that
// shows which note an alert is about, by version ID and data key ID, never by title, scope or writer. It reads with the owner's database login, because the
// serving role cannot read that reference, and needs neither the key file nor the keyring: those may be what is damaged. It changes nothing.
import { pathToFileURL } from "node:url";
import { failureClass } from "../authz/context.js";
import { loadConfig, type Config } from "../config.js";
import { StartupRefusal } from "../crypto/key-service.js";
import { refuseOrdinaryOwner } from "../db/owner-role.js";
import { createPool } from "../db/pool.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";

const USAGE = "usage: witan alerts";
const NOT_AN_ID = "not an ID, so it is not shown";

interface Row {
  kind: string;
  subject_type: string;
  subject: string | null;
  operator_ref: string | null;
  first_at: Date;
  last_at: Date;
  occurrences: number;
  version_id: string | null;
  dek_id: string | null;
}

const SUBJECT_LABEL: Record<string, string> = { person: "person", group: "group", signing_key: "signing key", audit_seq: "audit record" };

const line = (label: string, value: string): string => `  ${`${label}:`.padEnd(13)} ${value}`;

/** The serving role can add an alert with any text as its reference, so only what looks like an ID reaches the terminal. */
const shown = (value: string, shape: RegExp): string => (shape.test(value) ? value : NOT_AN_ID);

function aboutLines(r: Row): string[] {
  if (r.subject_type === "item") {
    const ref = r.operator_ref;
    if (ref === null) return [line("version ID", "not recorded")];
    // An alert keeps one of the two IDs; the note's row gives the other one.
    if (r.version_id !== null && r.dek_id !== null) return [line("version ID", shown(r.version_id, /^iv_[0-9a-z]{26}$/)), line("data key ID", shown(r.dek_id, /^dk_[0-9a-z]{26}$/))];
    if (/^iv_[0-9a-z]{26}$/.test(ref)) return [line("version ID", `${ref} (no stored note has this ID now)`)];
    return [line("version ID", "none, no stored note has this ID now"), line("data key ID", shown(ref, /^dk_[0-9a-z]{26}$/))];
  }
  const label = SUBJECT_LABEL[r.subject_type];
  return label === undefined || r.subject === null ? [] : [line(label, shown(r.subject, /^[A-Za-z0-9_-]{1,200}$/))];
}

export interface AlertsDeps {
  cfg: Config;
  out: (m: string) => void;
  err: (m: string) => void;
}

/** Runs the command and returns the process exit status: 0 listed (also when there are alerts), 1 failed, 64 usage. */
export async function runAlerts(argv: readonly string[], deps: AlertsDeps): Promise<number> {
  if (argv.length > 0) {
    deps.err(USAGE);
    return EXIT.usage;
  }
  let pool: ReturnType<typeof createPool> | undefined;
  try {
    await refuseOrdinaryOwner([deps.cfg.databaseUrl]);
    pool = createPool(deps.cfg, { max: 1 });
    const { rows } = await pool.query<Row>(
      `select a.kind, a.subject_type, a.subject, a.operator_ref, a.first_at, a.last_at, a.occurrences, v.id as version_id, v.dek_id
         from integrity_alerts a
         left join lateral (select i.id, i.dek_id from item_versions i where a.subject_type = 'item' and (i.id = a.operator_ref or i.dek_id = a.operator_ref) limit 1) v on true
        order by a.last_at desc, a.id desc`,
    );
    if (rows.length === 0) {
      deps.out("no integrity alerts");
      return EXIT.ok;
    }
    deps.out(`${rows.length} integrity ${rows.length === 1 ? "alert" : "alerts"}, newest first. An alert stays for 90 days after it last happened, also when its cause is gone.`);
    for (const r of rows) {
      deps.out(["", r.kind, line("first", r.first_at.toISOString()), line("last", r.last_at.toISOString()), line("count", String(r.occurrences)), ...aboutLines(r)].join("\n"));
    }
    return EXIT.ok;
  } catch (e) {
    deps.err(`alerts failed: ${e instanceof StartupRefusal ? e.message : `the database could not be read (${failureClass(e)})`}`);
    return EXIT.failed;
  } finally {
    await pool?.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runAlerts(process.argv.slice(2), { cfg: loadConfig(process.env), out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((e: unknown) => {
      console.error(e instanceof Error ? e.message : e);
      exitAfterFlush(EXIT.failed);
    });
}
