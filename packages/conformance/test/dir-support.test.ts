// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { withoutTable } from "../src/cases/dir-support.js";

const INSERTS = `--
-- Data for Name: audit_records; Type: TABLE DATA; Schema: public; Owner: witan
--

INSERT INTO public.audit_records (seq, action, attrs) VALUES (1, 'audit.start', '{}');
INSERT INTO public.audit_records (seq, action, attrs) VALUES (2, 'integrity.alert', '{"note": "line one
line two"}');
INSERT INTO public.integrity_alerts (id, kind) VALUES (1, 'x');
INSERT INTO public.builtin_lookup (mac, person_handle) VALUES ('\\x0a0b', 'hndl_a');
INSERT INTO public.builtin_lookup_other (id) VALUES (7);
SELECT pg_catalog.setval('public.integrity_alerts_id_seq', 1, true);
SELECT pg_catalog.setval('public.other_id_seq', 5, true);
`;

describe("withoutTable", () => {
  it("drops the INSERT statements of the named tables, over several lines, and their sequence lines, and nothing else", () => {
    const out = withoutTable(Buffer.from(INSERTS), "audit_records", "integrity_alerts").toString("latin1");
    expect(out).not.toMatch(/audit_records \(/);
    expect(out).not.toMatch(/line two/);
    expect(out).not.toMatch(/integrity_alerts/);
    expect(out).toContain("INSERT INTO public.builtin_lookup (mac");
    expect(out).toContain("setval('public.other_id_seq'");
  });
  it("does not drop a table whose name only starts with the named one", () => {
    const out = withoutTable(Buffer.from(INSERTS), "builtin_lookup").toString("latin1");
    expect(out).not.toContain("hndl_a");
    expect(out).toContain("builtin_lookup_other");
  });
  it("drops a COPY block", () => {
    const out = withoutTable(Buffer.from("COPY public.t (a) FROM stdin;\n1\n2\n\\.\nSELECT 1;\n"), "t").toString("latin1");
    expect(out).toBe("SELECT 1;\n");
  });
});
