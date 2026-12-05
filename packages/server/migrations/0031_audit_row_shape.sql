-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Row shape of the audit log (BP-27 fix round 1, item 1). A row the server wrote always has these shapes; the checks keep a row written by hand from
-- making a reader throw. Verification reports a row that fails them as a MAC failure at its `seq` all the same (src/audit/rows.ts), because the
-- owner credentials can still add a constraint-free copy of the table's data by other means.
-- The paths are `strict` (lax mode unwraps arrays, so a good triple would match a "not an array" test), and `silent` so a value of the wrong type is a
-- failed check and not an error of its own.
alter table audit_records
  add constraint audit_records_seq_range check (seq between 1 and 9007199254740991),
  add constraint audit_records_refs_shape check (
    jsonb_typeof(refs) = 'array'
    and not jsonb_path_exists(refs, 'strict $[*] ? (@.type() != "array" || @.size() != 3)', '{}', true)
    and not jsonb_path_exists(refs, 'strict $[*][*] ? (@.type() != "string")', '{}', true)
  ),
  add constraint audit_records_attrs_shape check (jsonb_typeof(attrs) = 'object' and not jsonb_path_exists(attrs, 'strict $.* ? (@.type() != "string")', '{}', true)),
  add constraint audit_records_counts_shape check (jsonb_typeof(counts) = 'object' and not jsonb_path_exists(counts, 'strict $.* ? (@.type() != "number")', '{}', true));

-- Down Migration
alter table audit_records
  drop constraint audit_records_seq_range,
  drop constraint audit_records_refs_shape,
  drop constraint audit_records_attrs_shape,
  drop constraint audit_records_counts_shape;
