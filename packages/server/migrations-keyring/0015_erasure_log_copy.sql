-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- What the file copy of the erasure log needs (REQ-CRYPT-132). The server reads the log to write the file; it still adds and changes nothing except through
-- witan_erase_data_key.
grant select on erasure_log to witan_app;

-- Two more kinds: `person`, an erasure of personal data, and `lost`, a number that a restore could not recover.
alter table erasure_log
  add column person text,
  add column admin text,
  add column counts text,
  alter column version_id drop not null,
  alter column dek_id drop not null,
  -- The file has the time in milliseconds and its tag covers it, so the log holds nothing finer.
  alter column at type timestamptz(3),
  drop constraint erasure_log_kind_check,
  add constraint erasure_log_kind_check check (kind in ('version', 'person', 'lost')),
  add constraint erasure_log_kind_fields check (
    (version_id is not null) = (kind = 'version') and (dek_id is not null) = (kind = 'version')
    and (person is not null) = (kind = 'person') and (admin is not null) = (kind = 'person') and (counts is null or kind = 'person')
  );

-- A version can be there twice: a note that came back because a restore had lost its entry, and was deleted again, and whose first entry was then found. The check
-- in witan_erase_data_key, under the table lock, is what keeps the server from pairing a version with another key.
alter table erasure_log drop constraint erasure_log_version_id_key, drop constraint erasure_log_dek_id_key;
create index erasure_log_version_id on erasure_log (version_id);
create index erasure_log_dek_id on erasure_log (dek_id);

-- Down Migration
-- Stops by itself at the first constraint when the log holds what the earlier form cannot: another kind, or a version twice.
drop index erasure_log_version_id;
drop index erasure_log_dek_id;
alter table erasure_log
  add constraint erasure_log_version_id_key unique (version_id),
  add constraint erasure_log_dek_id_key unique (dek_id),
  drop constraint erasure_log_kind_fields,
  drop constraint erasure_log_kind_check,
  add constraint erasure_log_kind_check check (kind in ('version')),
  alter column at type timestamptz,
  alter column version_id set not null,
  alter column dek_id set not null,
  drop column person,
  drop column admin,
  drop column counts;
revoke select on erasure_log from witan_app;
