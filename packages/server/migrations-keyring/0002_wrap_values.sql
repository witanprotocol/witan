-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Task 9b (BP-24, REQ-CRYPT-122, 127, 032): a wrap stores, next to its wrapped bytes, the values its AAD binds. The server uses them only to SELECT the
-- wrap whose values equal the item row's; the AAD is still built from the row. Two wraps of one data key may coexist while a transition is under way,
-- so the key of the table is a wrap ID, not (dek_id, wrap_kind). A wrap written under layout 1 keeps its row (no values, layout 1): it is never
-- opened, and the stale-wrap sweep removes it once another wrap of the same data key matches the row.
alter table item_data_keys
  add column wrap_id bigint generated always as identity,
  add column writer_handle text,
  add column scope_id text,
  add column status_class text check (status_class in ('private', 'pending')),
  add column target_scope_id text;
alter table item_data_keys drop constraint item_data_keys_pkey;
alter table item_data_keys add primary key (wrap_id);
-- The same wrap is never stored twice (a retried transition adds nothing). NULLs compare equal, so a shared wrap (no writer, no status) is covered too.
create unique index item_data_keys_wrap on item_data_keys (dek_id, wrap_kind, writer_handle, scope_id, status_class, target_scope_id) nulls not distinct;
create index item_data_keys_dek on item_data_keys (dek_id);
-- Every layout 2 wrap carries its scope, and a person wrap the rest of its values. Rows of layout 1 predate them and are not checked. A shared wrap's
-- other columns are not checked: the server writes them empty, and a selection that compares them finds a difference if they are not.
alter table item_data_keys add constraint item_data_keys_values check (
  aad_layout <> 2 or (
    scope_id is not null and (
      (wrap_kind = 'person' and writer_handle is not null and status_class is not null and (status_class = 'pending') = (target_scope_id is not null))
      or wrap_kind = 'shared'
    )
  )
);

-- Down Migration
alter table item_data_keys drop constraint item_data_keys_values;
drop index item_data_keys_dek;
drop index item_data_keys_wrap;
alter table item_data_keys drop constraint item_data_keys_pkey;
alter table item_data_keys drop column wrap_id, drop column writer_handle, drop column scope_id, drop column status_class, drop column target_scope_id;
alter table item_data_keys add primary key (dek_id, wrap_kind);
