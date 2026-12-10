-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 5: the integrity alert store (REQ-CRYPT-130). One row per alert: a kind from the closed list of `src/alerts/raise.ts`, at most one
-- subject reference of a type the admin page may show (a person handle, a group ID, a signing key ID, an audit `seq`), or `item` (an item version: no subject,
-- and the data key ID or version ID only in `operator_ref`, for the local command), or `none`. First and last occurrence and a count (`occurrences`, the
-- name the earlier rows and the conformance suite use). The serving role adds and raises alerts only through `witan_alert_raise`, and never reads
-- `operator_ref`; only `witan_alert_expire`, after 90 days, removes one (REQ-CRYPT-130 items 1 to 4).
-- Column classes (REQ-CRYPT-013): every column M. A subject is an identifier, never a name (REQ-CRYPT-130 item 2). Nothing of class S can reach `pg_statistic`.
alter table integrity_alerts rename column key_id to operator_ref;
alter table integrity_alerts alter column operator_ref drop not null, alter column operator_ref drop default;
alter table integrity_alerts add column subject_type text, add column subject text, add column first_at timestamptz, add column last_at timestamptz;

-- Every existing row is kept and mapped (Q12); rows of one alert in several hours become one row with their summed count.
update integrity_alerts set
  subject_type = case
    when operator_ref = 'person-record' or kind = 'passkey_counter' then 'person'
    when kind = 'audit_chain' then 'audit_seq'
    when kind = 'keyring' or operator_ref = 'directory-plaintext' then 'none'
    else 'item' end,
  subject = case when kind = 'audit_chain' and split_part(operator_ref, '@', 2) ~ '^[0-9]{1,18}$' then split_part(operator_ref, '@', 2) end,
  first_at = hour,
  last_at = hour;
-- The kinds take the names of the closed list (`src/alerts/raise.ts`): one per text family of the admin page, an item failure as `item_` and its reason.
update integrity_alerts set kind = case
    when subject_type = 'person' and kind <> 'passkey_counter' then 'person_record'
    when operator_ref = 'directory-plaintext' then 'directory_plaintext'
    when subject_type = 'item' and kind = 'bad_state' then 'status_scope'
    when subject_type = 'item' then 'item_' || kind
    else kind end;
update integrity_alerts set operator_ref = null where subject_type <> 'item' or operator_ref = '';
-- An audit alert whose position does not parse keeps no subject; it still shows its kind and times.
update integrity_alerts set subject_type = 'none' where subject_type = 'audit_seq' and subject is null;
with g as (
  select min(id) as keep, kind, subject_type, subject, operator_ref, min(first_at) as f, max(last_at) as l, least(sum(occurrences), 2147483647)::int as c
    from integrity_alerts group by kind, subject_type, subject, operator_ref
)
update integrity_alerts a set first_at = g.f, last_at = g.l, occurrences = g.c from g where a.id = g.keep;
delete from integrity_alerts a
 where exists (
   select 1 from integrity_alerts b
    where b.kind = a.kind and b.subject_type = a.subject_type and b.subject is not distinct from a.subject
      and b.operator_ref is not distinct from a.operator_ref and b.id < a.id
 );

alter table integrity_alerts drop constraint integrity_alerts_kind_key_id_hour_key;
alter table integrity_alerts drop column hour;
alter table integrity_alerts
  alter column subject_type set not null,
  alter column first_at set not null,
  alter column last_at set not null,
  add constraint integrity_alerts_kind_shape check (kind ~ '^[a-z][a-z_]{0,39}$'),
  add constraint integrity_alerts_subject_type check (subject_type in ('person', 'group', 'signing_key', 'audit_seq', 'item', 'none')),
  add constraint integrity_alerts_item_no_subject check (subject_type not in ('item', 'none') or subject is null),
  add constraint integrity_alerts_shown_no_ref check (subject_type not in ('person', 'group', 'signing_key', 'audit_seq') or operator_ref is null),
  add constraint integrity_alerts_seq check (subject_type <> 'audit_seq' or subject ~ '^[0-9]{1,18}$'),
  add constraint integrity_alerts_lengths check (length(subject) <= 200 and length(operator_ref) <= 200),
  add constraint integrity_alerts_times check (first_at <= last_at),
  add constraint integrity_alerts_count check (occurrences >= 1),
  add constraint integrity_alerts_one unique nulls not distinct (kind, subject_type, subject, operator_ref);
create index integrity_alerts_last on integrity_alerts (last_at);
comment on table integrity_alerts is 'class M: content-free integrity alerts, one row per kind and subject (REQ-CRYPT-130, BP-39)';

-- Adds an alert or raises its last time and count; never lowers the last time and never changes the kind, the subject, the operator reference or the first
-- time. The time is clamped to the database's clock and the count to 1 .. 1,000,000 (the queue's own cap per period), so a caller cannot lower a count or
-- date an alert ahead. Returns whether the row is new (REQ-CRYPT-130 item 3).
create function witan_alert_raise(p_kind text, p_subject_type text, p_subject text, p_operator_ref text, p_count int, p_at timestamptz) returns boolean
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  v_at timestamptz := least(coalesce(p_at, now()), now());
  v_count int := least(greatest(coalesce(p_count, 1), 1), 1000000);
  v_inserted boolean;
begin
  insert into public.integrity_alerts as a (kind, subject_type, subject, operator_ref, first_at, last_at, occurrences)
  values (p_kind, p_subject_type, p_subject, p_operator_ref, v_at, v_at, v_count)
  on conflict (kind, subject_type, subject, operator_ref) do update
     set last_at = greatest(a.last_at, excluded.last_at),
         occurrences = least(a.occurrences::bigint + excluded.occurrences, 2147483647)::int
  returning (xmax = 0) into v_inserted;
  return v_inserted;
end
$$;
revoke all on function witan_alert_raise(text, text, text, text, int, timestamptz) from public;
grant execute on function witan_alert_raise(text, text, text, text, int, timestamptz) to witan_app;

-- The maintenance step of REQ-CRYPT-130 item 4: removes only alerts whose last occurrence is more than 90 days before the database's clock; takes no
-- argument, so the serving role cannot shorten the retention. Seen marks go with their alert.
create function witan_alert_expire() returns int language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  with gone as (delete from public.integrity_alerts where last_at < now() - interval '90 days' returning 1) select count(*)::int from gone
$$;
revoke all on function witan_alert_expire() from public;
grant execute on function witan_alert_expire() to witan_app;

revoke insert, update, delete, truncate on integrity_alerts from witan_app;
revoke select on integrity_alerts from witan_app;
grant select (id, kind, subject_type, subject, first_at, last_at, occurrences) on integrity_alerts to witan_app;

-- Each admin's own seen mark (REQ-CRYPT-130 item 5): apart from the alert, never changing it for another admin. Class M (an alert ID, a person handle and a
-- time); slice 5's erasure step removes a person's marks.
create table alert_seen (
  alert_id bigint not null references integrity_alerts (id) on delete cascade,
  person_handle text not null,
  seen_at timestamptz not null default now(),
  primary key (alert_id, person_handle)
);
comment on table alert_seen is 'class M: an admin''s seen mark of an integrity alert, per admin (REQ-CRYPT-130 item 5, BP-39)';
grant select, insert, delete on alert_seen to witan_app;

-- Down Migration
drop table alert_seen;
drop function witan_alert_expire();
drop function witan_alert_raise(text, text, text, text, int, timestamptz);
drop index integrity_alerts_last;
alter table integrity_alerts drop constraint integrity_alerts_one, drop constraint integrity_alerts_kind_shape, drop constraint integrity_alerts_subject_type,
  drop constraint integrity_alerts_item_no_subject, drop constraint integrity_alerts_shown_no_ref, drop constraint integrity_alerts_seq,
  drop constraint integrity_alerts_lengths, drop constraint integrity_alerts_times, drop constraint integrity_alerts_count;
alter table integrity_alerts add column hour timestamptz;
update integrity_alerts set kind = case
    when kind = 'person_record' then 'bad_person_record'
    when kind = 'directory_plaintext' then 'bad_person_record'
    when kind = 'status_scope' then 'bad_state'
    when kind like 'item\_%' then substr(kind, 6)
    else kind end,
  operator_ref = case when kind = 'person_record' then 'person-record' when kind = 'directory_plaintext' then 'directory-plaintext' else operator_ref end;
update integrity_alerts set hour = date_trunc('hour', last_at), operator_ref = coalesce(operator_ref, case when subject_type = 'audit_seq' then 'unknown@' || subject else '' end);
alter table integrity_alerts alter column hour set not null, alter column operator_ref set not null, alter column operator_ref set default '';
alter table integrity_alerts drop column subject_type, drop column subject, drop column first_at, drop column last_at;
alter table integrity_alerts rename column operator_ref to key_id;
alter table integrity_alerts add constraint integrity_alerts_kind_key_id_hour_key unique (kind, key_id, hour);
grant select, insert, update on integrity_alerts to witan_app;
