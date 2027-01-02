-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The restores that this keyring went through (REQ-CRYPT-132 item 6), one row for each, the newest with the highest number. Every `witan restore` adds its own, and
-- before it the restores whose entries the operator accepted from a copy (item 7). `at` is then the time when it was accepted: the time of
-- that restore itself is not in the copy. It is for people, and no code reads it. Only the owner writes this table, and no server role reads it.
create table keyring_restores (
  number bigint primary key check (number >= 1),
  action_id text not null unique check (action_id <> ''),
  at timestamptz(3) not null,
  -- What `deployment.restore` has to say of this restore (REQ-AUD-063 item 2): the number of entries of a late copy, and whether a loss was stated or found. A run can
  -- stop after it destroyed keys and before that record, so the facts stay here until a record that names them is in place (`told`).
  late_entries int check (late_entries >= 0),
  copy_lost boolean not null default false,
  told boolean not null default true
);
revoke all on keyring_restores from public;

-- A load or a restore that has begun and is not finished (REQ-CRYPT-062): while the row is there, no server starts. It comes in one transaction with the deletes of the
-- erasure log, and goes as the last step. So no file is needed to finish it: `witan restore --continue` takes `backup_time`. `load_command` puts the item store in
-- when a load that keeps the live keyring stopped before that.
create table restore_open (
  only_one boolean primary key default true check (only_one),
  at timestamptz(3) not null,
  backup_time text not null,
  load_command text
);
revoke all on restore_open from public;

-- The history of an entry: the last restore that the keyring had gone through when the entry was written, or the empty text.
alter table erasure_log add column history text not null default '';

-- The group or org scope that an erased version was in, or the empty text (REQ-CRYPT-132 item 1). A restore hides what was built on it again, also when the version
-- was private or waiting in the backup. Never a private scope: its ID stands for a person and would outlast their erasure.
alter table erasure_log add column scope text not null default '' check (scope = '' or kind = 'version');

-- As in 0013, and it reads the newest restore itself, so that the server cannot name another one. `gone_from` is what the entry says of the scope: `scope` when it is a
-- group or org scope, else the empty text. False when it is another one, and when the wraps
-- of the key do not agree: a shared wrap needs the scope, a person's wrap (a private version) must not have it.
drop function witan_erase_data_key(text, text, text, timestamptz, text);
create function witan_erase_data_key(vid text, dek text, scope text, at timestamptz, action text, gone_from text) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  -- One writer at a time, until the commit: that keeps the numbers without gaps and the checks below true. Readers do not wait.
  lock table public.erasure_log in exclusive mode;
  if exists (select 1 from public.erasure_log e where (e.version_id = vid) <> (e.dek_id = dek)) then
    return false;
  end if;
  if gone_from is null or gone_from not in ('', witan_erase_data_key.scope) then
    return false;
  end if;
  if not exists (select 1 from public.erasure_log e where e.dek_id = dek) then
    if exists (select 1 from public.item_data_keys k where k.dek_id = dek)
       and not exists (select 1 from public.item_data_keys k where k.dek_id = dek and k.scope_id = witan_erase_data_key.scope
                     and k.wrap_kind = case gone_from when '' then 'person' else 'shared' end) then
      return false;
    end if;
    insert into public.erasure_log (entry, kind, version_id, dek_id, at, action_id, history, scope)
      values (
        (select coalesce(max(e.entry), 0) + 1 from public.erasure_log e), 'version', vid, dek, at, action,
        coalesce((select r.action_id from public.keyring_restores r order by r.number desc limit 1), ''), gone_from
      );
  end if;
  delete from public.item_data_keys k where k.dek_id = dek;
  return true;
end
$$;
revoke all on function witan_erase_data_key(text, text, text, timestamptz, text, text) from public;
grant execute on function witan_erase_data_key(text, text, text, timestamptz, text, text) to witan_app;

-- Down Migration
-- The history of the entries is kept for the life of the deployment, so a keyring that went through a restore cannot go back: this stops there.
do $$
begin
  if exists (select 1 from keyring_restores) then
    raise exception 'the keyring went through a restore, and its history is not dropped';
  end if;
  if exists (select 1 from restore_open) then
    raise exception 'a load or a restore is not finished';
  end if;
end
$$;
drop function witan_erase_data_key(text, text, text, timestamptz, text, text);
create function witan_erase_data_key(vid text, dek text, scope text, at timestamptz, action text) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  lock table public.erasure_log in exclusive mode;
  if exists (select 1 from public.erasure_log e where (e.version_id = vid) <> (e.dek_id = dek)) then
    return false;
  end if;
  if not exists (select 1 from public.erasure_log e where e.dek_id = dek) then
    if exists (select 1 from public.item_data_keys k where k.dek_id = dek)
       and not exists (select 1 from public.item_data_keys k where k.dek_id = dek and k.scope_id = scope) then
      return false;
    end if;
    insert into public.erasure_log (entry, kind, version_id, dek_id, at, action_id)
      values ((select coalesce(max(e.entry), 0) + 1 from public.erasure_log e), 'version', vid, dek, at, action);
  end if;
  delete from public.item_data_keys k where k.dek_id = dek;
  return true;
end
$$;
revoke all on function witan_erase_data_key(text, text, text, timestamptz, text) from public;
grant execute on function witan_erase_data_key(text, text, text, timestamptz, text) to witan_app;
alter table erasure_log drop column history, drop column scope;
drop table restore_open;
drop table keyring_restores;
