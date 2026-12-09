-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 fix round 1 (Cass B1; REQ-SEC-065 item 2, REQ-CRYPT-123 item 2, #277 item 4 option B): a key that leaves `current` for `retired` takes its
-- `retired_at` from the database clock whatever the role, the local operator's command (the keyring owner) included. Before this, the owner skipped
-- the assignment, so a key rotated by `witan keys rotate` kept a null time, verified for ever and was never destroyed. The other one-way rules stay
-- for the serving role only.
create or replace function witan_signing_keys_one_way() returns trigger language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  if old.state = 'current' and new.state = 'retired' then
    new.retired_at := now();
  end if;
  if current_user <> 'witan_app' then
    return new;
  end if;
  if old.state = 'destroyed' then
    raise exception 'a destroyed signing key does not change';
  end if;
  if old.sealed_private is null and new.sealed_private is not null then
    raise exception 'a signing key private part is not restored';
  end if;
  if old.state = 'retired' and new.state = 'current' then
    raise exception 'a retired signing key does not become current again';
  end if;
  if not (old.state = 'current' and new.state = 'retired')
     and old.retired_at is not null and (new.retired_at is null or new.retired_at > old.retired_at) then
    raise exception 'a retired signing key time does not move later';
  end if;
  return new;
end $$;

-- A key a rotation by the owner left without a time is past its 20 minutes now: it stops verifying and the scheduled destroy removes its private part.
update signing_keys set retired_at = now() - interval '1 day' where state = 'retired' and retired_at is null;

-- Down Migration
create or replace function witan_signing_keys_one_way() returns trigger language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  if current_user <> 'witan_app' then
    return new;
  end if;
  if old.state = 'destroyed' then
    raise exception 'a destroyed signing key does not change';
  end if;
  if old.sealed_private is null and new.sealed_private is not null then
    raise exception 'a signing key private part is not restored';
  end if;
  if old.state = 'retired' and new.state = 'current' then
    raise exception 'a retired signing key does not become current again';
  end if;
  if old.state = 'current' and new.state = 'retired' then
    new.retired_at := now();
  elsif old.retired_at is not null and (new.retired_at is null or new.retired_at > old.retired_at) then
    raise exception 'a retired signing key time does not move later';
  end if;
  return new;
end $$;
