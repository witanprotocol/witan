-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 12: signing key rotation and revocation by an admin or the local operator (REQ-ADM-071, REQ-SEC-065 items 2 and 3, REQ-SEC-067,
-- REQ-CRYPT-114, REQ-CRYPT-123 items 2 and 5; #277 item 4 option B; Cass R2-I2, R3-N1). No new column: the scheduled destroy uses `retired_at` and
-- `private_destroyed_at`, and the app role's grants of 0001 (insert; update of state, sealed_private, retired_at, private_destroyed_at) are already exact.

-- At most one current key: of two concurrent rotations the second insert is refused. On the column, not on an expression: the keyring holds no unique
-- index on an expression (TC-CRYPT-034 (c) refuses any, since a name-derived one cannot be told apart).
create unique index signing_keys_one_current on signing_keys (state) where state = 'current';

-- The key states are one-way for the serving credentials: a destroyed key never changes, a private part never comes back, a state never moves
-- backward, and a retired key's time never moves later (which would keep it verifying longer). A key that leaves `current` for `retired` takes its
-- `retired_at` from the database clock (R3-N1), so the 20 minute bound of the verifier counts from the server's own time of the change.
create function witan_signing_keys_one_way() returns trigger language plpgsql set search_path = pg_catalog, pg_temp as $$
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
create trigger signing_keys_one_way before update on signing_keys for each row execute function witan_signing_keys_one_way();

-- Down Migration
drop trigger signing_keys_one_way on signing_keys;
drop function witan_signing_keys_one_way();
drop index signing_keys_one_current;
