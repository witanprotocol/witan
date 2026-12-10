-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 r1 item 17 (Uma M1): the name a client's metadata document gives (`client_name`), kept on its registry entry at each code redemption so the admin
-- page can tell two agents apart. Class M (REQ-CRYPT-013): the agent chose it and publishes it in its own public document, and every page shows it marked
-- as the agent's own choice next to its document address (REQ-PRIN-013). Null when the document gives no name, and for a pre-registered client, whose
-- name is in `oauth_clients`. A change of the name raises the entry's generation, so a form loaded under the earlier name goes stale (REQ-SEC-049).
alter table agents add column client_name text check (char_length(client_name) between 1 and 100);
comment on column agents.client_name is 'class M: the client_name of the client''s own metadata document, as it last gave it (REQ-PRIN-013, BP-39)';

drop trigger agents_generation on agents;
create trigger agents_generation before update of status, auth_method, redirect_hosts, level, registration, client_name on agents for each row
  when (old.status is distinct from new.status or old.auth_method is distinct from new.auth_method or old.redirect_hosts is distinct from new.redirect_hosts
        or old.level is distinct from new.level or old.registration is distinct from new.registration or old.client_name is distinct from new.client_name)
  execute function witan_bump_generation();

-- Down Migration
drop trigger agents_generation on agents;
create trigger agents_generation before update of status, auth_method, redirect_hosts, level, registration on agents for each row
  when (old.status is distinct from new.status or old.auth_method is distinct from new.auth_method or old.redirect_hosts is distinct from new.redirect_hosts
        or old.level is distinct from new.level or old.registration is distinct from new.registration)
  execute function witan_bump_generation();
alter table agents drop column client_name;
