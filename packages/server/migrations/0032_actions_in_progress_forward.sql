-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- An action in progress only moves forward (BP-27 fix round 1 item 9, REQ-AUD-020 item 5): a step never goes back and a `complete` row never runs
-- again, whoever updates it. The serving role may update `step`, `state` and `updated_at` only; this trigger closes what that grant leaves, a row
-- set back to `running` (which would run its erasure steps again, or block an account again) or to an earlier step.
create function actions_in_progress_forward_only() returns trigger language plpgsql as $$
begin
  if new.step < old.step or (old.state = 'complete' and new.state <> 'complete') then
    raise exception 'an action in progress only moves forward' using errcode = '23514';
  end if;
  return new;
end $$;
create trigger actions_in_progress_forward_only before update on actions_in_progress for each row execute function actions_in_progress_forward_only();

-- Down Migration
drop trigger actions_in_progress_forward_only on actions_in_progress;
drop function actions_in_progress_forward_only();
