-- 0.56.3: a role made without a position (every role the apps made) was stored at position 0,
-- the rank of a member who holds no role. Acting on a member or role needs a strictly higher
-- rank, so its holders could never kick, ban or manage roles, whatever the owner granted them.
-- New roles now default to position 1 (the lowest ranked position). Here, in every server that
-- has a non-default role at position 0, EVERY non-default role moves up by one: the roles at 0
-- gain a rank and the order between all of them is kept (position also orders which role's
-- channel overrides apply last, so no two roles that were apart may become level). The default
-- (@everyone) role keeps position 0. A server with a role at the top of the range is left as it
-- was (moving it would reach the administrators' rank).
UPDATE roles SET position = position + 1
WHERE is_default = 0
  AND server_id IN (SELECT server_id FROM roles WHERE is_default = 0 AND position = 0)
  AND server_id NOT IN (SELECT server_id FROM roles WHERE position >= 9223372036854775805);
