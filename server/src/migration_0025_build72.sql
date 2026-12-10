-- 0.56.3: a role made without a position (every role the apps made) was stored at position 0,
-- the rank of a member who holds no role. Acting on a member or role needs a strictly higher
-- rank, so its holders could never kick, ban or manage roles, whatever the owner granted them.
-- New roles now default to position 1 (the lowest ranked position); this moves the existing ones
-- there too. The default (@everyone) role keeps position 0.
UPDATE roles SET position = 1 WHERE is_default = 0 AND position = 0;
