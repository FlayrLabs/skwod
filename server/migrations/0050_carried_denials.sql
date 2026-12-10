-- 0.56.3 build 73: what keeps a member out of something in a channel, held outside the channel's
-- override list. Leaving (a kick, ban or leave) moves every denial on them here: their own
-- overrides' and the ones their roles made, which would otherwise go with the roles. So leaving
-- and rejoining sheds nothing, no cap can refuse a removal, and nobody who left uses up a
-- channel's overrides. On rejoin they become overrides again where there is room; the host
-- applies what does not fit after every override. One row per member and channel.
-- (Number 0050: 0026-0031, 0035 and 0036-0044 belong to release/skwod-0.57.)
CREATE TABLE carried_denials (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  deny INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (server_id, user_id, channel_id)
);

-- Those who left before this: their overrides (kept on the channel until now) move here, what
-- they denied (the first by id is the one that applied); what they allowed is dropped.
-- (Joined to what the new rows refer to: a row whose account or skwod is gone moves nowhere.)
INSERT INTO carried_denials (server_id, user_id, channel_id, deny, created_at)
SELECT c.server_id, o.user_id, o.channel_id, o.deny, o.updated_at
FROM channel_permission_overrides o
JOIN channels c ON c.id = o.channel_id
JOIN servers s ON s.id = c.server_id
JOIN profiles p ON p.id = o.user_id
WHERE o.user_id IS NOT NULL AND o.deny <> 0
  AND NOT EXISTS (SELECT 1 FROM server_members m WHERE m.server_id = c.server_id AND m.user_id = o.user_id)
  AND NOT EXISTS (SELECT 1 FROM channel_permission_overrides e WHERE e.channel_id = o.channel_id AND e.user_id = o.user_id AND e.id < o.id);
DELETE FROM channel_permission_overrides
WHERE user_id IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM channels c JOIN server_members m ON m.server_id = c.server_id
    WHERE c.id = channel_permission_overrides.channel_id AND m.user_id = channel_permission_overrides.user_id);
