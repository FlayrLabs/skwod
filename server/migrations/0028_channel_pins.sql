-- 0.58: pinned messages (docs/THREADS-PINS-REPLIES.md "Pinned messages"). The host learns which
-- message ids are pinned in a channel, by whom and when; never what they say. At most 50 per
-- channel (checked by the route). A pin goes with its message and with its channel; a deleted
-- (tombstoned) message is unpinned by the delete route. The pinner's account going away keeps
-- the pin, unattributed.
CREATE TABLE channel_pins (
  channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  pinned_by TEXT REFERENCES profiles(id) ON DELETE SET NULL,
  pinned_at INTEGER NOT NULL,
  PRIMARY KEY (channel_id, message_id)
);
CREATE INDEX idx_channel_pins_message ON channel_pins(message_id);
