-- 0.58: message retention (docs/RETENTION.md). The owner's policy lives in owner_statements
-- (0026); these indexes keep the retention sweep from scanning whole tables while it holds the
-- write lock: deleting a message sets the foreign keys that point at it to NULL (replies, read
-- markers), and a blob file goes only when no direct message, story or feed post refers to it.
CREATE INDEX IF NOT EXISTS idx_messages_reply_to ON messages(reply_to_id);
CREATE INDEX IF NOT EXISTS idx_read_states_last_read ON read_states(last_read_message_id);
CREATE INDEX IF NOT EXISTS idx_dm_attachments_blob ON dm_attachments(storage_path);
CREATE INDEX IF NOT EXISTS idx_story_media_blob ON story_media(storage_path);
CREATE INDEX IF NOT EXISTS idx_feed_posts_blob ON feed_posts(storage_path);
