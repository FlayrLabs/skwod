-- The 5-minute sweep (retention.rs) deletes unfetched mail by age and handed-out one-time
-- prekeys. Neither had an index it could use (mail: (user_id, device_id, seq); prekeys: `used`
-- last in a four-column index), so each pass read both tables whole under the write lock.
CREATE INDEX IF NOT EXISTS idx_sealed_envelopes_created ON sealed_envelopes(created_at);
CREATE INDEX IF NOT EXISTS idx_one_time_prekeys_used ON one_time_prekeys(used) WHERE used = 1;
