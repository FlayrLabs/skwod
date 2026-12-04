-- Next version: where this account has read each conversation, for its OWN other devices
-- (`reads.v1`, docs/SECURITY.md → "Read markers between our own devices"). One sealed blob per
-- device, written by that device over its signed-in session (last writer wins) and read by the
-- account's devices on their normal sync. Sealed under the account key (only the account's
-- devices hold it) and padded: the host stores ciphertext it cannot read. It never wakes anyone.
ALTER TABLE user_devices ADD COLUMN reads_ciphertext BYTEA;
ALTER TABLE user_devices ADD COLUMN reads_updated_at BIGINT;
