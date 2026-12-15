-- 0.58: bound channel names (docs/CHANNEL-RENAME-DELETE.md "Rename"). A rename by a newer app
-- writes both the legacy name (name_ciphertext, the form older apps read) and this one, sealed
-- under the space key with AAD "skwod/channel-name-v2|<server_id>|<channel_id>", so a host can
-- no longer show one channel's name on another. Opaque to the host, like every name.
ALTER TABLE channels ADD COLUMN name_v2_ciphertext BYTEA;
