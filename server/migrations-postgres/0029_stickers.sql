-- 0.57: custom stickers.

-- A skwod's custom stickers. Each is sealed by a member's app under the skwod's space key (the
-- key that protects its name), bound to the skwod and to the sticker's id. The host stores the
-- ciphertext only: it cannot read a sticker's picture, its name or who added it, so none of that
-- is a column here. Who may add or remove one is the host's to enforce (Manage Server).
CREATE TABLE server_stickers (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  sticker_ciphertext BYTEA NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE INDEX idx_server_stickers_server ON server_stickers(server_id, created_at);
