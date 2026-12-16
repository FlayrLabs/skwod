-- 0.57: bots (docs/BOTS.md). A bot is an account (`users.kind = 'bot'`) that belongs to exactly
-- one skwod, made by one of its members, and runs on its maker's machine (`skwod-bot`). The host
-- stores who made it, which setup is pending, the bot device's key proof, and the newest bot
-- approval the creator's device signed. Its channels are the approval's list; what it may do in
-- each is computed live: approval permissions ∩ the creator's permissions there ∩ the bot maximum.
-- A `kind = 'bot'` account without a `bots` row is refused everywhere (fail closed).
ALTER TABLE users ADD COLUMN kind TEXT NOT NULL DEFAULT 'user' CHECK (kind IN ('user', 'bot'));

CREATE TABLE bots (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  creator_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  -- The pending setup: a hash of the creator's code (the host never sees the code), until it is
  -- used or expires.
  setup_id TEXT UNIQUE,
  setup_expires_at INTEGER,
  -- Set once the bot device registered: HMAC under the code over its identity key, for the
  -- creator's app to check before it signs an approval.
  key_mac BLOB,
  registered_at INTEGER,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER
);
CREATE INDEX idx_bots_server ON bots(server_id);
CREATE INDEX idx_bots_creator ON bots(creator_id);

-- The newest approval (highest seq) per bot, exactly as signed.
CREATE TABLE bot_approvals (
  bot_id TEXT PRIMARY KEY REFERENCES bots(user_id) ON DELETE CASCADE,
  approver_device_id TEXT NOT NULL,
  bot_identity_key BLOB NOT NULL,
  channel_ids TEXT NOT NULL,            -- JSON array, sorted, as signed
  permissions INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  at INTEGER NOT NULL,
  signature BLOB NOT NULL,
  creator_mac BLOB,                     -- HMAC under the code over the signing device's key, for the bot
  stored_at INTEGER NOT NULL
);

-- What a session's app understands (comma-separated, e.g. "bots"). Older apps send nothing, and
-- the host leaves bot accounts out of the member lists it serves them.
ALTER TABLE sessions ADD COLUMN capabilities TEXT;
