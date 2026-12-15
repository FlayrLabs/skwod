-- 0.57: a bot signs itself back in (docs/BOTS.md "Session upkeep"). A bot has no password: when
-- its session runs out it asks for a one-time challenge and answers it with a signature by its one
-- device's identity key (device op `bot-login`). Each challenge is single use and short lived.
CREATE TABLE bot_login_challenges (
  nonce TEXT PRIMARY KEY,
  bot_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_bot_login_challenges_bot ON bot_login_challenges(bot_id);
