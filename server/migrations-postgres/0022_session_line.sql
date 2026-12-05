-- Build 52: a sign-out ends the tokens a session replaced that are still in their grace
-- (`auth::sign_in_line`), found by the token they were replaced by.
CREATE INDEX idx_sessions_successor ON sessions(successor_hash);
