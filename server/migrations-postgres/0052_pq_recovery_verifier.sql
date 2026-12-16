-- The post-quantum recovery proof key's public half (skwod_crypto::backup::recovery_verifier_pq),
-- next to the classical verifier of the same recovery key. Nullable: a key set by an older app
-- has none until the next backup upload adds it.
-- (Number 0052: 0051 is the hybrid device identity.)
ALTER TABLE backup_keys ADD COLUMN verifier_pq BYTEA;
