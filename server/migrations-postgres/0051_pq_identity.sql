-- Hybrid post-quantum device identity (skwod_crypto::pq): an ML-DSA-65 + ML-KEM-1024 key per
-- device next to its libsignal identity key, and optional ML-DSA co-signatures next to the
-- XEdDSA signatures the server already stores. Every column is nullable: a client that sends
-- none of them is served exactly as before.
-- (Number 0051: 0026-0031, 0035 and 0036-0044 belong to release/skwod-0.57, 0050 to 0.56.3.)
ALTER TABLE user_devices ADD COLUMN pq_identity BYTEA;              -- encoded PqPublic
ALTER TABLE user_devices ADD COLUMN pq_bind BYTEA;                  -- self-binding to identity_key and account
ALTER TABLE user_devices ADD COLUMN link_pq_sig BYTEA;              -- co-signature of link_sig
ALTER TABLE user_devices ADD COLUMN signed_prekey_pq_sig BYTEA;     -- co-signature of signed_prekey
ALTER TABLE user_devices ADD COLUMN kyber_last_resort_pq_sig BYTEA; -- co-signature of kyber_last_resort

-- One-time Kyber prekeys uploaded as a batch: a hash tree over (key id, public key) whose root
-- and leaf count the device co-signs once. Each key keeps its index and sibling path.
CREATE TABLE pq_kyber_batches (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  root BYTEA NOT NULL,
  key_count BIGINT NOT NULL,
  pq_signature BYTEA,
  created_at BIGINT NOT NULL,
  UNIQUE (user_id, device_id, root)
);
ALTER TABLE one_time_prekeys ADD COLUMN pq_batch_id TEXT;
ALTER TABLE one_time_prekeys ADD COLUMN pq_index BIGINT;
ALTER TABLE one_time_prekeys ADD COLUMN pq_path BYTEA;             -- concatenated 32-byte hashes

-- Link and QR pair requests relay these opaquely between the two devices.
ALTER TABLE device_link_requests ADD COLUMN pq_public BYTEA;
ALTER TABLE device_link_requests ADD COLUMN proof_v2 BYTEA;
ALTER TABLE device_link_requests ADD COLUMN approval_pq_sig BYTEA;
ALTER TABLE device_link_requests ADD COLUMN approver_pq_public BYTEA;
ALTER TABLE device_link_requests ADD COLUMN approval_mac_v2 BYTEA;
ALTER TABLE device_pair_requests ADD COLUMN pq_public BYTEA;
ALTER TABLE device_pair_requests ADD COLUMN proof_v2 BYTEA;
ALTER TABLE device_pair_requests ADD COLUMN approval_pq_sig BYTEA;
ALTER TABLE device_pair_requests ADD COLUMN approver_pq_public BYTEA;
ALTER TABLE device_pair_requests ADD COLUMN approval_mac_v2 BYTEA;

-- Co-signatures of stored signed records.
ALTER TABLE member_approvals ADD COLUMN pq_signature BYTEA;
ALTER TABLE owner_statements ADD COLUMN pq_signature BYTEA;
ALTER TABLE bot_approvals ADD COLUMN pq_signature BYTEA;
