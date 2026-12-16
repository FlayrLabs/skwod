-- Post-quantum mailbox keys (skwod_crypto::mailbox): an ML-KEM-1024 key per device, next to its
-- delivery key, signed by its identity key and co-signed by its ML-DSA key. Senders wrap the
-- sealed envelopes they deposit for the device under it; the mailbox stores the wrapped blob as
-- it stores any envelope. Every column is nullable: a device that publishes none is served, and
-- receives unwrapped mail, exactly as before. A re-key clears them.
ALTER TABLE user_devices ADD COLUMN mailbox_key BLOB;             -- encoded record (version, id, time, key)
ALTER TABLE user_devices ADD COLUMN mailbox_key_sig BLOB;         -- XEdDSA by identity_key
ALTER TABLE user_devices ADD COLUMN mailbox_key_pq_sig BLOB;      -- ML-DSA-65 co-signature
ALTER TABLE user_devices ADD COLUMN mailbox_key_created_at INTEGER;  -- the record's own time (newer replaces older)
