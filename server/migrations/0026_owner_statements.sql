-- 0.58: owner statements (docs/RETENTION.md "Owner statements", docs/CHANNEL-RENAME-DELETE.md).
-- A small record signed by one of the skwod owner's devices ("skwod-owner-statement-v1"), stored
-- here and checked again by every client against the owner it has pinned. The host keeps only
-- the latest per (server, kind, object): it can withhold a newer one, never serve an older one
-- that a client already moved past (clients keep the highest seq they accepted). For a
-- "channel-delete" statement `object` is the deleted channel's id; there is deliberately no
-- foreign key to channels, since the channel is gone once its statement is stored.
CREATE TABLE owner_statements (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  object TEXT NOT NULL,
  seq INTEGER NOT NULL,                  -- strictly increasing per (server, kind, object), the signer's
  body TEXT NOT NULL,                   -- the signed, canonical JSON body, exactly as signed
  at INTEGER NOT NULL,                   -- the signer's clock (unix ms)
  device_id TEXT NOT NULL,              -- the owner's device that signed
  signature BLOB NOT NULL,              -- XEdDSA by that device's identity key
  stored_at INTEGER NOT NULL,
  PRIMARY KEY (server_id, kind, object)
);
