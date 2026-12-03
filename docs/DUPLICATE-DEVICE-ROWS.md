# Operator note: duplicate device rows for one identity (servers before 0.53.1)

Before 0.53.1 a restore with the recovery key could seat a SECOND `user_devices` row for an
identity key the account already had (`register_device`, "recovered" admission). It happens
when the backup names an older device id: the re-key answers 404 and the app registers
instead. Each attempt adds a row. A 0.53.1 server refuses such a registration with 409 and
the existing row's `device_id`, and a 0.53.1 app then re-keys that row, which proves the identity
key and the install. A 0.53 app just fails that restore. Rows created before the upgrade stay
until someone removes them.

They do harm in two ways:

- Every sibling device flags them as `unverified_device`. They carry no `linked_by`, and
  nobody vouched for them.
- **Removing one from the Devices screen (or `DELETE /api/e2ee/devices/{id}`) is the wrong
  fix.** That path tombstones the IDENTITY KEY as `removed` on the server, on the removing
  device and on every sibling. The identity is shared with the live row, so the live device
  stops being trusted. The recovery key is also retired as compromised. Remove these rows
  only at the database, as below.

This note is not a migration, and nothing runs it automatically. Back up the database first
(`pg_dump`, or a copy of the SQLite file taken with the server stopped).

## 1. Find them

The same SQL works on SQLite and PostgreSQL.

```sql
-- Accounts with more than one row for the same identity key.
SELECT user_id, identity_key, count(*) AS rows_for_identity
FROM user_devices
GROUP BY user_id, identity_key
HAVING count(*) > 1;

-- The rows of one such (user_id, identity_key), the one to KEEP first.
SELECT device_id, generation, linked_by, created_at, last_active_at, install_hash
FROM user_devices
WHERE user_id = :user_id AND identity_key = :identity_key
ORDER BY generation DESC, last_active_at DESC, created_at DESC;
```

Keep the first row: highest `generation`, then the most recently active. This is the row a
0.53.1 server names in its 409 (`row_of_identity`). The duplicates usually show
`generation = 0`, `linked_by` NULL, a `created_at` a minute or two apart, and a
`last_active_at` close to their `created_at`. If you are unsure which row is live, check
which `device_id` the account's sessions are bound to:

```sql
SELECT device_id, device_generation, count(*) FROM sessions
WHERE user_id = :user_id GROUP BY device_id, device_generation;
```

## 2. Remove each duplicate without a tombstone

This mirrors `purge_device` in `server/src/keydir.rs`, minus the `device_tombstones` insert
and the recovery-key retirement that `delete_device` adds. Run it in one transaction for each
duplicate `:dup` (never the row you keep). It is safest with the server stopped. If the server
must keep running, run it in a single transaction while nobody is restoring on that account.

```sql
BEGIN;
DELETE FROM push_registrations WHERE user_id = :user_id
  AND (device_id = :dup OR session_hash IN (SELECT token_hash FROM sessions WHERE user_id = :user_id AND device_id = :dup));
DELETE FROM sessions WHERE user_id = :user_id AND device_id IS NULL AND token_hash IN
  (SELECT session_hash FROM device_pair_requests WHERE user_id = :user_id AND approver_device_id = :dup AND registered = 0 AND session_hash IS NOT NULL);
DELETE FROM sessions WHERE user_id = :user_id AND device_id = :dup;
UPDATE device_pair_requests SET denied = 1, session_hash = NULL WHERE user_id = :user_id AND approver_device_id = :dup AND registered = 0;
DELETE FROM one_time_prekeys  WHERE user_id = :user_id AND device_id = :dup;
DELETE FROM sealed_envelopes  WHERE user_id = :user_id AND device_id = :dup;
DELETE FROM device_recoveries WHERE user_id = :user_id AND device_id = :dup;
DELETE FROM user_devices      WHERE user_id = :user_id AND device_id = :dup;
COMMIT;
```

Do NOT touch `device_tombstones`, `backup_keys` or the kept row.

## 3. Afterwards

- Siblings drop a row that the listing no longer shows on their next device refresh. A
  0.53.1 client forgets that it had flagged the row. Nothing else changes for the user.
- If someone already removed a duplicate from the Devices screen, the identity is tombstoned
  on the server AND on the devices that heard of the removal. Database surgery cannot undo the
  client-side tombstones. Remove the affected device from the account and link it again as a
  new device. Then save a new recovery key, because the removal retired the old one.
