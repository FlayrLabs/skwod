# Message retention (design, 0.58)

Status: built for 0.58 (server, core, Apple app), behind the 0.58 security review. As built: the owner
statements table of `0026` holds the policy, and migration `0035_retention_indexes` adds the
indexes the sweep's deletes need (replies, read markers, blob references); the accepted statement lives in the
existing owner-statement section `0xA8`; a policy a device accepted stays in force if the host
stops serving it (so a withheld newer statement also keeps a shorter one in force; see
`SECURITY.md`). Not yet: carrying accepted statements in the key backup and the device-link
bundle.

**In one sentence:** the owner of a skwod can choose how long its messages are kept, and after that
time they are deleted from the host and from every member's device.

## Today

- The core has `purge_server_messages(server_id, older_than_ms)`: a **one-shot** purge of every
  channel message of a skwod older than the cutoff, from the host only. It needs Manage Server and
  a device signature (op `purge-messages`). No app calls it.
- It deletes the rows and their attachment blobs on the host. It does **not** touch any device:
  invariant 8 ("nothing the server alone says deletes what this device holds") means a device
  keeps every message it already has. A device that syncs later simply does not receive the
  purged rows.
- There is no standing policy: nothing runs again tomorrow.
- The host's own snapshots (`<data>/snapshots`, SQLite) keep deleted rows for up to 7 days (30 for
  the copy taken before a migration). Operator backups keep them as long as the operator keeps
  the backup.

## Design

### The policy

- One policy per skwod: **Off** (the default), or keep messages for **1 day, 7 days, 30 days,
  90 days or 1 year**. Free-form values are not offered; the wire carries milliseconds so the
  list can change later.
- It covers the skwod's **channel messages**, including feed posts, comments and likes, game
  moves, their reactions and their attachments. Stories already expire after 24 hours.
- It does **not** cover direct messages or group conversations. They live in the sealed mailbox,
  which the host already empties when a device acknowledges an envelope (30 days at most when
  undelivered). Disappearing direct messages are a separate, later feature.
- **Who sets it: the skwod's owner only.** The setting has to delete copies on other people's
  devices, and the only person every device already trusts to clear a channel is the pinned owner
  (`ChannelClear`, build 45). A moderator with Manage Server can still run the existing one-shot
  purge on the host; that never reaches devices.
- **Lowering** the time deletes more at the next sweep. **Raising** it, or turning it off, brings
  nothing back.

### Owner statements (shared with channel delete and bots)

A device must be able to check that the owner, and not the host, set the policy, including a device
that was offline when it changed and a member who joins later. A sealed message to every member's
devices (the `ChannelClear` pattern) misses both: "a device that never receives the sealed message
keeps its copy". So the policy is an **owner statement**: a small record signed by one of the
owner's devices, stored by the host, and checked by every client.

```
statement = {
  v: 1,
  kind: "retention",          // also "channel-delete" (CHANNEL-RENAME-DELETE.md), "bots" (BOTS.md)
  server_id,                  // the skwod
  object: "",                 // the channel id for "channel-delete"; empty here
  body,                       // kind-specific, canonical JSON: {"max_age_ms": 2592000000} or {"max_age_ms": 0}
  seq,                        // strictly increasing per (server_id, kind, object), chosen by the signer
  at,                         // the signer's clock, ms
  device_id                   // the owner's device that signed
}
signature = Ed25519/XEdDSA by that device's identity key over
  "skwod-owner-statement-v1" ‖ len-prefixed fields above, in that order
```

- **Who may sign.** Only a device that this device holds as the pinned owner's chain-verified
  device (the same rule the owner pins and member approvals use, ADR-012). Anything else is
  ignored. A statement from an owner device that has since been removed or tombstoned is ignored.
- **Newest wins.** For each `(server_id, kind, object)` a client keeps the highest `seq` it has
  accepted, persists it (state section, see the registry in the plan), and refuses any statement
  with a lower or equal `seq`. The host can withhold a newer statement (delay) but cannot serve an
  older one again (rollback). A statement dated more than 10 minutes in the client's future is
  refused, so a bad clock cannot lock in a far-future `at`.
- **Where it lives.** The host stores the latest statement per `(server_id, kind, object)` in a
  new table and serves it to members. It checks the signature itself too (as it checks device
  signatures today) and refuses one that is not from the owner's current device, but clients never
  rely on that check.
- **Freshness on join.** A new member's first sync of a skwod reads the current statements before
  it shows history, so it never keeps what the policy has already expired.

### What the host does

- `PUT /api/servers/:id/retention` with the statement. Owner only, device-signed (op
  `retention-policy`, over the statement bytes). Stores it, applies the new age at once, and
  publishes `retention_changed` on `server:<id>`.
- `GET /api/servers/:id/retention` returns the statement (or nothing). Any member.
- The retention sweep (`retention.rs`, every 5 minutes) gains a step: for every skwod with a
  policy, delete channel messages whose `created_at` is older than `max_age_ms`, their reactions
  and attachment links, and the blobs nothing else references. Batched (at most N rows per
  skwod per sweep) so a first run on a large skwod does not hold the write lock.
- The existing one-shot `POST /api/servers/:id/purge` is unchanged.

### What a device does

- On `retention_changed`, at each sync of the skwod and at launch: fetch and check the statement.
- A row is removed from the device when **its local first-seen time plus `max_age_ms`** has
  passed. "First seen" is when this device stored the row (a new cache column; rows already in the
  cache take the migration time, so turning on a policy never deletes on the first day more than
  the policy says).
- So a device can keep a copy up to one period longer than the host (it counts from when it
  received the row), and rows already on a device when a policy is first set get a full period
  from that day. The owner's setting screen says so.
- A row that arrives already older than `max_age_ms` by the host's `created_at` (history paging,
  a late catch-up, a history transfer) is **not stored at all**.
- Why first-seen and not the host's `created_at` for deleting: `created_at` is the host's claim. If
  devices deleted by it, a host could backdate rows and make a device delete what it holds, which
  invariant 8 forbids. Using the device's own time, the most a dishonest `created_at` can do is make
  a device skip storing a new arrival. That is the same as the host withholding it, which it can
  always do.
- What goes: the message row, its reactions, cached link-preview data inside it, the decrypted
  attachment files in the app's cache, and search-index entries. Notifications already shown are
  not recalled (the system owns them).
- The app shows the policy in the skwod's header info ("Messages are deleted after 30 days") and
  writes one system row into each channel when it changes ("<Owner> set messages to be deleted
  after 30 days"). The row's text comes from the device, not from the host.

## Threat model

- **Defends against:** a member's device keeping a skwod's history longer than the owner chose,
  through neglect (it is automatic) and through a host that serves old rows (they are refused at
  arrival). A host or a non-owner manager cannot set, change or replay a policy that devices obey.
- **Does not defend against:** a member who copies, screenshots or exports before deletion; a
  modified or very old app that ignores the policy; the host keeping its own copy of the
  ciphertext (it is unreadable to the host, but the host can keep it); host snapshots and backups
  until they roll over; notifications already delivered.
- **Denial of service:** a host can withhold a newer policy (devices keep the older, longer one)
  or drop the statement entirely (devices keep everything). It cannot make a device delete early.
- **Owner key loss:** if every owner device is lost, nobody can change the policy until the owner
  restores or resets. A reset owner device is a new identity: members accept it the way they
  accept any key change, and only then do its statements count.

## What the host learns

Nothing new about content. It learns the policy itself (it must, to enforce it), when the owner
changed it, and which owner device signed. It already knew message ages and sizes.

## Wire and storage changes

- **Server:** migration `0026_owner_statements` (number per the plan's registry): table
  `owner_statements(server_id, kind, object, seq, body, at, device_id, signature, stored_at)`,
  primary key `(server_id, kind, object)`. Routes `GET`/`PUT /api/servers/:id/retention`.
  Realtime `retention_changed { server_id }`. Signed op `retention-policy`. Sweep step as above.
  Deleting a skwod deletes its statements.
- **Core state:** a new tagged section for accepted statements `(server_id, kind, object) → seq,
  body`, also carried in the key backup so a restored device does not accept a rolled-back policy.
- **Cache:** a `first_seen_at` column on message rows (SQLCipher cache migration), and an index on
  `(scope, first_seen_at)` for the purge.
- No new `Content` variant: nothing is sent pairwise.

## FFI changes

Additive only.

| Function / type | What it does |
|---|---|
| `RetentionPolicy { max_age_ms: i64, set_at: i64, set_by_device: String }` *new record* | The checked policy; `max_age_ms = 0` is Off. |
| `SkwodClient.retention_policy(server_id) -> RetentionPolicy?` *new* | Fetch and check the owner statement. `None`: none set, an older host, or no valid statement. |
| `SkwodClient.set_retention_policy(server_id, max_age_ms)` *new* | Owner only. Builds, signs and sends the statement (refused locally if this account is not the pinned owner). |
| `SkwodClient.apply_retention(server_id) -> u32` *new* | Run the local purge now; returns rows removed. The core also runs it after every sync of the skwod, so apps call this only at launch. |
| `purge_server_messages` | Unchanged. |

## Migration and older clients

- **Older hosts** answer 404: the app hides the setting and shows nothing.
- **Older apps** (including any Android build that has not taken the request) keep their history
  and do not show the policy. The host still deletes its copies, so older apps stop receiving old
  rows. The owner's setting screen says so plainly: "Members on older versions of Skwod keep
  messages on their own devices until they update."
- **A newer app on an older host** cannot set the policy (404).
- The one-shot purge remains for both.

## Test plan

- Core: a statement from a non-owner device, from a removed owner device, with a bad signature,
  with a lower `seq`, or dated more than 10 minutes ahead is refused; a valid one is persisted and
  survives restart and backup restore.
- Core: rows past first-seen + age are removed with reactions and search entries; a row older than
  the age by `created_at` is refused at arrival (history page, catch-up, history transfer import);
  a backdated `created_at` on a fresh row never removes a held row.
- Server: only the owner, device-signed, can `PUT`; the sweep deletes rows, reactions, links and
  unreferenced blobs, in batches, on SQLite and Postgres; a blob still linked elsewhere is kept.
- Server: deleting a skwod deletes its statements; `retention_changed` reaches members only.
- Live: two clients and a real server, owner sets 1 day, clock moved forward, both devices and the
  host lose the rows; a third member joining afterwards never stores them.
- Apps: the setting is shown to the owner only; the info line and the system row; older-host 404
  hides the setting.
