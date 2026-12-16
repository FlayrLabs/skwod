# Message history for a newly added device (design, refreshed for 0.59)

Status: **built for 0.57** (branch `feat/skwod-history`, behind its own security review). First
written for build 51; refreshed in December 2026. The section "As built" below says where the
build differs from the design that follows it, and why; where they disagree, "As built" is right.

**In one sentence:** when you add a new phone, tablet or Mac to your account, your other device can
send it your message history, encrypted so only the new device can open it.

## As built (0.57)

- **Who starts it.** The approving device's switch ("Also send my message history", on by
  default, 90 days; 30 days and everything as choices) ARMS that device for 30 minutes
  (`arm_history_transfer`) and remembers which siblings it had. The newly linked device sends an
  automatic `HistoryRequest` to its siblings (`finish_link`, at most three times in 30 minutes).
  Only the armed device answers, and only for the device whose approval it armed: the arm is
  bound to the identity key that approval signed, so another device linked in the same 30
  minutes gets nothing automatically. A request from Settings ("Get history from <device>") always asks that device's
  user (notice `history_request`; `offer_history` / `decline_history_request`). So every offer
  answers a request the new device made: an offer it did not ask for is dropped. (This replaces
  "or one that started within 10 minutes of its own link": a large export takes longer than that.)
- **Three sealed variants, not two:** `HistoryRequest { request_id, window_days, auto }`,
  `HistoryOffer { v, request_id, transfer_id, epoch, manifest, archive_key, chunks }` and
  `HistoryStatus { id, status }` (imported, declined, cancelled, failed), so the approving device
  can show "Done", "Declined" and "Try again", and a cancel on either side reaches the other.
- **Chunk binding.** The export streams (one chunk read, sealed and uploaded at a time; nothing is
  written to disk), so the chunk count is not known when the first chunk is sealed. The manifest
  is fixed at the start (transfer id, request id, from device, to device, range, time); the AAD is
  `skwod/history-v1|<transfer id>|<chunk index>|<last 0/1>|<sha256 of manifest>`, and the sealed
  offer lists every chunk's blob id, sealed length and SHA-256. The last chunk ends with an `End`
  record naming the row count. A moved, reordered, dropped, added or truncated chunk is refused
  before or when it is opened. Chunks are sized to the host's per-file limit (at most 8 MiB) and
  padded to 1 MiB buckets (64 KiB under a 2 MB limit).
- **No download tokens, no server change.** Both devices are the same account, so the chunks are
  uploaded WITHOUT a download token and fetched and deleted over the new device's own session
  (`GET` / `DELETE /api/blobs/:id`, owner only). A token blob is never swept by the host (the
  sweep keeps everything with a token), so the design's tokens would have left up to 200 MB on
  the host for good whenever a transfer did not finish; a token-less, unattached blob is removed
  by the existing 24-hour sweep. The cost: the host sees the download come from the account's
  session (it already knows both devices are that account's). No migration was needed.
- **Approving device offline.** The export stops with an error (an export a crash or a kill left
  half-done is marked failed at the next run) and the user can "Try again"
  (`retry_history_transfer`) while the new device's request is younger than 24 hours; blobs of a
  stopped export are deleted (the sweep is the backstop). A failed import leaves the request open
  for that retry. An offer the new device cannot take (another import running, the day's limit,
  an answered request) is answered "failed", and an export nobody answers is given up after a
  day, so the approving device never waits forever. Once the offer is sent, the new device
  needs only the host: it resumes after a restart from the next chunk and waits while offline.
- **Retention (merged in `release/skwod-0.57`).** Every row carries `first_seen_at`: when the
  SENDING device first stored it. Both sides leave out a channel row that is past the skwod's
  period (as this device has it in force) by its `created_at` or its `first_seen_at`, so a
  transfer never brings back what the policy removed. An imported row keeps the sender's
  `first_seen_at` (never later than the import) as its own, so it expires on the new device
  when the original does on the old one, never a full period later. (Stamping it with the time
  of the import instead would keep copied history up to one period longer than the owner's
  policy allows.) Direct conversations have no retention.
- **Unread state.** Transferred rows never raise notifications or DM events. Read markers are the
  apps' (`reads.v1`, synced from the other devices); a conversation with no marker on a device
  shows nothing as unread, and a synced marker applies to transferred rows as to any other.
- **System rows are not transferred** (each device writes its own); undecryptable placeholders,
  `aux:` game state, held messages (never in the cache) and rows from blocked users are left out.
  Channels: only those the host lists as readable now, placed in that skwod on the device, and
  not deleted by an owner statement (asked of the host afresh on both sides, so a "Removed
  channel" copy is not sent and an offer that arrives before the new device has its channel
  listing does not drop everything).

## Why a newly added device sees no older messages

- **Channels.** Messages use libsignal sender keys, one chain per (channel, sender device). A new
  device gets each sender's distribution at its *current* chain position. libsignal cannot
  derive earlier keys from it, so older ciphertext fails to decrypt. `channel_page` skips those
  rows without a placeholder because they predate `first_key_at`. Resends are deliberately
  fenced to messages sent after the requester got the key (`on_retry_request`).
- **Direct messages.** Each message is sealed per recipient device when it is sent. A device that
  did not exist then never got an envelope. The host's DM history endpoint is unused.
- **What already transfers.** Sibling sync (build 49) carries the contact book, verifications and
  avatars; the link bundle carries siblings, the account key, space keys and owner pins. Read
  markers sync through each device's read slot. Messages are the missing piece.

## Goal

When the user approves a new device (typed code or QR), the approving device offers **"Also send my
message history"**: on by default, the last 90 days (choices: 30 days, 90 days, everything),
capped by size. It seals that history to the new device. The host relays and stores only
ciphertext. The transfer is bound to the approved pairing and limited in size.

## Design

1. **Trigger.** On the approving device, after `approve_device_link` or `approve_pair` succeeds
   and the new device is a verified sibling (`refresh_siblings` → `device_linked`). Or on the new
   device's `HistoryRequest` (below), if the user chose to transfer and no transfer has completed
   for that sibling. The new device can also ask any of its verified siblings later from
   Settings ("Get history from <device>"), which that sibling's user must approve.
2. **Export (approving device, core).** Read the local decrypted cache for every `channel:<id>`
   and `dm:<id>` scope this device holds, newest first, within the chosen window. Leave out:
   - channels the account can no longer read (the latest listing says `can_read: false`), channels
     removed by an owner statement, and channels kept only as "Removed channel" copies;
   - rows older than the skwod's retention policy (`RETENTION.md`): a transfer never brings back
     what the policy has removed;
   - rows from blocked users, rows held because a contact's key change is undecided (build 55),
     undecryptable placeholders, and game state (`aux:` scopes);
   - deleted messages, except as tombstones (so the new device does not later show them from a
     resend).

   Each row carries scope, message id, author id, author device id, created_at, the device's own
   first-seen time, flags (system, edited, deleted, reply_to, thread root), the body, and the
   reactions this device holds for it. Attachments travel as their existing encrypted descriptors
   (blob id, key, digest, download token); blobs are not copied. Stop at **20 MB per conversation**
   and **200 MB in all** (defaults). The format is versioned and length-prefixed, not bare
   postcard, so a later version can add fields.
3. **Encrypt.** A fresh random 32-byte archive key. The archive is split into chunks of at most
   16 MiB, each padded to a 1 MiB bucket and sealed with AEAD under the archive key. AAD:
   `skwod/history-v1|<transfer id>|<chunk index>|<chunk count>|<sha256 of manifest>`.
4. **Relay.** Upload the chunks as blobs with **download tokens** (the direct-message attachment
   path): the host links them to the uploader's account only, and the new device fetches them
   without a session. Unreferenced blobs are swept after 24 hours as now; the new device deletes
   them after import (`DELETE /api/blobs/:id` with the token's right, a small server addition).
5. **Bind to the pairing.** Send `Content::HistoryOffer { transfer_id, manifest_hash, chunks:
   [(blob id, token)], archive_key, window, totals }` over the sealed sibling channel. The new
   device accepts an offer only from a current, verified, non-tombstoned sibling at the current
   account-key epoch; only for a transfer it asked for (`HistoryRequest { request_id, window }`)
   or one that started within 10 minutes of its own link; and only once per transfer id.
6. **Import (new device, core).** Download, check each chunk's AAD and the manifest hash, then
   insert rows with `insert_message_if_absent`. Rules:
   - drop rows for conversations and channels this device is not a member or reader of now;
   - drop rows older than any retention policy it holds, and rows from users it has blocked;
   - a row it later receives normally is kept as received; a transferred row never replaces a
     received one;
   - transferred rows are marked "from <device name>" and are never used as proof of anything
     (they do not pin keys, approve members, confirm channel placements, or count as the
     author's own words for a clear or deletion);
   - one system row per conversation says how far back the history reaches.
7. **Limits and abuse.** Hard caps on archive size, row count, rows per scope and per-row body
   (`MAX_TEXT`). One active transfer per sibling, at most 3 per day. Import runs in the
   background with progress; a failure keeps what was imported and offers "Try again" on the
   approving device.
8. **UI.**
   - Approving device: the "Also send my message history" switch on the approve screen, the range,
     an estimated size, and progress.
   - New device: "Getting your history from <device>…" with progress and Skip.

## Threat model

- **Defends against:** the host reading history (archive key travels only over the sealed sibling
  channel); the host injecting an archive or a chunk (AAD binds every chunk to the transfer and the
  manifest, and the manifest hash travels sealed); replaying an old transfer to another device or
  twice (transfer id, once, only to a current sibling at the current epoch); a removed device
  receiving history (it is no longer a sibling and lost the account key).
- **Does not defend against:** a device that the user wrongly approved (a forged QR's residual,
  `SECURITY.md` → "Adding a device by QR") receiving history. The approve screen already names the
  host and account; the history switch sits on that same screen, so the same decision covers it.
  Also not: a compromised approving device (it holds the history anyway).
- **Privacy rules carried over:** a transfer cannot widen what the new device could read on its own
  account: channels it cannot read now, blocked people, held keys and expired retention are all
  left out on both sides.
- **What a transferred row cannot do:** prove authorship. It is the approving device's statement of
  what it decrypted, so it is shown as history and never used by the trust rules.

## What the host learns

The number of chunks and each one's padded size, and that this account uploaded them at that time;
later, that the same account (from the new device's session) downloaded and deleted them. It
already knows a device was added. The sealed request, offer and status messages look like any
other sealed message between the account's devices. It does not learn which conversations, how
many messages, or any content.

## Wire and storage changes

- **Sealed:** `Content::HistoryRequest`, `Content::HistoryOffer`, `Content::HistoryStatus`, appended
  after `SiblingSyncAck` (the plan's registry). Older builds drop all three.
- **Server:** none (see "As built").
- **Core state:** section `0xBB`: the arm, this device's requests, requests made of it, export and
  import jobs (an import resumes from its next chunk), accepted transfer ids, the per-day log.
- **Cache:** a `transferred_from` column on message rows (added where missing). A row received
  normally replaces a transferred one; a transferred row never replaces anything.

## FFI changes

Additive; the table as built is in `FFI-CHANGES.md` ("0.57: history transfer").

## Migration and older clients

- An older sibling neither offers nor answers: the new device simply starts empty, as today.
- An older new device drops `HistoryOffer`; the approving device's transfer stays "waiting" and
  its blobs are swept after 24 hours.
- Works with any host that has the blob store (every supported host).

## Test plan

- An offer from a non-sibling, a tombstoned sibling or an older epoch is ignored.
- A chunk moved between transfers fails its AAD; truncated, reordered or extra chunks are refused;
  a manifest hash mismatch refuses the whole transfer.
- Caps enforced (size, rows, per scope, per row); a second transfer within the limit is refused.
- Export leaves out unreadable channels, removed channels, retention-expired rows, blocked users,
  held messages and `aux:` scopes; import drops the same on its side.
- Import is idempotent and never replaces a received row; transferred rows never pin, approve,
  confirm placement or authorize a clear.
- Two devices against a real server: link, transfer, history present on the new one; interrupted
  import resumes.
- Out of scope, as before: history for a device restored from a recovery key (it has its own
  path), and server backups of history (never: the host stores ciphertext only, with no history
  keys).
