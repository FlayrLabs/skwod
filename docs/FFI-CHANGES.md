# FFI surface changes — E2EE protocol v2 (libsignal)

Everything below is `skwod-core`'s UniFFI surface (`SkwodClient` unless marked *free function*).
Names are Rust; Swift/Kotlin get the usual camelCase. Anything not listed is unchanged.

## Removed

| Function | Replacement |
|---|---|
| `encrypt_dm(user_id, device_id, plaintext)` / `decrypt_dm(user_id, device_id, envelope)` | none — raw envelopes are no longer exposed; use `send_dm` / `fetch_dm` |

## Changed behaviour, same signature

| Function | What changed |
|---|---|
| `attach_cache(path, key_hex) -> bool` | Returns `false` also for a device **upgrading from protocol v1** (history + space keys kept, fresh identity). Callers already register on `false`. |
| `register_device() -> String` | Only an account's **first** device. Otherwise throws `CoreError.LinkRequired` → run the linking flow. Throws `CoreError.UpdateRequired` against a pre-libsignal server. |
| `send_dm(conversation_id, user_id, device_id, text)` | Fans out to **every device** of the user (+ synced copy to our verified siblings). `device_id` is a hint. Message id is client-generated. May throw `CoreError.IdentityChanged`. |
| `fetch_dm(conversation_id, user_id, device_id, my_user_id)` | Syncs the sealed mailbox; `user_id`/`device_id`/`my_user_id` are ignored. |
| `share_group_key(channel_id, user_id, device_id)` | Keys **all** devices of that member. Rarely needed: `sync_channel_membership` already keys every device of every member. |
| `provision_member`, `request_provision` | Address every device of the user; `device_id` is a hint. |
| `sync_channel_membership`, `sync_server_membership` | Also distribute our sender key to every member device (incl. verified siblings). Rotation is per holder **device**. |
| `process_control_inbox(my_user_id) -> u32` | Now the sealed-mailbox sync (+ prekey upkeep). Files inbound DMs into the cache. |
| `safety_number(my_user_id, user_id, device_id)` | Signal's numeric fingerprint. Values differ from v1. |
| `voice_keys(channel_id, my_user_id, call_salt)` | `call_salt = None`: pre-join readiness check only (one placeholder entry, or empty ⇒ refuse to join). With a salt: `voice_sync` without participant tracking. Prefer `voice_sync`. |
| `enable_key_backup(passphrase)` | Rejects weak passphrases (< 14 chars, numeric PINs). |
| `restore_key_backup(passphrase)` | Restores identity onto the backed-up device id and re-keys it; v1 backups are refused with an explicit message. |
| `block_user`, `unblock_user` | Also rotate this device's delivery key / maintain the local drop list. |
| `compute_safety_number(local_id, local_identity_key_hex, remote_id, remote_identity_key_hex)` *free* | Takes `"user:device"` ids and libsignal identity keys. |

## Added

| Function | Purpose |
|---|---|
| `set_pinned_server_key(server_public_b64)` | Pin the invite's instance key; the sealed-sender trust root must be signed by it. Call after constructing the client. |
| `take_security_notices() -> [SecurityNotice]` | Drain notices: `identity_changed`, `protocol_upgraded`, `new_device`, `device_linked`, `unverified_device`. |
| `set_peer_verified(user_id, device_id, verified)`, `is_peer_verified(user_id, device_id) -> bool` | Mark a safety number verified. |
| `accept_identity_change(user_id, device_id)` | Unblock sending after a verified peer's key changed. |
| `begin_device_link() -> String` | New device: get the code to display. |
| `complete_device_link() -> String?` | New device: poll; returns the device id once linked. |
| `approve_device_link(code) -> bool` | Existing device: approve the device showing `code`. |
| `pending_device_links() -> u32` | Existing device: are any link requests waiting. |
| `reset_devices(pin: String?) -> String` | Wipe the account's devices and register this one (lost-everything recovery). Needs the registration-lock PIN; without one the first call throws `ResetPending` (7-day hold, cancellable by any existing device) and a later call completes it. |
| `voice_sync(channel_id, my_user_id, call_salt, participant_user_ids) -> [VoiceKey]` | Per-call random keys, sent to participants, rotated when one leaves. |
| `disable_key_backup()` | Delete the server copy. |
| `set_registration_pin(pin: String?, current_pin: String?)` | Set/change/remove the registration-lock PIN (device-signed). A PIN waives the reset hold only after 7 days in place. |
| `encrypt_attachment(plaintext) -> EncryptedAttachment` *free* | Signal's attachment scheme. |
| `decrypt_attachment(ciphertext, key, digest, plaintext_len) -> bytes` *free* | |
| `generate_recovery_key() -> String` *free*, `backup_passphrase_problem(passphrase) -> String?` *free* | Key-backup UX. |
| `e2ee_protocol_version() -> u32` *free* | `2`. |

## Errors

`CoreError` gained `UpdateRequired { detail }`, `IdentityChanged { detail }`, `LinkRequired { detail }`,
`ResetPending { detail }`. `unregister_device(device_id)` now signs the request with this device's
identity key (the server refuses token-only deletion). Notice kinds also include `reset_blocked`.

## Server API (for anyone touching networking)

New/changed under `/api/e2ee`: `devices/register` (libsignal fields, `protocol_version`, optional
`link`), `devices/{id}/rekey`, `devices/{id}/delivery-key`, `users/{id}/devices`, `member-devices`,
`prekey-bundle`, `prekeys/replenish`, `prekeys/count`, `spk/rotate`, `trust-root` (no auth),
`devices/{id}` DELETE and `devices/reset/cancel` (device proof), 
`certificates`, `sealed/send` (**no auth — must not carry the token**), `sealed/inbox`,
`sealed/ack`, `link-requests[...]`, `key-backup` (`PUT`/`DELETE` need a device proof),
`registration-pin` (`pin` not `pin_hash`; device proof + `current_pin`), `devices/{id}/delivery-key`
(device proof). Removed: `sender-keys`, `retry-requests`. `GET /api/instance/identity` reports
`e2ee_protocol`. Realtime events on the user topic: `sealed`, `device_added`, `link_request`.

**Device proofs.** Account-security writes (`devices/{id}` DELETE, `devices/reset/cancel`,
`devices/{id}/delivery-key`, `registration-pin`, `key-backup` PUT/DELETE) carry the header
`X-Skwod-Device-Proof: <unix-ms>.<base64 signature>`: this device's identity-key signature over
(op, account, target, timestamp, SHA-256 of the request payload). The server checks freshness, that
the key is on the account, that the payload matches, and accepts each signature once. Never put a
proof in a URL.

## Host/server changes app clients should know (no FFI change made)

- `POST /api/push/register` also accepts `{ "provider": "gateway", "gateway", "apns_token", "voip_token", "topic" }`
  (+ optional `"device_id"`); 409 if the token belongs to another account. `POST /api/push/unregister`
  with `{}` removes this session's registration. Register again on every launch.
- `POST /api/channels/{id}/ring` (optional `{ "user_ids": [...] }`): rings members — a `ring`
  realtime event on `user:<id>` for connected devices, a `call` wake for sleeping ones. Without
  a `voip_token` a call degrades to a `message` wake.
- `GET /api/instance/p2p` may carry `lan_key`; invites may carry `?l=<hex>`. To use same-LAN
  discovery a member sets `NetConfig.local_discovery = true` and `lan_key`. `p2p_connect` does
  not do this yet.
- The API answers `503 {"error":"this skwod is stopped"}` while the host has pressed Stop.

## Build 43: verification, instance owner, contact status

- **Removed: `set_peer_verified`.** It marked a contact verified for whatever devices were listed
  at the moment of the call. Use `verify_contact(user_id, safety_number)` with the number EXACTLY
  as displayed: the core re-reads the directory, recomputes, and fails with `IdentityChanged` if
  the device set is no longer the one that number covers (show the new number; nothing was
  marked). `unverify_contact(user_id)` removes the mark.
- **Safety QR is directional.** `safety_qr(user_id)` is the payload this device shows
  (`skwod-safety:2:` + my fingerprint + theirs). `check_safety_qr(user_id, scanned)` returns the
  60-digit number when the OTHER party's code matches, `None` for anything that is not a current
  safety code, and fails with `IdentityChanged` on a mismatch (including this device's own
  code). Feed it live camera scans only — never an image file or anything received in a message.
- `contact_status(user_id)` → `{ verified, sends_held, devices, unvouched_devices }`, local state
  only. `sends_held` is when a DM send fails with `IdentityChanged`.
- `instance_owner()` → the account that owns the instance, verified under the pinned instance
  key (`GET /api/instance/owner-attestation`) and pinned on first use in the workspace cache.
  For the skwod icon only; `None` without a pinned instance key.
- `account_fingerprint(user_id)` → the contact's 30-digit half of the safety number, as this
  device holds it. Show its first two blocks next to anyone the user is asked to decide about.
- **"Waiting to join" labels are claims.** The usernames from `list_members` /
  `list_join_requests` come from the server. Before offering "Let in", resolve the name with
  `find_user` and require the same user id; treat a name that already belongs to an accepted
  member or a DM contact under another id as an impersonation; re-check at the moment of the tap.
  (`WaitingTrust` in both apps.) Which invite a request came through is not exposed by the
  server, so the apps cannot show it yet.
- Avatar pointers: accept `server:<id>` only from a channel of server `<id>` whose pinned owner
  (`space_owner`) wrote it, and `skwod:<id>` only when `<id>` is the workspace's instance id and
  the author is `instance_owner()`.
- Server: the owner now outranks administrators (`member_rank`); administrators cannot act on
  each other or on the owner.

## Build 43b: the basics (attachments, DMs, sessions, history, feed, joins)

Nothing was removed and no existing signature changed. *free* = free function.

### Attachments — other people can open them now

The server only serves a blob to (a) its uploader, (b) readers of a channel message it is
**linked** to, (c) whoever presents its **download token**. Build 42 clients did neither (b) nor
(c), so an attachment opened for the uploader only.

| What | How |
|---|---|
| Channel message with attachment(s) (chat photo/file, feed post, story) | Upload as before, then send with `send_channel_message_with(channel_id, text, reply_to_id?, blob_ids)`. The server links the blobs in the same transaction. `send_channel_message` / `reply_channel_message` are now thin wrappers with no blobs. |
| DM attachment | `new_blob_download_token() -> { token, hash_hex }` *free*. Create the blob with `POST /api/blobs { total_size, download_token_hash: hash_hex }`, put `token` in the attachment descriptor (JSON key `token`), send the DM as usual. |
| Download | Descriptor has a `token` → `GET /api/blobs/:id` with header `x-skwod-blob-token: <token>` and **no** `Authorization` header. No token → `Authorization: Bearer …` as before. |
| Delete | Deleting a channel message deletes its (otherwise unreferenced, own) blobs server-side. For a DM attachment the uploader calls `DELETE /api/blobs/:id`. |
| New upload errors | `POST /api/blobs` may answer `403` (account is in no space), `413` (per-account quota; body `error` is a sentence to show), `507` (host disk nearly full; sentence to show), `429`. |

### Direct messages — incoming ones appear, and own devices stay in sync

| Function | Purpose |
|---|---|
| `sync_dms() -> [DmEvent]` | Sync the sealed mailbox now; returns the DMs it brought. Call on the realtime `sealed` event (topic `user:<me>`), on a push wake, at launch and on a slow timer. |
| `take_dm_events() -> [DmEvent]` | Same list without touching the network — DMs drained by any other call (`fetch_channel_messages`, `process_control_inbox`, …). Call after those. |
| `list_dms() -> [DmConversation]` | Every 1:1 conversation of the **account** (`conversation_id`, `peer_user_id`, `peer_username`), including ones started on another own device. Call at launch and when a `DmEvent` names an unknown conversation. |

**`peer_username` is the server's word and nothing more.** A host can list a conversation with a
ghost account under a friend's name. `DmEvent.peer_user_id` is authenticated (it is the decrypted
sender); a `list_dms` row may only add to a conversation with the same `peer_user_id`. Show a
name only from a trusted source (someone the user already knows under that user id, or
`find_user(name)` returning exactly that id), run the waiting room's look-alike check on a new
peer's name, and flag anyone else as unknown / unverified.

`DmEvent { conversation_id, peer_user_id, message_id, from_self, text, created_at }`. For each:
upsert the conversation into the sidebar; notify unless `from_self` (a copy of something we sent
from another device). The message is already in the cache (`history("dm:<conversation_id>")`).

### Sessions

| Function | Purpose |
|---|---|
| `session_state() -> Valid \| SignedOut \| Unreachable` | `SignedOut` = the server answered 401: clear the stored session and show login (macOS host owner: sign in again from the Keychain `ownerLogin`). `Unreachable` = keep the session, show the reconnecting state. Ask it wherever the app used to conclude "unreachable". |
| `rotate_session(base_url, token) -> AuthSession` *free* | New token for the same sign-in. Call at launch when the stored token is older than ~7 days, **before** building `SkwodClient`; store the result. The old token works for 5 more minutes. The server moves the push registration to the new token. |

Server side: a session now lives 30 days after its **last use** (any request, or an open
WebSocket), at most 1 year after sign-in.

### Channel history — catch-up, older pages, reactions, the game lane

| Function | Purpose |
|---|---|
| `fetch_channel_messages(channel_id, my_user_id)` | Same signature. Now a cursor-driven catch-up: brings **everything** that changed since the last call (new messages, edits, deletes), paging as needed; cheap when nothing changed. A first sync pages back until it holds ~100 **chat** messages. Still returns the newest 500 cached. Call it when the WebSocket says something happened in the channel (events `message`, `message_update`, `message_delete`, `reaction`, `channel_cleared`), on (re)connect, and on a slow safety timer — not every 1–2 s. |
| `history_page(scope, before_ms, limit) -> [Message]` | Cached messages older than `before_ms` (chronological). The "load older" read. |
| `load_older_channel_messages(channel_id, my_user_id) -> u32` | When the cache has nothing older: fetch older history from the server — as many pages as it takes to add ~50 chat messages. Returns the number of **chat** messages added; `0` = start of the channel. |
| `channel_reactions(channel_id) -> [MessageReaction]` | All reactions of the channel as of the last `fetch_channel_messages`, from the cache — replaces calling `list_reactions` per message. `{ message_id, user_id, emoji_hash, emoji? }`. |
| `fetch_aux_messages(channel_id, my_user_id) -> [Message]` | Game state (bodies starting `\u{2}skwod/game|`). It travels exactly like chat; the core sorts it out **on the device, after decryption**, into its own cache scope (`aux:<channel_id>`), so it no longer pushes chat out of the history window. Whiteboard/chess read from here; sending is unchanged. |
| `message_notifies(text) -> bool` *free* | Should a message with this decrypted body, from someone else, notify? `false` for `skwod/game|`, `skwod/like|`, `skwod/comment|`, `skwod/avatar|`, `skwod/addr|`, `skwod/sys|`. Use it everywhere a notification is decided (in-app realtime, push wake, the iOS notification service extension). |
| `message_is_hidden(text) -> bool` *free* | Game state rather than conversation. |

**The server is told nothing about what a message is.** There is no `silent` flag and no
separate lane: a chat line, a like, a chess move and a sender key are the same opaque envelope to
it — stored alike, announced alike (`message` / `sealed`, with no describing field) and pushed
alike (a contentless wake for every message, coalesced and jittered per device, bounded by the
gateway's per-token limits). What to show is decided by the recipient after decrypting.

A message whose text exceeds 150 KB (or whose envelope would exceed the 256 KB wire limit) now
fails with `CoreError.Invalid { detail }` — `detail` is a sentence to show. Feed/story media must
be an attachment plus a small inline thumbnail, never inline base64 of the full image.

Edits made on another device of the author now arrive (the server records which device sealed
the edit). No client change beyond calling `fetch_channel_messages`.

### Feed

| Function | Purpose |
|---|---|
| `feed_channel(server_id) -> String` | The one channel a server's feed and stories live in: the server's hidden `purpose = feed` channel; the owner's app creates it on first call for a pre-43 server; until then everyone gets the lowest-position text channel. Use it for posting, liking, commenting and reading — never "the first channel on this device". |
| `list_channels(server_id)` | No longer lists the feed channel. (Voice channels are still listed with `kind = "voice"`: filter them out of text lists.) |

### Joining

| Function | Purpose |
|---|---|
| `check_invite(base_url, join_code) -> InviteCheck` *free* | Unauthenticated pre-check, before the name/password screen. `{ valid, reason?: "expired" \| "used" \| "unknown", requires_approval }`. Throws when the host cannot be reached. |

Realtime, topic `user:<me>`: `join_request { server_id, user_id, pending }` to everyone who can
approve (also a push wake) — badge and notify; `join_approved { server_id }` / `join_denied` to
the joiner — finish the join without a relaunch. Topic `server:<id>`: `member_joined`,
`channels_changed`.

### Calls

| Function | Purpose |
|---|---|
| `pending_rings() -> [RingInfo]` | `GET /api/rings`. After a VoIP wake, ask **every** signed-in server and answer the one that is ringing. `{ channel_id, server_id, from_user_id, ring_id, expires_at }` — drop a ring past `expires_at`. Realtime `ring_cancel { channel_id, ring_id }` on `user:<me>` ends the incoming-call UI. |

Which skwod rang (no FFI): when registering for push through the gateway
(`POST /api/push/register`, gateway shape) a device may add `"wake_tag"` — 16–32 chars of
`[A-Za-z0-9_-]` it made up for THAT skwod and keeps locally. The server and the gateway hand it
back as a top-level `"tag"` in the APNs payload of every wake (VoIP and alert). Only the
workspace that owns the tag may supply the ring for that push; never choose by a
server-reported `expires_at`. A gateway that predates the field delivers the wake without it.

### Trust

| Function | Purpose |
|---|---|
| `peek_account_fingerprint(user_id) -> { fingerprint, pinned }` | Read-only: never pins. Use it wherever people are merely listed (Waiting to join). `pinned = false` → label "unverified". `account_fingerprint` (which pins on first sight) is for explicit actions only. |

### Server behaviour apps rely on

- WebSocket: the server pings every 20 s and drops a socket silent for 50 s. A `presence`
  frame with `offline` makes the install push-wakeable while the socket lingers; any other
  status makes it in-band again. iOS must close the socket when it enters the background.
- Host invites (`/admin`, QR, `skwod init`) are `https://skwod.io/join#…` share links.
- Usernames: `[a-z0-9_]`, 3–32 (unchanged, now tested).

## Build 44a: accounts, devices, recovery

**Status: both apps are converted** (Apple: `AccountSecurity.swift`,
`DeviceAndRecoveryViews.swift`, `AppLock.swift`; Android: `AccountSecurity.kt`,
`ui/DeviceRecoveryScreens.kt`, `AppLock.kt`). "What the apps must do" below is kept as the
checklist it was written as.

**How 44a and 44b were merged** (neither shipped alone): the `Content` wire tags are build
43's, then 44a's, then 44b's; `ChatResend` carries `reply_to`; the engine state's build-44
additions are two tagged sections (accounts `0xA1`, content `0xC1`); `send_dm` runs through
`send_dm_as` with 44a's sent store, persist-before-send and per-device owed deliveries;
migrations are `0012_accounts` then `0013_content`.

### The model the apps have to follow

- **A session speaks for one device.** The server records which device (and which *install* of
  it) a session was bound to. Two clients must never share a session token. The core binds
  lazily (`ensure_bound`, inside every device-scoped call): a signature by the device's identity
  key plus the *install secret* — 32 random bytes kept in the encrypted cache, never backed up.
- **Sign out ≠ erase.** Signing out drops the session token and nothing else: keep the cache
  file, the cache key and the workspace record. Signing back in = build `SkwodClient` with the
  new token, `attach_cache` (returns `true`), carry on — same device, no link.
  **Never delete the cache or its key on sign-out.** `erase_device` is the separate, explicit
  wipe.
- **A copy of the identity key is not the device.** Anything that changes the account (remove a
  device, PIN, backup, password, approving a link or a member) needs the device proof AND a
  session bound to the signing device's current install.
- **The recovery key is what restores.** A restore proves the recovery key to the server (a
  signature by a key derived from the backup key, over a server nonce; nothing secret leaves
  the device) and completes **at once** — also after the device was erased, in which case the
  identity comes back as a fresh device row. Two conditions: the backup must have been written
  by build 44 (it carries the verifier), and the recovery key must have been in place for
  **7 days** (`recovery_key_instant_from`). Otherwise — and for anyone holding only a copy of
  the identity key — a restore is a *recovery request*: another device's approval, the PIN, or
  7 days.
- **How a recovery key stops working** (there is no undo):
  - *Changed* (a new key saved, backup turned off): the old key, if it was 7 days old, still
    restores at once for 7 more days — ONCE. That restore uses it up, cancels the newer key and
    leaves the account with no recovery key (`recovery_key_needed` notice: ask for a new one).
    This is how an owner takes the account back from a key somebody planted.
  - *Compromised*: removing another device, `erase_device_as_lost`,
    `mark_erased_device_removed`, or `report_recovery_key_compromised` retire the key **at
    once**, with no overlap. It never works again. Every device gets `recovery_key_changed`
    and `recovery_key_needed`.
- **Why a device left matters.** One that erased itself (`erase_device`) may be restored later
  and is recognised by siblings and contacts (they show `account_restored` / `new_device`).
  The device says so before it goes, but that is only a claim: it counts once the SERVER's
  record agrees (the device is no longer registered and is recorded as self-erased), which a
  peer learns the next time it re-reads that account's devices — so call `refresh_devices_of`
  / `refresh_own_devices` on `device_removed`. A peer that never did sees the restored device
  as unverified and has to accept it by hand. One that another device removed — or that was erased as
  lost — is tombstoned for good: the server refuses to register its identity again except
  through a link approval, and no sibling or contact re-trusts it.
- **A current, unlocked device is fully authoritative** (as a linked device is in Signal). The
  protocol does not defend against one from the inside; the app lock and removing it from
  another device are the mitigations.

### Changed behaviour, same signature

| Function | What changed |
|---|---|
| `attach_cache(path, key_hex) -> bool` | A cache that does not open under the key is **moved aside** (`<path>.unreadable`, one generation kept) and a fresh one started; returns `false`. Ask `cache_was_reset()` and tell the user once. Never loops on `Cache` errors for a wrong key any more. |
| `register_device`, `begin_device_link`, `complete_device_link`, `reset_devices` | Fail with `CoreError.Cache` when no cache is attached. Attach first, always. |
| `reset_devices(pin)` | With a registration-lock PIN on the account and `pin = null` → `CoreError.PinRequired` (show the PIN screen). Wrong PIN → `CoreError.PinIncorrect { attempts_left }` (0 = locked 15 min). |
| `restore_key_backup(passphrase) -> bool` | Completes at once when the recovery key is seasoned (see above); the install the device was on before stops (`DeviceSuperseded`) and the account's other devices get an `account_restored` notice. Otherwise throws `CoreError.RecoveryPending`: the restored state is kept; show `recovery_fingerprint()` and "approve on another device", then `retry_restore(pin?)`. After an erase the device id is new. Restores owner pins with their provenance and contacts with their verified marks. |
| `enable_key_backup(passphrase)` | Also stores the recovery verifier. Replacing an existing backup under a different key is a **change of recovery key**: every device gets `recovery_key_changed`; the new key is not instant for 7 days and the old one keeps working once for 7 days (see above). |
| `disable_key_backup()` | The same kind of change: announced; the old key keeps its one overlap use. |
| `unregister_device(device_id)` (another device) | Also retires the recovery key at once and turns backup off on this device: prompt for a new recovery key. |
| `unregister_device(device_id)` | Removing another device also drops its keys locally and rotates every sender key it held. Removing this device marks the install `Removed`. |
| `send_dm(...)` | Delivery is per device: devices that did not take the message are owed it and retried (30 s doubling to 6 h, 30 days). The message row and the ratchet state are written to the cache in one transaction BEFORE the send; a failed send removes the row again. |
| `send_channel_message_with`, `edit_channel_message` | Same persist-before-send. Fail with `DeviceRemoved` / `DeviceSuperseded` when the server no longer accepts this install. |
| `fetch_channel_messages`, `load_older_channel_messages` | A message this device cannot decrypt is no longer skipped: a **placeholder row** (content prefix `\u{2}skwod/undecryptable\|` + JSON `{"from": <user id>, "final": <bool>}`, author = the real author) takes its place, and its author's device is asked to send it again. When it does, the row's content is replaced in place. `final: true` = it cannot be sent again. Render: "Couldn't decrypt this message — asking X to resend" / "Couldn't decrypt this message". `message_notifies` is `false` for it. |
| `sync_dms`, `fetch_dm`, `history("dm:…")` | Same placeholder (message id `retry:<hash>`) for an undecryptable direct message; removed when the resend arrives. DMs are ordered by **arrival** (`created_at`); `Message.sent_at` carries the sender's time. |
| `take_security_notices` | New kinds: `recovery_requested` (a restore WITHOUT a usable recovery key is waiting: `device_id`, `request_id`, `fingerprint` — show the code and Approve / Block, never auto-answer; a request that replaces another is a NEW notice with a new id), `account_restored` (`device_id` was restored onto a new install, or came back after an erase: "Your account was restored on a new device"), `recovery_key_changed` (the key was changed, removed or retired — if it wasn't the user: restore with the old key within 7 days, or report it compromised), `recovery_key_needed` (no recovery key is in force: ask the user to save a new one), `owner_changed` (after a restore the instance attests a different owner for server `device_id`; the pin was demoted). An account reset is still vetoed automatically (`reset_blocked`). |
| `request_provision(server_id, host…)` | Also records `host` as the expected provisioner when this device has no trusted owner pin — as `legacy-unknown`, trusted only once the pinned instance key attests that same owner. This is what lets servers come back after an account reset. |
| `approve_device_link(code)` | Also hands the new device this device's sibling set, the account key, every space key and the trusted owner pins — encrypted to the new device's identity key and authenticated by the code. The new device no longer needs `request_provision` to read names. |

### Added

| Function | Purpose |
|---|---|
| `device_state() -> Unregistered \| Active \| Removed \| Superseded \| RecoveryPending` | Where this install stands. Route UI from it after `attach_cache` and after any typed failure. |
| `set_device_label(name)` | What this device calls itself. Call right after constructing the client, before registering. Uploaded sealed (`device_name_ciphertext`); only the account's devices can read it. |
| `rename_device(name)` | The user edited the name. |
| `list_devices() -> { devices: [{ device_id, name?, created_at, last_active_at, is_this_device, verified }], max_devices }` | The devices screen. `verified = false` = listed by the server, approved by none of our devices: show it flagged. Show `devices.count / max_devices`. |
| `refresh_own_devices()` | Export of the existing engine call. Call on realtime `device_added`, `device_removed`, `link_request`, `device_recovery_requested`, `device_rekeyed` (topic `user:<me>`), then `take_security_notices`. |
| `refresh_devices_of(user_id)` | Call on realtime `device_removed { user_id, device_id }` about someone else (topics `server:<id>`, `user:<me>`). |
| `change_password(old, new)` | Old password + this device's signature. Ends every other session of the account. |
| `approve_recovery(device_id, request_id)`, `cancel_recovery(device_id, request_id)` | Answer a `recovery_requested` notice with **the `request_id` from that notice**. Throws `RecoveryChanged` (nothing approved) if another request has replaced it; that one arrives as a fresh notice. Approving a restore of THIS device stops this install once it completes. |
| `recovery_fingerprint() -> String` | On the install waiting for a restore: the code of its request (`XXXX-XXXX` in build 44; `XXXX-XXXX-XXXX-XXXX` from build 45, see below). The approving device's notice shows the same code. |
| `recovery_key_instant_from() -> i64?` | When a restore with the recovery key becomes instant (7 days after it was saved). Say so when the user saves the key. |
| `report_recovery_key_compromised()` | "My recovery key is compromised": retired at once, backup off on this device; prompt for a new key. |
| `erase_device_as_lost(even_if_offline)` | Erase this device as LOST: a removal (identity never restorable, recovery key retired at once). |
| `erased_devices() -> [{ device_id, identity_key_hex, erased_at }]`, `mark_erased_device_removed(identity_key_hex)` | An erased device later found to be lost or stolen is converted to removed. |
| `retry_restore(pin?) -> bool`, `restore_key_backup_with_pin(passphrase, pin?)` | Complete a waiting restore. |
| `reset_devices_forgot_pin() -> String` | Reset when the PIN is lost: the 7-day hold (`ResetPending`), no shortcut. |
| `erase_check() -> { has_key_backup, other_devices, safe }` | Gate "Erase this device": when `safe` is false, erasing leaves only the 7-day reset and the history is gone for good. Explain that. |
| `erase_device(even_if_offline)` | Unregister this device (signed) and delete the cache file. The client is unusable afterwards. The app deletes the cache KEY and the workspace record itself. |
| `forget_registration()` | A `Removed` / `Superseded` install is about to be linked again as a new device: drops the old identity, keeps space keys, pins, contacts. |
| `cache_was_reset() -> i64?` | When an unreadable cache was set aside. |
| `retry_deliveries() -> u32` | Try owed per-device DM deliveries now; returns how many remain. |
| `Message.sent_at: i64?` | See above (defaulted: existing constructors keep compiling). |

| `recovery_completes_at() -> i64?` | On the install waiting for a restore: when the 7-day hold ends (unix ms), for the countdown. `None` while the request is contested, and after a launch until the server has answered (`retry_restore`). |
| `recovery_contested() -> bool` | The waiting request was contested (another install asked to restore the same device; server `contested_at`): it completes only by an approval or the PIN. Show "Waiting for approval on one of your devices." in place of the countdown. |
| `retry_restore` after a relaunch | A restore that was waiting to be handed the backup asks the server how it stands (so the contest is known again); once granted it throws `Invalid` with `RESTORE_APPROVED_KEY_AGAIN`: enter the recovery key again (`restore_key_backup`) to finish. |
| `Message.is_system`, `Message.is_undecryptable` | What a row IS, recorded by the core when it wrote it (cache column `kind`). **Decide on these, never on the text or the author**: any member can send a message whose body starts with `\u{2}skwod/sys\|` or `\u{2}skwod/undecryptable\|`. Such a body is stored with the control character removed (it reads as plain text) and is an ordinary message; the reserved `__system__` author cannot be written as a message at all. |
| `undecryptable_placeholder(message) -> { from_user_id, is_final }?` *free* | The placeholder row's fields — `None` unless `message.is_undecryptable`. Both apps render the row from this. |

### Errors

`CoreError` gained `PinRequired`, `PinIncorrect { detail, attempts_left }`, `DeviceSuperseded`,
`DeviceRemoved`, `RecoveryPending`, `RecoveryChanged`, `DeviceLimit` (all carry a user-facing
`detail`). `SecurityNotice` gained `request_id?` and `fingerprint?` (defaulted).

### Server API

New migration `0012_accounts` (SQLite + Postgres).

- `POST /api/e2ee/devices/register`: **`install_hash` required** (32 bytes, base64). Optional
  `device_name_ciphertext`, `forgot_pin`. A linked device registers only on an approval the
  linker's install recorded through `link-requests/:id/approve` (an inline signature alone is
  refused). Reset: `403 {"error":"registration pin required"}` /
  `{"error":"registration pin incorrect","attempts_left","locked_until"}`.
- `POST /api/e2ee/devices/:id/bind` `{ install_secret }` + device proof (op `bind-session`,
  payload = `op_payload(session token hash, sha256(secret))`).
- `POST /api/e2ee/devices/:id/rekey`: `install_hash` AND `install_secret` required (the hash is
  covered by the proof; the secret must hash to it). From an install that is not the device's
  current one it completes at once with `recovery_auth` (a seasoned recovery-key proof), else
  `403 {"error":"device recovery pending","completes_at"}` until approved / PIN (`pin`) / the
  hold is over. `devices/register` takes `recovery_auth` too (purpose `register`, target = the
  identity key) and answers `recovered: true`.
- `POST /api/e2ee/key-backup/challenge` → `{ nonce }` (per session, 10 min, consumed only by a
  valid proof). `PUT /api/e2ee/key-backup` takes `auth_verifier` (covered by the device proof).
  `POST /api/e2ee/key-backup/compromised` (device proof, op `backup-compromised`).
  `GET /api/e2ee/key-backup` also returns `alternates` (backups under keys still in their
  overlap, and earlier contents under the same key): a restore tries its key against each.
  `DELETE /api/e2ee/devices/:id?lost=1` (proof payload `lost`).
  `POST /api/e2ee/devices/tombstones/remove` `{ identity_key }` (op `tombstone-remove`).
- `POST /api/e2ee/devices/:id/recovery/{approve,cancel}` `{ request_id }` + device proof over
  that id; `409 {"error":"recovery request changed"}` if it was replaced. The install hash of a
  request is never returned by any route.
- `GET /api/e2ee/devices` also returns `current`, `generation` per device, `max_devices`,
  `recoveries: [{ device_id, request_id, fingerprint, requested_at, completes_at, approved }]`,
  `recovery_key_instant_from`, `recovery_key_changed_at`, `recovery_key_needed`, `erased`.
  Rekey / register answers carry `recovery_key_consumed`.
- `PUT /api/e2ee/devices/:id/name`.
- `POST /api/auth/password` `{ old_password, new_password }` + device proof (op `password`).
- `link-requests/:id/approve` takes `bundle`; `GET link-requests/:id` returns it.
- Channel posts and edits: `author_device_id` must be a registered device of the author and the
  session must be bound to it. `403 {"error":"device removed"}`, `409 {"error":"device
  superseded"}`, `403 {"error":"device bind required"}`.
- Every route that took a device proof now also requires the session to be bound to the signing
  device's current install.
- Realtime: `device_removed { user_id, device_id }` (own devices, every server of the account,
  DM partners); on `user:<id>`: `device_recovery_requested`, `device_rekeyed`,
  `account_restored`, `recovery_key_changed`, `backup_updated`, `sessions_revoked`.
  All are nudges: call `refresh_own_devices` and read the notices.
- A device row from before this build (`legacy_unbound`) keeps its ordinary traffic working for
  a build-43 client, has no authority, and is bound once by a session that existed at upgrade.

### What the apps must do (done in the build-44 apps batch)

1. Stop sharing nothing: one token per install is already the case. Call `set_device_label`
   before `register_device`.
2. **Sign-out**: drop the token only (Apple `signOut()` and `leaveCurrent()` currently delete
   the cache and the cache key — that is the lock-out). Add "Erase this device" (`erase_check`,
   `erase_device`, then delete the cache key).
3. Never fall through to `register_device` when `attach_cache` threw; on `false` + an account
   that has devices, show the recovery sheet (link / restore / reset).
4. Route `PinRequired` / `PinIncorrect` to the PIN screen; "Forgot PIN" → `reset_devices_forgot_pin`.
5. Route `DeviceSuperseded`, `DeviceRemoved`, `RecoveryPending` (see `device_state`): the
   waiting-restore screen shows `recovery_fingerprint()` and retries with `retry_restore`; the
   `recovery_requested` prompt shows the notice's `fingerprint` and passes its `request_id`.
   When saving a recovery key, show "Instant restore from <recovery_key_instant_from>".
6. Devices screen (`list_devices`, `rename_device`, `unregister_device`), password change.
7. Render the undecryptable placeholder row; show `sent_at` secondarily in DMs.
8. Handle the new realtime events and the `recovery_requested` notice.
9. Wire tests that create several clients: each needs its own login.
## Build 44b: content — blocks, reports, the outbox, DM parity, clears, stories, uploads

Nothing was removed. One record gained a field (`DmEvent.kind`). *free* = free function. Both apps
are converted; this is the reference for anyone touching them.

### Blocks — one list, applied by the core

| Function | Purpose |
|---|---|
| `refresh_blocks() -> [BlockInfo]` | Bring the list up to date from the server (a block made on another device applies here). Call at launch and on every reconnect. |
| `blocked_user_ids() -> [String]`, `is_blocked(user_id) -> bool` | The list as this device knows it. **Synchronous, no network.** |
| `block_user`, `unblock_user` | Unchanged signatures. **Use these, never `PUT /api/blocks/…` directly** (the Apple app did): only the core rotates this device's delivery key and keeps the drop list. |

**What the core now does for you.** Everything read from the cache — `history`, `history_page`,
`fetch_channel_messages`, `fetch_aux_messages`, `fetch_dm`, `channel_reactions`, `dm_reactions`,
`list_dms` — leaves out rows authored by a blocked user. That is chat, feed posts, stories,
comments, likes, game moves and DMs at once, on both platforms, and unblocking brings them back
(nothing is deleted). **What the app must still filter with `is_blocked`:** notifications for a
live `message` event (check `author_id` before fetching), presence, typing, and anything it
draws from the server's member list.

While a block lasts the two people cannot read each other's NEW channel messages either (the
server hides each one's devices from the other, so neither keys the other in). After an unblock
that heals by itself on the next `sync_channel_membership` — nobody has to be let in again.

### Reports

| Function | Purpose |
|---|---|
| `report_message(category, note?, message_text?, subject_user_id?, server_id?) -> ReportReceipt` | File a report. `message_text` is the reported message **only if the reporter chose to include it** — ask. `ReportReceipt { report_id, sealed_to_owner }`: show "Report sent" when it returns. |
| `received_reports() -> [AbuseReport]` | For the skwod's owner: reports that reached this device (they arrive with `sync_dms`). `{ report_id, reporter_user_id, subject_user_id?, server_id?, category, note?, excerpt?, received_at }`. `reporter_user_id` is authenticated; `excerpt` is the reporter's claim of what was said. |
| `dismiss_report(report_id, reporter_user_id)` | Remove one from this device's list. |

`report_message_at(category, note?, message_text?, subject_user_id?, server_id?, channel_id?, message_id?)`
is `report_message` for a channel message that also tells the owner WHERE it is. `AbuseReport`
carries `channel_id?` / `message_id?`: the reporter's claim, sealed to the owner only (the
server's queue gets neither). The reports inbox looks the message up in the owner's own copy
of the channel before offering "Remove message".

The note and the quoted message are sealed (like a DM) to the instance owner's devices — or,
on an instance nobody claimed, to the pinned owner of `server_id`. The server's report queue
gets who / whom / category and **no text**. With no owner to seal to (`sealed_to_owner = false`)
the note goes to the queue as text, as before, and a quoted message is not sent at all.
`report_abuse` still exists (plaintext `body` to the queue); prefer `report_message`. Both apps
have a reports inbox. **Everything in a report except its reporter is a claim**: the inbox
acts only on what the owner's device confirms (the cached message under that id, its real
author, the server that channel is in on this device) and shows a mismatch instead of acting
when the report names someone or somewhere else.

### The outbox — nothing a person sends is lost offline

Queueing is local and instant: the operation is stored in the encrypted cache, an own message
is in `history` at once (author `__me__`), and `flush_outbox` delivers when it can — **once**
(a channel message's id is chosen at queue time and the server answers a repeat with the
original; a DM's id is filed once by the receiver).

| Function | Purpose |
|---|---|
| `queue_channel_message(channel_id, text, reply_to_id?, blob_ids, upload_ids) -> String` | Chat, a feed post, a story, a comment, a game move, a forward — whatever `text` encodes. Returns the message id. |
| `queue_channel_edit(channel_id, message_id, text)`, `queue_channel_delete(channel_id, message_id)`, `queue_reaction(channel_id, message_id, emoji, remove)` | The same for edits, deletes (also posts / stories / comments) and reactions (also likes). Deleting something that was never sent just takes it back. |
| `queue_dm(conversation_id, peer_user_ids, text, reply_to_id?, upload_ids) -> String`, `queue_dm_edit`, `queue_dm_delete`, `queue_dm_reaction` | The DM counterparts. |
| `flush_outbox() -> OutboxReport { sent, pending, failed }` | Deliver what is queued. Call after queueing, on reconnect, at launch, on a slow timer. Safe to call concurrently. |
| `pending_sends(scope?) -> [PendingSend]` | `{ local_id, scope, message_id, kind: send\|edit\|delete\|reaction, state: sending\|failed, error?, attempts, created_at }`. Overlay on history: a row whose id has a `send` here is "Sending…" or, when `failed`, "Not sent — `error`" with Retry / Discard. |
| `retry_send(local_id)`, `discard_send(local_id)` | A discarded send disappears from history. |

Order is kept per conversation: while one operation waits for the network, the ones behind it
wait too. One the server REFUSED (`failed`) steps aside with a sentence and does not block the
rest. The direct calls (`send_channel_message…`, `send_dm`, `edit_…`, `delete_…`,
`add_reaction`) still exist and still fail offline; the apps no longer use them for anything a
person types.

### Direct messages — reply, edit, delete for everyone, reactions, small groups

| Function | Purpose |
|---|---|
| `reply_dm(conversation_id, peer_user_ids, text, reply_to_id) -> String` | (Or `queue_dm` with `reply_to_id`.) The row's `reply_to_id` is set on every device. |
| `edit_dm`, `delete_dm`, `react_dm(…, emoji, remove)` | Direct versions of the queued ones. Only the author's own messages can be edited or deleted — enforced on the RECEIVING device against the authenticated sender. |
| `dm_reactions(conversation_id) -> [MessageReaction]` | From the cache. `emoji` is always set; `user_id` is the real id, also for this account. |
| `open_group_dm(member_user_ids) -> String`, `list_group_dms() -> [GroupDm]`, `send_group_dm(conversation_id, member_user_ids, text) -> String` | 3–10 people, each message sealed pairwise to every device of every member. Both apps have group screens. **The server's member list is never adopted**: an app fixes a group's members when the user starts or accepts it, stores that set, seals only to it, flags a listing that differs, treats an unseen conversation as an invitation, and drops whatever a non-member sends into the group. The apps' 1:1 DM lists must not be fed group conversations (`list_dms` still leaves them out). |

`peer_user_ids` is who the message is sealed to: the one other person, or the members of a
group **as the user chose them** — never a list taken from the server.

`DmEvent` gained `kind`: `"message"` (notify unless `from_self`) or `"edit"` / `"delete"` /
`"reaction"` (redraw only — **do not notify**). These travel as new sealed `Content` variants:
a build-43 peer cannot decode them and silently ignores them (it keeps showing the original).

### Channel clear

| Function | Purpose |
|---|---|
| `channel_cleared(channel_id, cleared_at?)` | Call on the realtime `channel_cleared` event (its payload now carries `cleared_at`): empties this device's cache of the channel — chat, game state, reactions, queued sends — at once. |

A device that missed the event needs nothing: every history page carries the channel's
`cleared_at`, and `fetch_channel_messages` purges everything cached from before it.

### Time

Own messages are filed under the SERVER's `created_at` (from the send response), not the device
clock — ordering, the whiteboard's clear cutoff and chess move order now agree across devices.
A queued message carries the device's time until it is delivered. `server_now_ms() -> i64` is
the server's clock as this device estimates it; compare `created_at` against that.

Own messages sent from ANOTHER device of this account now read back with author `__me__` too
(they used to carry the real user id). `author == "__me__"` is sufficient everywhere.

### Stories, posts, comments

| Function | Purpose |
|---|---|
| `expire_stories(channel_id, story_tag, ttl_ms) -> u32` | End stories older than `ttl_ms` by SERVER time: other people's leave this device's cache; this account's own are deleted for everyone (queued). Call when the feed is read. |
| `cached_message(scope, message_id) -> Message?` | One row. |

A story's or post's time is `Message.created_at`. The `ts` inside the body is the sender's claim
and is no longer read. Delete = `queue_channel_delete` (the server removes the linked photo).

### Uploads — streamed, resumable, queueable

| Function | Purpose |
|---|---|
| `prepare_upload(source_path, work_dir, for_dm) -> PreparedUpload` | Encrypt file-to-file (no whole file in memory; up to ~1.9 GiB). No network. `{ upload_id, placeholder_blob_id, key, digest, plaintext_len, blob_len, download_token? }`. |
| `finish_upload(upload_id) -> String` | Upload now, resuming from the server's offset; returns the blob id. Call again after a failure. |
| `pending_uploads() -> [UploadProgress]`, `resume_uploads() -> u32`, `release_upload(upload_id, delete_blob)` | Uploads survive an app restart: resume them at launch and on reconnect. |
| `decrypt_attachment_file(blob_path, out_path, key, digest, plaintext_len)` *free* | Verify-then-decrypt file to file. |

To send an attachment offline: build the descriptor with `placeholder_blob_id` as its blob id
and queue the message with `upload_ids: [upload_id]`. At flush the upload is finished and the
real id is put in. **The body must be `<tag>` + a JSON object in which the placeholder is a
whole string value** — the id is set structurally, never pasted into text, and a blob id from
the server is accepted only as a canonical UUID.

Both apps send chat and DM attachments this way (Apple `StreamedUpload.swift`, Android
`Uploads.kt`) and decrypt downloads file to file. Still in memory: a photo while its metadata
is stripped (it has to be decoded), feed/story photos and avatars. Video metadata is not
stripped.

### Server behaviour apps rely on

- `POST /api/channels/:id/messages` **requires** `message_id`. The author repeating a send under
  its own id gets `200 { message_id, created_at, duplicate: true }`; anyone else's id is `409`.
  A send without an id is a build ≤ 42: `426`, and that device's `GET /api/e2ee/sealed/inbox`
  answers `426` from then on with a sentence those builds show verbatim.
- Every authenticated request from the core carries `x-skwod-build: 44`.
- `GET /api/channels/:id/messages` returns `cleared_at`; `channel_cleared` carries it.
- New CLI: `skwod backup`, `skwod restore`, `skwod move-data` (docs/SELF-HOSTING.md).

## Build 45: security-audit fixes

Bindings must be regenerated (`build-core.sh`) for the two additions; the rest is behaviour.

### Added

| Method | Notes |
|---|---|
| `delete_account(user_id: String)` (async, throws `CoreError`) | Swift `try await client.deleteAccount(userId:)`, Kotlin `client.deleteAccount(userId)`. Deletes an account for good: the signed-in one, or — for the instance owner — any other. The request is signed by this device (op `delete-account`, target = the user id) on a session bound to it. **Apps must call this instead of sending `DELETE /api/auth/users/{id}` themselves**: once the calling account has a device, the server answers a bare-token delete `403`. Errors are the usual ones (`Forbidden` for a non-owner deleting someone else, `NotFound`, the owner's account cannot be deleted). |

| `process_notification_inbox()` (async, throws `CoreError`) | Swift `try await client.processNotificationInbox()`. **The notification extension calls this instead of `process_control_inbox`.** It syncs and decrypts the sealed mailbox and puts the client in notification-extension mode for the rest of its life: no device registration, no prekey refill, no signed-prekey or delivery-key rotation, no new sender key, no key upload — in this call and in every later one on that client. Provision requests that arrive are persisted and fulfilled by the app's next sync. Android has no such extension and does not call it. |

### Changed behaviour, same signature

- **Channel wire v2 (build ≤ 42 history) is still read, without server-supplied metadata.** The
  version byte is outside the ciphertext, so the plaintext decides: a body that is a v3 body is
  treated as v3 whatever its label (sealed id / reply target / edit flag); any other body under
  a v2 label is shown as plain text with `reply_to_id = nil` and `is_edited = false` — the
  server's values for those are ignored. Once a sender device has been seen writing v3 in a
  channel, a v2 body it sealed later (by its own signed sender-key counter) is skipped: no row,
  no placeholder, no re-ask. Rows already in the cache are untouched. docs/SECURITY.md
  "Channel messages from build 42".
- **A contact's device that is gone vouches for nobody.** Once a contact's device is absent from
  the directory listing (or the contact's own device said it removed it) it can no longer vouch
  for a new device, and it does not come back by being listed again: both show up as
  `unverified_contact_device` notices and the device is held (`contact_status(..).unvouched > 0`).
  This includes the listing in which the old device first goes missing: a new device that
  appears together with its linker's disappearance is HELD. (An honest "link the new phone,
  then remove the old one" is unaffected for contacts who saw the link while the old phone was
  still listed; one who only looks afterwards sees the new phone as unvouched until another
  live device of the contact links it or the contact is verified again.)
- **Restore with a young recovery key waits for approval before the backup is even fetched.**
  A build-45 server does not hand a backup under a recovery key younger than 7 days to a new
  sign-in. `restore_key_backup` then files a restore request (`POST /api/e2ee/key-backup/request`)
  and fails with `RecoveryPending` exactly as before; the account's other devices get the same
  `recovery_requested` notice (`approve_recovery` / `cancel_recovery` unchanged), and
  `retry_restore(pin)` completes it once approved, with the seasoned PIN, or after the 7-day
  hold. The recovery key is kept in memory for `retry_restore`; after an app relaunch call
  `restore_key_backup` again with it (same request, nothing is lost). Only when the server
  cannot tell which device the backup restores does it fail with the `RECOVERY_KEY_TOO_NEW`
  explanation (`Invalid`).
- **A send that reaches no recipient device always fails.** A contact whose only listed device
  is held (e.g. they replaced their phone and this device only looked afterwards) makes
  `send_dm` fail with `IdentityChanged` and raises `unverified_contact_device`, verified or
  not: show "their devices changed" and offer `accept_identity_change`. Provisioning a member
  none of whose devices can be sent to now returns an error instead of succeeding quietly.
- **The mailbox delivery key rotates by itself**: after a member or a contact's device is
  removed, after this account leaves or is removed from a server (noticed from `GET /api/servers`,
  asked at most every 5 minutes), within minutes and at most once per 10 minutes — and at least
  every 7 days. Until now only `block_user` did. It happens inside `process_control_inbox` /
  `maintain_keys`; apps call nothing new. A state written by build ≤ 44 rotates once on its
  first sync after the update. The engine state gains two sections (`0xD1`, `0xB5`) that older
  builds skip.

### Build 45, second batch: the core audit (C1 and the engine/crypto findings)

Bindings must be regenerated (`build-core.sh`) for the additions (four methods, one record field); the rest is behaviour the
apps should know about. docs/SECURITY.md "Identity keys never change by themselves" and "What
the server cannot do to local state".

#### Added

| Method | Notes |
|---|---|
| `forget_space(server_id: String)` (async) | Swift `await client.forgetSpace(serverId:)`. Drops everything this device trusts about one space (pinned owner, space key, roster, channel sender keys). The only way to let a later join pin a different owner. Call it from a deliberate, confirmed user action ("leave and forget", "this skwod has a new owner — join again"), never in response to a server event. |

| `channel_opened(server_id: String, channel_id: String) -> Bool` (async) | Swift `await client.channelOpened(serverId:channelId:)`. **Apps must call this when the user opens a channel from a server's channel list.** It confirms, on this device, which server the channel belongs to — the thing a later clear (or deletion of someone else's message) by that server's owner is checked against. A channel the user never opened, created or joined through keeps its cached history when the owner clears it; and an owner can only announce a clear for a channel their own device has confirmed. Writing in a channel confirms nothing. Returns `false` (and a `channel_remap_refused` notice follows: `device_id` = the channel, `server_id` = where it is confirmed) when the channel is already confirmed in another server. Never call it for every channel a listing returns: the point is that a listing confirms nothing. |

| `dm_is_group(conversation_id: String) -> Bool?` (async) | Swift `await client.dmIsGroup(conversationId:)`. Whether a direct conversation is a group, as fixed on this device the first time it was used — by the group marker sealed inside the first message received in it, or by the user's own first send. `nil`: never used here. **Use this (and `DmEvent.is_group`) to decide how a conversation is presented, not the server's `is_group`.** |
| `DmEvent.is_group: Bool` (new record field) | Set on every DM event from the same binding. |
| `safe_instance_id(raw: String) -> String` (sync, free function) | The server's instance id when it is 1–64 characters of `[A-Za-z0-9-]`, otherwise `h-` + 32 hex characters (a stable hash). `fetch_server_identity` now returns its `instance_id` through this, so the value is always safe as a key, file name or path component. Apps that read an instance id from anywhere else (an invite, a stored record) should pass it through this instead of their own check, so both sides agree. |

#### Changed behaviour, same signature

- **Group or 1:1 is sealed by the sender (apple A5).** A direct-message payload for a group
  conversation is wrapped with the group's member list inside the ciphertext; a 1:1 payload is
  bare. A bare payload is never filed in a group conversation, a wrapped one never in a 1:1, and
  a group message only in the group of exactly the members it names; on first use the server's
  participant list must agree with the marker. Consequences: a build-44 device's group messages
  are not delivered to build-45 devices (they arrive bare) and build-44 devices drop build-45
  group messages (an unknown payload) — 1:1 messages are unaffected; and group membership is
  fixed at first use on each device.
- **`ChannelPage` no longer carries the server's `cleared_at`** (apple A3 / engine M1): the engine
  itself drops the field, so no caller can purge on it.
- **`list_channels` leaves out a channel the server lists under one space while this device has
  it placed in another**; a confirmed placement is never moved by a listing.
- **`join_space` / `join_by_code` can now fail** when the server answers with the id of a space
  this device already has an owner pinned for and names a different host. The error is
  `Protocol`; a `security_notices` entry `owner_change_refused` follows (`user_id` = the host the
  server named, `server_id` = the space). Nothing was changed. Apps should say that the invite
  claims a different owner and offer `forget_space` only as an explicit choice. A join never
  replaces a space key the device already holds.
- **`identity_changed` notices now also mean "someone presented another key for this device and
  it was refused".** `device_id` is set, `was_verified` says whether that contact was verified.
  Sends are not held and the contact's safety number is unchanged. The notice has the same kind
  and shape as a real change, so an app cannot tell the two apart from the notice alone; what
  distinguishes them is `contact_status(user_id)`: after a refused impersonation `sends_held`
  is false and the safety number is the one already shown. Wording that fits both: "someone
  presented a different key for X's device". At most one per device per hour.
- **`device_removed` notices** are now also raised when another of the account's devices tells
  this one that a device was removed (it stops being trusted here at once).
- **`channel_cleared(channel_id, cleared_at)` no longer deletes anything by itself.** It reads the
  mailbox; the cache is emptied only if a sealed clear from the server's owner (or one of the
  user's own devices) is there. Keep calling it on the realtime event. `fetch_channel_messages`
  likewise ignores the server's `cleared_at`. A clear by a moderator who is not the owner does
  not empty other members' caches.
- **A message another member deleted disappears when their device's sealed deletion arrives**
  (through any mailbox sync), not when the server serves a tombstone. An author's deletion
  applies to their own messages everywhere; deleting someone ELSE's message reaches other
  devices only from the pinned owner — a moderator who is not the owner removes it from the
  server and from their own devices only. `delete_channel_message`
  and `clear_channel_messages` / `clear_server_messages` send those sealed messages themselves.
- **Channel rows and reactions from someone this device does not accept as a member are not
  returned** (held members included: let them in first).
- **Reactions**: only reactions that open for that message and that user are returned, so
  `MessageReaction.emoji` is always present. Reactions written by build 44 are no longer shown
  (they could be re-attributed), and the server-visible tag now differs per message.
- **`refresh_blocks` / `list_blocks`** can return entries with an empty `username`: people this
  device drops whom the server does not (or no longer) list. The server's list never unblocks
  anyone; an unblock made on another device has to be repeated here.
- **Direct messages**: a send into a conversation that is bound to other people fails with
  `Protocol` ("that conversation is with someone else"). Apps already keep one peer per direct
  id; group conversations are bound to the members they were first used with.
- **`recovery_fingerprint()` and the `fingerprint` of a `recovery_requested` notice are now
  `XXXX-XXXX-XXXX-XXXX`** (19 characters, was 9). Server and clients compute it with the same
  function, so both must be build 45; a build-44 device shows a code that never matches.
- **`passphrase_problem` / `enable_key_backup` refuse guessable passphrases** (common passwords
  with digits, keyboard runs, repeats), not only short ones. Show the returned sentence.
- **`restore_key_backup` can fail** with `Protocol` ("this backup is older than one this device
  has already seen") on an install that has uploaded or restored a newer backup: the server is
  serving a stale blob.
- **Engine state** gains two sections (`0xE1`, `0xE2`) and the backup blob one (`0xE3`); older
  builds skip them. Two `Content` variants are appended (`ChannelClear`, `ChannelDelete`); a
  build-44 device drops them unread, so its cache is not emptied by a build-45 owner's clear.

### Build 45, third batch: what the build-45 server requires of a client

Bindings must be regenerated (`build-core.sh`) for four additions.

#### Added

| Method | Notes |
|---|---|
| `bind_session() -> Bool` (async, throws `CoreError`) | Swift `try await client.bindSession()`. **Apps call this right after `attach_cache` (and `set_pinned_server_key`), before their own first authenticated request and before opening the realtime socket.** A build-45 server refuses a session that is bound to no device everything but linking, restoring and binding once the account has a device (`403 device bind required`). `false`: this install is not a device of the account yet (unregistered, or a restore still waiting) — nothing to bind; registering, completing a link and restoring bind the session themselves. Throws `Superseded` / `DeviceRemoved` (read `device_state()` afterwards) and transport errors (call again when the server is reachable). One request per client; later calls return at once. |
| `delete_account_and_ban(user_id: String)` (async, throws `CoreError`) | The instance owner's "delete and ban": like `delete_account`, and the username and the identity keys of the account's devices cannot sign up or register on this instance again; the invite it signed up with is revoked. Not for one's own account. |
| `purge_server_messages(server_id: String, older_than_ms: Int64)` (async, throws `CoreError`) | Retention purge, signed by this device (`purge-messages`). No app screen uses it yet; an app that adds one must go through this. |
| `delete_space(server_id: String)` (async, throws `CoreError`) | Delete a space on the server (its owner), signed by this device (`delete-server`). Local trust state is untouched — `forget_space` is a separate, deliberate step. No app screen uses it yet. |

#### Changed behaviour, same signature

- **`clear_channel_messages`, `clear_server_messages` and `set_voice_config` are signed by this
  device** (ops `clear-channel`, `clear-server`, `voice-config`) and bind the session first.
  They can therefore now fail with `Superseded` / `DeviceRemoved`. An install with no device
  (a host that has not registered one) still sends the token alone. `set_voice_config` trims
  its three values before signing, as the server does before storing.
- **A device restored onto another install makes what it held rotate.** When the directory
  lists a device — a contact's or one of the account's own — at a higher `generation` (the
  server's `device_rekeyed`), the delivery key and the sender keys that device was a holder of
  are replaced on the next maintenance / send. Apps call `refresh_devices_of(user_id)` on the
  realtime `device_rekeyed` event for someone else (payload `user_id`), as they do for
  `device_removed`; nothing else is new.
- **The realtime event `backup_fetched`** (topic `user:<me>`, payload `{ "at": ms }`) is the
  server saying the account's key backup was downloaded by a session that is not one of its
  current devices. It carries nothing the core can check; apps show it as a notice ("if this
  was not you, change your password and save a new recovery key").

- **Fixed at integration:** the `fingerprint` of a `recovery_requested` notice was cut to 16
  characters; it is now the full `XXXX-XXXX-XXXX-XXXX` that `recovery_fingerprint()` shows on
  the restoring install. And a new sign-in can file its restore request
  (`POST /api/e2ee/key-backup/request`) with bound sessions required — before, the server's
  new default refused it and restore by approval failed with `403 device bind required`.

#### What the apps do with it (build 45 apps)

- Bind in the workspace bind, after `attach_cache` / `set_pinned_server_key` and before the
  client goes up (lists, socket, push), and again before each inbox sync until it succeeds;
  link, restore and register re-run the bind through the normal "device became active" path.
- A direct conversation's banner comes from `contact_status` and from queued sends that failed
  on the contact's keys — never from an `identity_changed` notice alone. Accept calls
  `accept_identity_change`, then retries those sends; failed sends read "Not delivered".
- `DmEvent.is_group` decides group or direct when an event is filed; an unclaimed direct entry
  gives way to a group-marked event, a claimed one keeps its id (audit A16).

### Build 45, final review (M1, M2, L1, L2)

#### Changed signatures

| Function | What changed |
|---|---|
| `accept_identity_change(user_id, device_id, shown)` | **New `shown: String`** (audit L2): the `accept_fingerprint` of the `ContactStatus` the banner (or notice, or safety-number screen) was drawn from. Only that exact device-and-key set is accepted. If the directory lists anything else by the time of the tap — a device added, removed or re-keyed — nothing is accepted and `CoreError.IdentityChanged` comes back: read `contact_status` again and show the banner for the new set. An empty or made-up `shown` accepts nothing. |
| `ContactStatus` | **New field `accept_fingerprint: String`**: hex SHA-256 over the live devices with their keys and the held (unvouched) devices with theirs — what "Accept" would take on. |

#### Added

| Function | Purpose |
|---|---|
| `unconfirmed_restored_devices() -> [String]` | Devices of this account a backup restore brought back that are not confirmed yet (audit M2). The backup may be older than the account (the host can serve an earlier blob that still opens) and list a device removed since. Nothing is sent to these devices, nothing they vouch for is admitted, nothing they send is read, and **none of them can confirm itself or another**. One is confirmed by the sibling set of an ALREADY-CONFIRMED device of the account, or by the user. **A restored install with no confirmed device keeps every restored device unconfirmed until the user confirms it.** A confirmed sibling's removals drop a stale device. The Devices screen asks "Is this your device?" for each. |
| `confirm_restored_device(device_id)` | The user's "yes, this is my device" for one of them. It is sent a session reset, and answers with the account's current set and removals. A removed device is never brought back by this (error). |

#### Changed behaviour, same signature

- **Restore** (`restore_key_backup`, `retry_restore`): restored siblings start UNCONFIRMED (above).
  A live build-45 sibling queues its sibling set and removals for a sibling whose generation rose
  or that came back restored; the restored install acts on them once that sibling is confirmed.
- **Backups** carry the contacts' removed devices (`contact_tombstones`) in a section of their
  own; older backups restore as before. A device answers a CONTACT's session reset (a restore)
  with its own account's removals.
- **Restore requests** (server, audit L1): several installs may each have a request for the
  same device (up to three live); each is listed in the device listing's `recoveries` with its
  own `request_id` and code. Apps keep each one as its own prompt; approving one ends the
  others. A request completes by the 7-day hold only if it was never contested; a contested
  one needs an approval, the PIN or the recovery key. New realtime event
  `device_recovery_multiple` (`{device_id, waiting, at}`): more than one install is trying —
  apps show "More than one install is trying to restore your account". A new filing while a
  request is granted, or while three are live, answers `409`.

#### Apple only (no FFI)

- Push (audit M1): no raw-token registration any more; a skwod that refuses wake credentials
  gets none and Settings says its host needs updating. A VoIP or alert wake without a
  `skwod_cred` this install registered is never rung and never dials a host.

## Build 46

### Added

| Function | Purpose |
|---|---|
| `instance_name() -> String?` | The skwod's name as its owner set it on the host (`GET /api/instance/name`, signed in). `None` when unset, and from an older host (404). A LABEL the host supplies: apps hold it to the shared host-name rule (the apps' shared test vectors, `skwod-names.json`) and always show the host key beside it. |
| `set_instance_name(name) -> String?` | The instance owner names the skwod (`PUT /api/instance/name`). Device-signed, op `instance-name`, target `""`, payload = the name's bytes exactly as sent (the host checks the signature over the raw string, then trims it and refuses control/invisible characters and more than 64 characters). Empty clears it. Returns the name the host keeps. A non-owner gets `Engine` with "http status 403"; a refused name "http status 400". Apps check the name against the shared rule first. |

### Not in the core (decided by the apps, same rule on both)

- **Whose @everyone counts** (`EveryoneRule` / `Mentions.everyoneSenders`): the pinned owner
  (`space_owner`), plus members whose roles grant Administrator or Manage Server. Roles are the
  server's word, so an admin counts only when listed as a member, not held (`held_members`) and not
  blocked. The iOS notification extension gets the resulting ids per channel from the app (in the
  sender sets, key `everyone:channel:<id>`); it asks the server nothing about roles.

## Build 48 — p2p connect never hangs; relay hint in links

| Function | What changed |
|---|---|
| `p2p_connect_hinted(node_id, public_fallback, relay_url)` *free, new* | `p2p_connect` plus the host's home relay (`P2pInvite.relay_url`). The hint is dialed only with `public_fallback` and only if it is an allow-listed n0 relay. |
| `p2p_connect(node_id, public_fallback)` *free* | Same signature. The WHOLE call (bind, lookup, dial, admission proof, loopback proxy start) is now bounded by 20 s and fails with `Engine { "could not reach the host: timed out" }`. A failed endpoint is closed off the caller's path. |
| `p2p_connect_timeout_secs() -> u32` *free, new* | The budget above, for the apps' own backstop timer. |
| `p2p_format_share_link(node_id, join_code, fallback_url, relay_url)` *free* | **New 4th argument** `relay_url`: kept as `&r=` only if allow-listed (`*.relay.n0.iroh.link`). |
| `P2pInvite.relay_url` | New field: the `&r=` / `?r=` hint, or `None`. |
| `GET /api/instance/p2p` (server) | Adds `relay_url`: the host's current home relay (only with public fallback, only allow-listed). |

## Build 48 — "Add a device" by QR (`pairing.rs`, docs/SECURITY.md "Adding a device by QR")

| Function | What it does |
|---|---|
| `pairing_new_offer(node_id, relay_url, username, user_id, now)` *free, new* | Existing device: a fresh offer (new 80-bit link code, expires `now + 300`, and `commitment`: 32 hex chars committing to a nonce kept inside this process's core). `PairingOffer` has a `commitment` field. |
| `pairing_qr_encode(offer)` / `pairing_qr_decode(text, now)` *free, new* | The strict, versioned QR text `skwod-pair:1:…` (seven fields, the last the commitment); decode refuses expired / over-long offers. |
| `pairing_offer_link(offer)` *free, new* | The share link (node id + relay hint) to dial the host. |
| `SkwodClient.instance_p2p() -> InstanceP2p?` *new* | `GET /api/instance/p2p`: node id, current home relay, and `qr_pairing` (the host set `SKWOD_QR_PAIRING=1`). Offer QR pairing only when `qr_pairing` is true. |
| `SkwodClient.register_pairing_offer(offer)` *new* | Existing device, BEFORE showing the QR: registers the offer (device-signed). A new device can only pair with a registered offer. |
| `SkwodClient.pair_begin(offer, now)` *new* | New device, NO session (client made with the p2p loopback base URL and an empty token, cache attached first), only after the person said yes to "Join … as …?": opens a session-less pair request. Returns nothing: the emoji come from `pair_poll`. |
| `SkwodClient.pair_poll(offer) -> PairProgress` *new* | New device: `Waiting`; `Confirm { emoji }` (five) once the existing device revealed its nonce (checked against the offer's commitment); `Paired { device }` once approved — ONE session claimed (signed by its identity key), linked and registered. Show "Approved on your other device · <short key>" before signing in with `device.session`. Errors when the offer expired, was denied or contested, or the nonce does not match ("did not match"). `PairedDevice { session, device_id }`. |
| `SkwodClient.pairing_candidate(offer, now) -> PairingCandidate?` *new* | Existing device: `PairingCandidate { choices, identity_key, request_id }` — four shuffled five-emoji sets, one real, stable per offer — approving nothing; `None` while nobody has asked. The first call that sees a request pins its key and reveals the nonce for it. Errors once expired / used, when the offer is contested, when another key appears after the reveal, or when the app restarted since making the offer (the nonce is gone: make a new code). |
| `SkwodClient.approve_pairing(offer, candidate, picked, now) -> bool` *new* | Existing device: `picked` is the set the person chose. A wrong pick denies the request and burns the offer (error). A right one waits ~2 s, re-checks the request is uncontested and the same key, then approves. Single use, refused after expiry or when contested. |
| `SkwodClient.deny_pairing(offer, candidate)` *new* | Existing device ("None of these"): refuse the candidate; the offer is burned. Needs a session bound to this device (the core binds first). |
| Server `POST /api/e2ee/pair-offers` (device-signed), `POST /api/e2ee/pair-requests` (no session), `GET /api/e2ee/pair-requests/by-offer/:offer_id`, `POST …/:id/reveal` (bound session; the nonce for the key seen, once), `POST …/:id/approve` (only after the reveal), `DELETE …/:id` (deny; bound session, limited), `POST …/:id/claim` (signed by the request's identity key; carries the nonce once revealed) | All 404 unless `SKWOD_QR_PAIRING=1`. An unknown / expired / consumed / other-username offer gets a decoy request id and nothing is stored. Offers are stored for at most 5 minutes and consumed on approve, deny, contest and register; every step checks the offer's expiry; a claimed but unregistered session is revoked on contest or expiry. Migration 0019 adds `device_pair_offers` and `device_pair_requests` (separate from `device_link_requests`); 0020 adds `consumed`, `nonce`, `registered`, `session_hash`. |
| p2p proxy (`skwod-net/src/proxy.rs`) | Also stamps `POST /api/e2ee/pair-requests` with proof of work, as for signup/login (the host answers 428 without it). The polled `…/claim` is not stamped; the host asks no work for it. |
| Apps | Apple: `NewDevicePairing.swift` (join question → waiting → five emoji → approved → enter), `PairingViews.swift` (pick among four, "None of these"), `PairingCopy.swift`; `signIn(…, pairedLocalId:)`. Android: `AppModel.pairingStart/pairingPoll/pairingEnter/pairingDrop`, `adopt(…, pairedLocalId)`, `PairNewDeviceDialog`, `AddDeviceDialog`, `PairingCopy.kt`. The Mac reads a QR from an image (no camera scan). |

## Build 51 — the cache is let go at once (`cache_lease.rs`)

| Function | What it does |
|---|---|
| `SkwodClient.cache_lease() -> CacheLease` *new* | Taken BEFORE `attach_cache`, by an app that shares its caches with another process under a lock (iOS). Holds neither the client nor the cache. |
| `CacheLease.detach()` *new, plain call* | Ends the client's use of its cache for good, from any thread and without the async runtime; waits only for the database call in progress. An `attach_cache` on its way fails with `NoCache`. From then on what the client receives is not acknowledged (the server hands it out again), what it seals is not sent, and writes fail with `NoCache`. Make a new client. |
| `CacheLease.detach_if_idle() -> bool` *new, plain call* | The same, unless a registration, link, pairing poll, reset or restore is going on (the host would know a device this install does not remember): `false`, ask again. |
| `CacheLease.is_over() -> bool` *new, plain call* | Detached, or the client is gone. |
| `SkwodClient` before (and while) `attach_cache` *changed* | The engine's state and event stores are installed when the client is made and read the cache slot when called; `attach_cache` loads the state and fills the slot under one hold of the engine. With no cache in the slot nothing sealed leaves and nothing read is acknowledged — only a client made for memory (`allow_without_cache`, tests and tools) takes memory for stored. |
| `SkwodClient.go_online(base_url, token, pinned_server_key) -> bool` *new* | A client made with no way to its host (its cache open, its outbox usable) is given one: same client, same open cache. The pin is applied first (an error changes nothing: the client still reaches nobody), then the session is bound, as `bind_session` does; the new way is kept only if that worked — on an error (host not reached, superseded, removed) the client keeps its old way and the app binds anew. |
| `pair_poll` | Needs the cache attached (a poll may register): `Cache` error without one. |

Prekeys and a rotated signed prekey are stored before they are uploaded. Android: nothing to do (it has no
second process and no such lock).

## Build 51 — why a call did not connect

| Function | What changed |
|---|---|
| `CoreError.Voice { code }` *new variant* | From `voice_config`, `ensure_voice_channel` and `voice_token` only: `off`, `starting`, `no_access`, `unreachable`, `unavailable`, `port_taken`. A code for the apps' own sentences; nothing a host wrote is in it. Other failures (an update, a replaced sign-in, a removed device) are what they were. |
| `VoiceConfig` | New fields `status` (`on`/`starting`/`off`), `reason` (short code or empty), `bundled` (the skwod runs its own call server), `external` (another one is saved). A host before build 51 says only `configured`: `status` then follows it. |
| `SkwodClient.clear_voice_config() -> bool` *new* | Owner only, device-signed (op `voice-config-clear`): forget the saved call server, its key and secret. `false` = none was saved. |
| `SkwodClient.voice_tunnel() -> P2pVoiceStats?` *new* | The p2p voice tunnel's counters for this session; `None` without p2p. |
| `P2pVoiceStats` | New fields `undelivered` (answers this device could not hand to the call) and `accepted` (signaling sockets the call server accepted). |
| Server `GET /api/voice/config` | Adds `status`, `reason`, `bundled`, `external`. `configured` and `url` are unchanged (what a 0.50 app reads). |
| Server `PUT /api/voice/config` | 409 on a skwod that runs its own call server with none saved (a 0.50 owner app shows its "couldn't save" sentence). |
| Server `DELETE /api/voice/config` *new* | Owner, device-signed. |
| Server `POST /api/channels/:id/voice-token` | No call server: **503** `{ code: "voice_off" \| "voice_starting", reason }`, after the permission checks. Was 403 (no credentials yet) or 200 with `url: null` (credentials, call server down). A 0.50 app shows its generic sentence for both the 403 and the 503; for the `url: null` case it used to say "Calls aren't set up on this Skwod." Its own gate (`configured: false`) still comes first in all of them, except when answering a ring. |

## Build 52

| Function | What changed |
|---|---|
| `p2p_set_in_front(in_front: bool)` *new free function* | The app is in front and active (or not). While in front, a replacement behind a front waits at most ~10 s after failures; coming back to the front starts from the short wait. Defaults to `true`. |
| `SkwodClient.voice_token` | The call-server URL is checked in the core (`call_url.rs`): global unicast addresses, the core's own tunnel URL, or a name whose every answer is global; anything else is `CoreError.Voice { code: "other" }`. The URL returned is the normalized one. |
| `SkwodClient.list_channels` | Leaves out a channel the host marks `can_read: false` (new field in the server's channel list; absent from older hosts). |
| `SkwodClient.set_rotation_key(key: String?)` *new* | The key of a session rotation whose answer is still outstanding (the one stored with the record before `rotate_session`); `None` once the fresh token is stored. `change_password` and the reset register (`reset_devices`, `reset_devices_forgot_pin`) send it as `x-skwod-rotation-key`, so the host keeps the unused successor. |
| `P2pSession.logout(timeout_ms, rotation_key: String?)` / `P2pSession.end_session(unregister_push, timeout_ms, rotation_key: String?)` | New last argument: the outstanding rotation's key, sent with the sign-out over the member connection (the host then also ends the unused successor). `None` as before. |
| `rotate_session` | A build 52 host answers a repeat with the same key with the SAME token. |
| `set_hosted_here(base_url: String?)` *new free function* | The base URL of the skwod this device runs itself (a loopback address with no path), or `None` to clear. The Mac host manager calls it with its own server's proven address and clears it when the child goes. Only for that base does `voice_token` accept a call server on this device's loopback; a base that merely looks like loopback (a p2p front whose session lookup missed, a port-forward) does not count. |

## Build 53

No change to the UniFFI surface. Behaviour behind it: through a p2p session, the core's anonymous
requests (sealed-sender deposits, the trust root, the session-less pair request and its claims —
made by `send_dm`, the sender-key / space-key hand-offs, `pair_begin` / `pair_poll`) go over a
throwaway member of their own instead of the session's member connection (`SECURITY.md` →
Metadata); over https each is made on a new connection. They may take a dial longer the first time
in a batch, and fail (as unreachable) rather than use the member connection when no throwaway can
be dialed. The apps need no change: they make no anonymous request themselves.

## 0.58 — threads and message retention (`threads.rs`, `retention.rs`)

`THREADS-PINS-REPLIES.md` ("Threads"), `RETENTION.md`, `SECURITY.md` → "Threads and message
retention (0.58)". Additive: nothing existing changes signature; the new record fields have
defaults.

| Function / type | What it does |
|---|---|
| `MessageTrailer` | New `thread_root: String?` (trailer key `t`, default `null`): read by `message_trailer`, written by `encode_trailer` (ids of 1 to 64 characters of `[A-Za-z0-9._:-]`; anything else is left out / read as absent). |
| `Message` | New `thread_root: String?` (default `null`): set only when the trailer's `t` names a message this device holds in the same channel that is not itself a thread reply. Hide such a row from the channel's main list and show it in its thread; `null` = an ordinary message (or reply). |
| `thread_summary(channel_id) -> [ThreadSummary]` *new* | The channel's threads from the newest 5,000 messages held: newest activity first. |
| `ThreadSummary { root_id, reply_count: u32, last_reply_at: i64, last_repliers: [String], following: bool, unread: u32 }` *new record* | `last_repliers`: newest first, each once, at most 3 (`__me__` for this account). `unread`: replies from others after the thread's read marker. |
| `thread_messages(channel_id, root_id) -> [Message]` *new* | The root (if held) then its replies, oldest first. |
| `followed_threads(channel_id) -> [String]` *new* | Roots whose replies notify this account: started it, wrote in it, or "Follow"; minus "Unfollow". A thread reply notifies only if its `thread_root` is in this set or it mentions this account; the same set decides whether its replies count toward the channel's unread number. |
| `set_thread_follow(channel_id, root_id, follow: bool)` *new* | Local only. `Invalid` for a non-channel id or a malformed root id. |
| `mark_thread_read(channel_id, root_id, read_at: i64)` *new* | Local only; never moves back. |
| `edit_channel_message` | Same signature; an edit of a thread reply keeps its `t` when the new text carries none. |
| `retention_policy(server_id) -> RetentionPolicy?` *new* | Fetch and check the skwod's retention statement (signed by the pinned owner, newest `seq`, not post-dated), then purge locally. `null`: none set or a server from before 0.58 (hide the setting). Call on `retention_changed` and when the settings open. |
| `set_retention_policy(server_id, max_age_ms) -> RetentionPolicy` *new* | The skwod's **owner** only (refused locally otherwise, and on an older server). `max_age_ms`: `0` (Off), 1, 7, 30, 90 or 365 days in ms; anything else is refused. |
| `apply_retention(server_id) -> u32` *new* | Run the local purge now (fetching the policy at most every 30 s; offline, the accepted policy still applies). Returns how many messages went. Call at launch for each skwod. |
| `RetentionPolicy { max_age_ms: i64, set_at: i64, set_by_device: String }` *new record* | `max_age_ms = 0` is Off. `set_at = 0` / `set_by_device = ""` until fetched since launch. |
| `fetch_channel_messages`, `load_older_channel_messages` | Same signatures. Under a policy, a row the host dates older than the period is not stored, and after each sync the channel's rows first stored here longer ago than the period are deleted (with their reactions). |
| `list_channels` | Also reads the skwod's retention statement (at most every 30 s) and purges. |

Cache: a new `first_seen_at` column on message rows (added in place; existing rows take the time
it was added). System rows: new `kind: "retention_changed"` (`user_id`: the owner, `max_age_ms`),
written by the core into each confirmed channel when a newly accepted policy changes the period;
show "<Owner> set messages to be deleted after <period>" or "… turned off automatic deletion".

Realtime: new `retention_changed { server_id }` on `server:<id>` (call `retention_policy`).
Nothing else changes for older apps: thread replies show as ordinary replies there, and they keep
their messages until they update.

## Build 55 — a contact's key change is held until this member decides

`SECURITY.md` → "A contact's key change is held until each member decides".

| Function | What changed |
|---|---|
| `ContactStatus` | `sends_held` is true for ANY contact with a held key change (not only a verified one). New: `held_incoming: u32` (messages from the new key held — show ONE row), `key_blocked: bool` (the user blocked a new key; nothing else held), `was_verified: bool`. `accept_fingerprint` covers the live devices and the held keys — never a blocked one. |
| `accept_identity_change(user_id, device_id, shown)` | Takes on exactly the held keys `shown` covers (refused with `IdentityChanged` if that set changed); never lifts a Block. Delivers what was held, in order, sends the held DMs (it flushes the outbox) and tells the user's other devices. |
| `reject_identity_change(user_id, shown)` *new* | "Block this key": discards what the held keys sent and drops what they send later; held DMs to the contact then fail ("Not sent: you blocked their new security key."). Told to the user's other devices. |
| `unblock_identity_change(user_id)` *new* | Undo: the blocked keys are held (and asked about) again. Local to this device. |
| `take_held_arrivals() -> Vec<String>` *new* | Contacts a held message arrived from since the last call — once per hold. A notification says at most "Message held: <Name>'s security key changed", and only with a name the app trusts. The NSE calls it after `process_notification_inbox`. |
| `PendingSend` | New `held_for: String?`; `state` may be `"held"` (waits for the user's decision on `held_for`'s key — show "On hold — waiting for you to accept <Name>'s new key"; it is not a failure and needs no Retry). A send queued behind a held one in the same conversation is shown held too. |
| `OutboxReport` | New `held: u32`. |
| `take_security_notices` | `identity_changed` with an empty `device_id` now means "a hold started" for any contact; the per-device `unverified_contact_device` of the same key change is folded into it. |

## Build 65 (0.56.1) — adding a device always works

Additive. `SECURITY.md` → "Adding a device by QR" (reliability) and Metadata (build 53 throwaways).

| Function | What changed |
|---|---|
| `CoreError.NotSent { detail }` *new variant* | NOT sent: nothing of the request reached the host (no stream to it was opened, and the host had not answered anything yet), and asking the same call again may work (no throwaway member could be dialed in time, or the connection was being checked after the app came back). Said by the core itself, never made from anything a host wrote. Thrown by `pair_begin`, `pair_poll`, `pairing_candidate` and `instance_p2p` only (every other call is unchanged: the same failure is `Engine`, with the same words as before). `detail` is the core's own words (`client error: transport error: …`). A session that is gone or relays turned off is NOT this (it stays `Engine`): asking again would not help. |
| `CoreError.NoAnswer { detail }` *new variant* | Sent (or maybe sent), and no answer came: the host may have acted on it. Same four calls only. Also any failure after the host answered 428 (asked for a stamp of another window or more bits): such a request is never `NotSent`, so a host cannot make it be retried, stamp and all, again and again. `pair_begin` is not repeated by the apps on this. A `pair_poll` may be asked again while the request is waiting or showing emoji; but a poll whose answer was the approval itself (the one session) cannot be repeated: the host has marked the request claimed and answers the next poll 404 ("this pairing was not approved, or it expired"), so that pairing cannot finish and a new code is needed. `pairing_candidate` may be asked again. |
| `P2pSession.end_pairing()` *new* | The pairing is over (cancelled, failed or done): the pairing throwaway — warmed or in use — closes at once, and a warm-up still dialing hands nothing over. Later pairing requests dial a new one. |
| `P2pSession.warm_pairing() -> String` *new, async* | On the new device, right after Continue (the session is up): dials the throwaway the pair request will go over while the app sets up its store. Nothing is sent on it until the request; it waits a few seconds, then closes. Returns a fixed code for the app's content-free diagnostics: `ready`, `unreachable`, `busy`, `closed`, `relays_off`. `pair_begin` works whatever it returned. |
| `pair_begin` | Through a p2p session: a pair request whose throwaway could not be dialed (nothing sent) is tried once more on a NEW throwaway inside the core (each try up to 15 s). Asking `pair_begin` again with the same offer on the same client sends the SAME request (same identity key and poll secret), which the host answers with the same request id: it never contests the offer. Errors are typed as above. |
| `pair_poll`, `pairing_candidate`, `instance_p2p` | Errors typed as above. A host's words (a body saying "being checked" or "timed out") are never `NotSent` / `NoAnswer`. |

The words are unchanged everywhere: a signed-in request over the member connection that got no
answer, or could not be sent, still says `transport error: the host did not answer`; an anonymous
one, `transport error: the host could not be reached anonymously`; a front being checked, `…being
checked; try again`. Only the type underneath is new (and only the four calls above surface it as a
new variant).

What an app does with them: ask `pair_begin` (or a poll) again on `NotSent`, with a gentle backoff,
while the code lasts and at most a handful of times (Apple: 10 for `pair_begin`); ask a poll again on `NoAnswer`; never repeat `pair_begin` on `NoAnswer`; and
decide all of it by the variant, never by reading the error's words. An app built before build 65
keeps working: the new variants reach it as an error variant it does not know (in Kotlin, its
`message` is `detail=` followed by the same words), and the core's own retry on a new throwaway
helps it all the same.

## Build 66 (0.56.1) — who can access a channel

Additive only: no existing record or function changed. `SECURITY.md` → "Who holds a channel's key"
and "Who can access a channel".

| Function / type | What it does |
|---|---|
| `ChannelOverride { role_id?, user_id?, allow, deny }` *new record* | One permission override on a channel, on a role or a member (exactly one is set). |
| `ChannelAccessKind { Everyone, Selected, Custom }` *new enum* | How a channel's overrides read. `Custom`: something else (set by hand, another tool, a drop box) — show it as such and replace it only when the person picks a choice. |
| `ChannelAccess { mode, role_ids, user_ids, is_voice }` *new record* | `channel_access`'s answer. `role_ids` / `user_ids` only for `Selected` (sorted). |
| `SkwodClient.channel_overrides(channel_id) -> [ChannelOverride]` *new* | `GET /api/channels/:id/overrides`. The owner and administrators; anyone else gets a 403 (an `Engine` error). |
| `SkwodClient.set_channel_override(channel_id, role_id?, user_id?, allow, deny)` *new* | `PUT /api/channels/:id/overrides`, as given; `0, 0` removes it. Refused for an explicit Send allow on the default role (it would let every member who may not read the channel ask for its readers). The host applies its rank and ceiling rules. |
| `SkwodClient.channel_access(channel_id) -> ChannelAccess` *new* | Reads the overrides as a mode. Same permission as `channel_overrides`. |
| `SkwodClient.set_channel_access(channel_id, selected_only, role_ids, user_ids)` *new* | `selected_only = false`: open to every member (removes the Read / Connect bits from every override). `true`: Read denied to @everyone and Read, Send, Add Reactions, Attach Files allowed to each chosen role and member; for a voice channel Connect too. Never an explicit Send allow on @everyone or on anyone not chosen; anyone not chosen whose override denies Read is denied Send as well (no drop box through a chosen role). Other bits on the overrides are kept; only changed overrides are written, closing first and opening last. The kind (text / voice) comes from the host's channel list, not from the caller. |
| `SkwodClient.restricted_channels(server_id) -> [String]` *new* | The channels of that server closed to @everyone (the listing's new `restricted`), for a lock beside their names. Any member; an older host gives an empty list. |
| Server `GET /api/channels/:id/overrides` *new* | `{ channel_id, overrides: [{ role_id, user_id, allow, deny, is_default }] }`, roles first (default role first, then by position), then members (former members are left out). |
| Server `PUT /api/channels/:id/overrides` | `allow = deny = 0` removes the override (it used to store an empty one: same effect). Announces `channels_changed` on the server topic. Same gate (Manage Roles / Administrator / owner, rank, ceiling), and now: below administrator, no override touching Read, Send or Connect, and never on @everyone or on a role the caller holds (403); a Send allow on @everyone is 400 for everyone. `GET` is owner and administrators only. |
| Server membership | Kick, leave and ban drop what the member's overrides on the skwod's channels allow; what they deny stays, and Read/Send/Connect denials from their roles become overrides on them. |
| Server roles (access) | Below administrator: no clearing or rewriting an override that holds Read/Send/Connect; no assigning, removing, deleting or reordering a role that carries one (403). |
| Server `POST /api/servers/:id/channels` | `type: voice` is 403 for a caller who can't Connect to an existing voice channel. |
| Server roles | Below administrator: assigning a role to yourself, removing one of your own, and editing or deleting a role you hold that carries a channel override answer 403 (they could reach a channel nobody granted). The owner and administrators are unaffected. |
| Server channel writes | Posting, editing, attaching and reacting need Read in the channel as well as the permission itself, unless Send is allowed by an override on that channel (a drop box). 403 otherwise. |
| Server `GET /api/servers/:id/channels` | Each entry gains `restricted` (bool). |
| Limit | At most 1000 overrides per channel: `PUT` adding one more answers 400. `channel_overrides`, `channel_access` and `set_channel_access` fail rather than act on a longer or partly unreadable list. |

Owners and administrators are never subject to overrides: they can always read every channel.
Below administrator nobody may set an override on themselves, on @everyone or on a role they
hold, so in practice only the owner and administrators can make a channel private; offer the
setting to them. A channel is only as private as its least-updated sender: an app whose core predates
scoped channel keys (`SECURITY.md` → "Who holds a channel's key") still hands its key to every
member of the skwod, so what that member writes there is readable by every member.

## 0.56.3 — roles and permissions that work

Additive only: two fields on an existing record (with defaults) and three new functions.

| Function / type | What it does |
|---|---|
| `RoleInfo.position: i64` (default 0), `RoleInfo.color: String?` (default none) *new fields* | Where the role ranks (higher outranks lower; members without a role rank 0) and its `#rrggbb` color. |
| `SkwodClient.update_role(server_id, role_id, name?, permissions?, color?, position?)` *new* | `PATCH /api/roles/:id` with only the parts given; the name is sealed under the space key like a new role's. Manage Roles, the permission ceiling (no bit you don't hold) and the rank rules (no role at or above your rank, no position at or above it). |
| `SkwodClient.rename_channel(server_id, channel_id, name) -> String` *new* | `PATCH /api/channels/:id` with the name sealed under the space key; returns it trimmed. Manage Channels and Read Messages in that channel. |
| `SkwodClient.delete_channel(channel_id)` *new* | `DELETE /api/channels/:id`: the channel and its messages, for everyone. Same permission. |
| Server `POST /api/servers/:id/roles` | `position` absent (what every app sends) now means 1, the lowest ranked position, when that is below the creator (else 0); before, 0 — the rank of a member with no role, so the holders of every app-made role could not kick, ban or manage roles against anyone. The answer gains `position`. Migration 0025: in every server with a non-default role at 0, every non-default role moves up by one (the order between roles is kept). |
| Server role events | Creating, editing, deleting, assigning and removing a role announce `roles_changed` (`{ server_id }`) on the server topic, followed by `channels_changed` when channel access may have moved (all but a create, or an edit of only the name and color). Apps re-read the member's permissions on it. |
| Server `PUT /api/channels/:id/overrides` | Below administrator: Manage Channels is protected like Read, Send and Connect (not set, not rewritten, no role carrying it assigned, removed, reordered or deleted), and an override never allows a bit the caller lacks in that channel. 403. |
| Server `GET` / `PUT /api/channels/:id/overrides`, the cap | Leaving, a kick or a ban never fails because a channel has 1000 overrides: what keeps a member out moves to `carried_denials` (migration 0050) and comes back on rejoin. One that does not fit as an override still applies, is listed as the member's, and is replaced or cleared by a `PUT` on them. Of the 1000, at most 750 are on members (400 past that), so there is room for every role's; @everyone's always fits. The `GET` answer gains `incomplete` (true: over 1000, some members' entries that deny only minor bits were left out — never a denial of Read, Send, Connect, Manage Channels or Manage Roles, nor a grant; if those alone pass 1000 the whole list is sent and the core refuses it). |
| Server `PATCH /api/roles/:id` | Needs to outrank everyone who holds the role (and not hold it), but for an administrator changing only its name or color: permissions and a position sent along count as unchanged when they are what the role has. |
| Server `PATCH` / `DELETE /api/channels/:id` | Judged in that channel (its overrides apply: a denial of Manage Channels there refuses), and need Read Messages there too; `category_id` must be a category of the same server. Both announce `channels_changed`. |

**In 0.57 and later** the two channel functions above are the 0.58 ones (`## 0.58 — rename and
delete channels`): `rename_channel(channel_id, name, topic?)` seals a bound name, and
`delete_channel(channel_id)` is the skwod owner's alone, with a signed owner statement (the host
refuses a bare `DELETE`, by a manager too). `update_role` and the `RoleInfo` fields are as above.

## 0.57

`SECURITY.md` → "Message kinds and the trailer (0.57)"; `THREADS-PINS-REPLIES.md` → "The trailer key registry". Additive, plus one
changed rule.

### Added

| Function / type | Purpose |
|---|---|
| `message_kind(text) -> MessageKind` *new free function* | `Chat`, `Shown`, `Hidden` or `Unknown` for a decrypted body, by its `\u{2}skwod/<kind>|` tag. The known kinds are an explicit list (`Shown`: `attach`, `music`, `sys`, `undecryptable`; `Hidden`: `addr`, `avatar`, `comment`, `feed`, `game`, `like`, `story`). Any other tagged body, a malformed one included, is `Unknown`: the apps draw it nowhere (chat, reply previews, search). |
| `message_trailer(text) -> MessageTrailer` *new free function* | The visible text and the invisible trailer's keys under the registry's limits: `mentions` (shape-checked only; the apps still apply their mention-range rule), `everyone`, `story_ref`. Never fails. |
| `encode_trailer(visible, trailer: MessageTrailer) -> String` *new free function* | The inverse (the record's own `visible` is ignored). Writes nothing when there is nothing to say; leaves a trailer past 4096 TAG characters off whole. |
| `queue_channel_message_after(channel_id, text, reply_to_id?, blob_ids, upload_ids, delay_ms) -> String`, `queue_reaction_after(channel_id, message_id, emoji, remove, delay_ms)`, `queue_channel_delete_after(channel_id, message_id, delay_ms)` *new methods* | The same as `queue_channel_message` / `queue_reaction` / `queue_channel_delete`, held back: shown on this device at once, but delivered (and a send's `upload_ids` uploaded) by no flush before `delay_ms` (capped at 120 000) from now. The hold is the entry's `not_before`, written in the same write as the entry and read back. If it can't be stored, nothing is queued and the call fails. Edits, `retry_send` and a released key hold reset the retry time but never `not_before`, and a restart keeps it. Deleting a held send before it is due takes it back. Like any waiting entry it holds later entries of the same conversation. A flush sends at most one deliberately held entry per pass and re-holds the other due ones for a fresh 5 to 60 s. A hold more than 120 s ahead (a clock that went back) counts as due. `resume_uploads` skips uploads owned by a held send. A reaction that undoes a queued, not-yet-attempted one (same message and emoji) takes that one back instead of queueing. The apps stagger the copies of a post sent to several skwods with these (posts, stories, comments, likes and deletes: `SECURITY.md` → "Posting to several skwods"), and flush again when they are due. |
| `PendingSend.not_before: i64`, `.waiting_behind: String?`, `.reaction: String?`, `.remove: bool` *new fields, with defaults* | `not_before`: an entry held back on purpose, until when (0 otherwise, also once it is due). `waiting_behind`: the message id of the held entry this one queued behind, in the same conversation. `reaction` / `remove`: what a queued reaction will do, so a staggered like can be shown as it will be before it goes out. |
| `MessageTrailer { visible, mentions: [TrailerMention], everyone, story_ref: StoryRef? }`, `TrailerMention { user_id, start, length }`, `StoryRef { story_id, server_id }` *new records* | `StoryRef` is the `s` key (`{"sid", "srv"}`), ids of 1 to 64 bytes of `[A-Za-z0-9._:-]`. |

### 0.57: custom stickers

`SECURITY.md` → "Stickers (0.57)". Additive. (GIF search, which was never on this surface, was
dropped from 0.57.)

| Function / type | Purpose |
|---|---|
| `sticker_list(server_id) -> [StickerRef]` *new method* | Which custom stickers a skwod has, oldest first (members only). An older host: empty. |
| `sticker(server_id, sticker_id) -> Sticker?` *new method* | Fetch and open one. `None`: removed, or this device cannot open it (no space key yet, tampered with, not a picture). A sticker is never replaced, so what was opened under an id can be kept. |
| `add_sticker(server_id, name, image) -> String` *new method* | Seal a PNG, GIF or WebP (by its first bytes) of at most `max_sticker_bytes()` with a name of 1 to 32 characters under the skwod's space key and store it. The host lets only the owner and members with Manage Server do it (`http status 403` otherwise; `409` at 60 stickers). Returns the new id. The core does not decode or clean the picture: the app does, before calling. |
| `remove_sticker(server_id, sticker_id)` *new method* | Manage Server. Pictures already sent with it stay. |
| `max_sticker_bytes() -> u32`, `sticker_mime(image) -> String?` *new free functions* | 524 288; and which of `image/png`, `image/gif`, `image/webp` some bytes are (`None`: would be refused). |
| `StickerRef { id, created_at }`, `Sticker { id, name, mime, added_by, image }` *new records* | `name` is chosen by others: show it as text only. `image` must be decoded bounded. |

Sending a sticker is not on the surface: the app sends the picture as an ordinary attachment.

### Changed behavior, same signature

| Function | What changed |
|---|---|
| `message_notifies(text)` | `false` for an `Unknown` kind (it was `true`): a later feature's messages never ring an older app. `message_is_hidden` is unchanged (`false` for them), so their rows stay in the conversation's cache scope for the build that learns the kind. |

## 0.58 — rename and delete channels, pinned messages (`channels.rs`)

`CHANNEL-RENAME-DELETE.md`, `THREADS-PINS-REPLIES.md` ("Pinned messages"), `SECURITY.md` →
"Channel rename, channel delete and pins (0.58)". Additive: nothing existing changes signature.

| Function / type | What it does |
|---|---|
| `rename_channel(channel_id, name, topic: String?) -> String` *new* | Rename (the host lets members with Manage Channels). Seals a **bound** name (AAD `skwod/channel-name-v2\|server\|channel`) and the legacy form older apps read; returns the name as stored (trimmed). `Invalid` on the name rules (1 to 100 characters, no line breaks, control or invisible characters). `topic`: optional, at most 1024 characters. |
| `delete_channel(channel_id)` *new* | The skwod's **owner** only (refused locally for anyone else, and on a server from before 0.58). Signs a `channel-delete` owner statement and the request (op `delete-channel`); this device's copy goes at once. No undo: confirm first, naming the channel. The host also refuses the feed channel and the skwod's last text channel (409). |
| `sync_channel_deletions(server_id) -> u32` *new* | Read the skwod's owner statements now and remove every channel a valid one deleted. Call on the realtime `channel_deleted` event (on `server:<id>`) and at launch. Returns how many channels were removed. |
| `take_wiped_channels() -> [String]` *new* | The channel ids this device removed since the last call (an owner's deletion or "Delete my copy"), once each, persisted until taken. The core has wiped what it holds; the app then drops what IT keeps for them (decrypted attachment files, drafts, search entries, read markers, notifications it can withdraw). Call after `sync_channel_deletions`, `list_channels`, `delete_channel`, `forget_channel_copy` and at launch. |
| `removed_channels(server_id) -> [RemovedChannel]` *new* | Channels the host no longer lists whose history this device KEEPS (no valid statement covered them). Show under the skwod's info as "Removed channel: #name" with "Delete my copy". |
| `forget_channel_copy(channel_id)` *new* | "Delete my copy" for one of those: history, aux scope, reactions, markers, queued sends and keys of the channel on this device. The user's decision only. |
| `pins(channel_id) -> [PinnedMessage]` *new* | The pinned messages, newest pin first (at most 50). Each is shown from what this device itself opened in that channel, never from the host. An older server answers 404: hide "Pin". |
| `set_pinned(channel_id, message_id, pinned: bool)` *new* | Pin / unpin (the host needs Read and Manage Messages in the channel). A 51st pin is refused with 409: ask the user to unpin one. |
| `RemovedChannel { channel_id, name: String?, last_message_at: i64 }` *new record* | |
| `PinnedMessage { message_id, message: Message?, pinned_by: String?, pinned_at: i64, created_at: i64, readable: bool }` *new record* | `pinned_by` / `pinned_at` are the host's record: a secondary line, not a verified fact. `readable = false`: "Pinned message you can't read" (or page history back to `created_at`). |
| `ChannelInfo` | New `name_bound: bool` (the shown name is a bound one). `name` is `null` for a channel that once had a bound name and is now served only in the legacy form (show "Channel"). |
| `create_channel` | Same signature; now also writes the bound name (create-then-seal). |
| `list_channels` | Also reads the skwod's owner statements (at most every 30 seconds) first; a deleted channel never lists again on a device that wiped it. |

Realtime events (server topics): `channels_changed` now also follows a rename; new
`channel_deleted { server_id, channel_id }` (call `sync_channel_deletions`); new `pins_changed
{ channel_id }` on the channel's topic (reload `pins`). None of them is trusted beyond "look again".

## 0.57: history transfer — message history for a newly added device (`history.rs`)

`HISTORY-TRANSFER.md` ("As built"), `SECURITY.md` → "Message history for a new device (0.57)".
Additive: nothing existing changes signature. Older apps neither ask, offer nor answer.

| Function / type | What it does |
|---|---|
| `arm_history_transfer(window_days: u32?)` *new* | The approve screen's "Also send my message history" is on (default 90; 30, or `None` = everything). Call right before `approve_device_link` / `approve_pairing`. For 30 minutes, the automatic request of the device that approval is for (bound when `approve_device_link` / `approve_pairing` succeeds, by its identity key) is answered without asking again; no other device's. Sends nothing. `Invalid` for a range over 36,500 days. |
| `disarm_history_transfer()` *new* | The switch was off, or the approval failed. |
| `run_history_transfers() -> u32` *new* | Do the history work that is due: send this device's request (after a link), run one approved export (read, seal, upload, offer), continue an accepted import. Returns how many transfers can progress if called again soon (0 while an export waits for the other device or an import waits for a connection). Call after each `process_control_inbox`, at launch, and again every few seconds while it returns > 0. Cheap when idle; one run at a time. |
| `history_transfers() -> [TransferInfo]` *new* | Every transfer, newest first (finished ones for a week): progress screens on both devices. |
| `history_waiting() -> bool` *new* | The new device has a request out that nobody answered yet: show "Waiting for your other device…" with Skip. |
| `request_history(device_id, window_days: u32?)` *new* | Settings → "Get history from <device>": ask one of the account's verified devices. Its user decides. At most three a day (`TooLarge`). |
| `history_requests() -> [HistoryRequestInfo]` *new* | Requests from the account's other devices waiting for the user here (notice `history_request`). |
| `offer_history(device_id, window_days: u32?) -> bool` *new* | Yes to that device's request, with this range (the export runs in `run_history_transfers`). False: no request from it. |
| `decline_history_request(device_id) -> bool` *new* | No (that device is told: notice `history_declined` there). |
| `cancel_history_transfer(transfer_id) -> bool` *new* | Either way. Uploaded/received chunks are deleted from the host, the other device is told; rows already imported stay. |
| `retry_history_transfer(transfer_id) -> bool` *new* | "Try again" for a failed or cancelled outgoing transfer (same request, same device; per-day limit). |
| `estimate_history(window_days: u32?) -> HistoryEstimate` *new* | Rows and bytes the range would send (from the cache), and whether the 200 MB / 20 MB-per-conversation caps cut it. |
| `TransferInfo { transfer_id, device_id, direction, state, bytes_done, bytes_total, rows_done, window_days: u32?, started_at, error: String? }` *new record* | `bytes_total` is 0 while an outgoing transfer is being prepared. `error`: words for the user (also "Waiting for a connection…" while waiting). |
| `TransferDirection { Outgoing, Incoming }`, `TransferStage { Waiting, Preparing, Uploading, Sent, Downloading, Done, Failed, Cancelled }` *new enums* | |
| `HistoryRequestInfo { device_id, window_days: u32?, at_ms }`, `HistoryEstimate { rows, bytes, capped }` *new records* | |
| `Message` | New `transferred_from: String?` (default `None`): copied from that device by a history transfer. Show "from <device name>"; never decide anything by it. A row received later replaces it. |
| `take_security_notices` | New kinds (`device_id` = the other device): `history_request` (it asks; show `history_requests`), `history_imported`, `history_failed` (see `history_transfers` for why), `history_declined`. |
| System rows | New `kind` `history_imported` (`device_id` = where it came from), one per conversation, dated just before the oldest imported row: "Earlier messages were copied from <device>." |

## 0.57 — direct-message calls (docs/CALLS-1TO1-AND-SCREENSHARE.md)

All additive: nothing existing changed its signature or its behavior. `RingInfo` (voice rooms) is
unchanged; DM rings have their own record so no app's existing code sees a new field.

| Function / type | What it does |
|---|---|
| `enable_dm_calls() -> bool` *new* | Opt this session in to DM rings (`PUT /api/auth/capabilities`, kept with the session and carried over when its token rotates). The host replaces the list on every PUT, so the core always sends all it understands: `["bots", "dm_calls"]` here, `["bots"]` before the app opted in. Call it once the app can show a DM ring (at start and after signing in; idempotent). A session that never calls it — an older app, or a build linking this core without a ring screen — is never sent a `dm_ring` event, a DM ring in the list, or a call wake for one. `false` from a host older than 0.57: hide the call button. **Deviation from the design doc**, which had the core declare it by itself: an app that links the new core before it can show the ring would otherwise be rung (a VoIP push that must be reported to CallKit). |
| `dm_call_ready(conversation_id, peer_user_ids)` *new* | Pre-join check; the app refuses to join on error. `peer_user_ids` is who the app sends the conversation's messages to (never a host list); the conversation is bound to them on first use like a sent message. In a 1:1, a held key change → `IdentityChanged` (show the DM "waiting for you to accept <Name>'s new key" text). |
| `dm_voice_token(conversation_id) -> VoiceToken` *new* | Like `voice_token`, for room `skwod-dm-<conversation id>`; the URL goes through the same `call_url` check and p2p tunnel. `Voice { code }` errors as for voice rooms. |
| `dm_voice_sync(conversation_id, peer_user_ids, my_user_id, call_salt, participant_user_ids) -> [VoiceKey]` *new* | `voice_sync` for a DM call: own key last; call on join/leave and every 2 s. Keys go (sealed, `Content::DmVoiceKey`) only to the people the conversation is bound to on this device who are in the room, to the devices a DM would go to; a leaver rotates the key. Errors instead of returning empty. |
| `ring_dm(conversation_id) -> u32` *new* | Ring the other participants; returns how many the host rang. 3 a minute per conversation, 6 a minute with room rings. |
| `cancel_dm_ring(conversation_id) -> bool` / `decline_dm_ring(conversation_id) -> bool` *new* | Caller hangs up before an answer / callee declines on this device (the account's other devices stop; the caller gets `dm_ring_declined`). |
| `pending_dm_rings() -> [DmRingInfo]` *new* | `GET /api/dm-rings`. After a call wake, ask every signed-in server alongside `pending_rings`. |
| `DmRingInfo { conversation_id, from_user_id, ring_id, expires_at: i64, is_group: bool }` *new record* | |
| Screen sharing | No core change: the media stack is in the apps. Room tokens now name `canPublishSources` (microphone, camera, screen share and its audio) exactly when the member may speak. |

Realtime events, on the user's own `user:<id>` topic and only to sessions that called
`enable_dm_calls`: `dm_ring { conversation_id, from, ring_id, is_group, expires_at, replay }`,
`dm_ring_cancel { conversation_id, ring_id, reason: "answered" | "cancelled" | "declined" }`,
`dm_ring_declined { conversation_id, ring_id, user_id }` (to the caller) and `dm_voice_state
{ conversation_id, participants: [{ user_id, muted, video, screen, joined_at }] }` (who is in the
conversation's call; replayed with the live rings when the socket subscribes to its own topic).
`ring`, `ring_cancel`, `voice_state` and `GET /api/rings` never carry a DM call.

Sealed: `Content::DmVoiceKey { conversation_id, call_id, index, key }`, appended after
`SiblingSyncAck` (older builds cannot decode it and drop it).

Calls are shown in the conversation as rows the devices write themselves ("Missed call",
"Call, 12 min"), as ordinary sealed messages, so older apps show them as text.

## 0.57 — bots (`bots.rs`)

`BOTS.md`, `SECURITY.md` → "Bots (0.57)". **Changes every app** (new exported functions and
records); additive: nothing existing changes signature. Permission bits are the server's: Read
128, Send 64, Attach Files 256, Add Reactions 512 (Read is required; nothing else is ever
accepted).

| Function / type | What it does |
|---|---|
| `bots_state(server_id) -> BotsState` *new* | The host's switch, the skwod owner's switch (a signed statement checked here) and whether this account may add a bot. `host_supports = false` on a host from before 0.57: hide everything. |
| `host_bots_state() -> BotsState` *new* | The host's switch alone, for Hosting settings (skwod fields false). |
| `set_host_bots_enabled(enabled)` *new* | The host's switch (the instance owner, from this device; op `host-bots`). 409 when the host fixed it with `SKWOD_BOTS` (`host_forced`). |
| `set_bots_enabled(server_id, enabled)` *new* | The skwod owner's switch: signs a `bots` owner statement and sends it with op `bots-enabled`. Refused locally for anyone but the pinned owner. Off: every member's next send rotates keys away from the skwod's bots. |
| `create_bot(server_id, name, channel_ids, permissions: u32) -> BotSetup` *new* | Any member, once both switches are on. `name`: `[a-z0-9_]`, 3–32, ending in `_bot`. `channel_ids`: channels this account can read now (text channels; never the feed or voice). Returns the one-time setup code (80 bits, 10 minutes): show it once with the `skwod-bot init` command line. The code stays on this device (the host sees a hash). |
| `reissue_bot_code(bot_id) -> BotSetup` *new* | A new code for a bot made on this device that has not run `skwod-bot init` yet. |
| `approve_bot(server_id, bot_id) -> String?` *new* | Poll after showing the code. `None`: not registered yet. Then checks the bot's key against the code, signs the approval, and keys the bot; returns the key's fingerprint to show. Fails if the key does not match the code (the host swapped it): offer "Remove". |
| `update_bot(server_id, bot_id, channel_ids, permissions)` *new* | The bot's maker only: a newer approval. |
| `remove_bot(server_id, bot_id)` *new* | Its maker or the skwod's owner. The maker's device first signs an empty approval; the owner removing someone else's bot signs a `bot-removed` owner statement (op `bot-removed`) that every member's device keeps. Either way a host cannot bring the bot back. |
| `list_bots(server_id) -> [BotInfo]` *new* | The skwod's bots, each approval checked here. |
| `verified_bot_ids(server_id) -> [String]` *new* | Show the **BOT** label (messages, member list) for these ids only: never from a name or a message's text. |
| `BotsState { host_supports, host_enabled, host_forced, skwod_enabled, is_owner, can_create }` *new record* | |
| `BotInfo { bot_id, username, creator_id, created_at, registered, setup_pending, channel_ids, permissions: u32, approved, fingerprint: String?, fingerprint_verified, last_seen_at: i64?, setup_here }` *new record* | `fingerprint_verified = false`: the host's claim before approval: label it unverified and never beside the BOT label. |
| `BotSetup { bot_id, username, code, expires_at }` *new record* | |
| System rows | New `kind: "bot_added"` (`user_id` the bot, `by_user_id` its maker), written in a channel before the bot's first key there: "<maker> added the bot <name>". |

Realtime: `bots_changed { server_id }` on `server:<id>` (call `list_bots` / `bots_state`; nothing
in it is trusted). Every request from this core also tells the host, once per run, that the app
understands bot accounts (`PUT /api/auth/capabilities`); apps that do not are served member
lists without them.

Not exported (for `skwod-bot`, Rust only): `bot_register` *free*, `SkwodClient::bot_send_key_proof`,
`bot_accept_creator`, `bot_scope`, `bot_self`, `bot_own_fingerprint`, `bot_relogin` (sign back in
with the device key when the session ran out).

## 0.58 — bot cards, buttons and menus (`cards.rs`)

`docs/BOTS.md` → "Cards, buttons and menus". Additive; no server change.

| Function / type | What it does |
|---|---|
| `bot_message(text) -> BotMessage?` *new, free* | The cards and controls a message text carries, all limits checked; `None` for anything else. Draw them **only** when the author is in `verified_bot_ids`: anyone can write the trailer, and from anyone else the message is its text. Existing trailer stripping already yields the text to show, quote, search and announce. |
| `press_bot_button(server_id, channel_id, message_id, action, values) -> String` *new* | Presses a button (`values` empty) or chooses from a menu. Sent now or failed, never queued. Refused locally (`Invalid`, a sentence to show) unless the author is a verified bot and the control is on the message, on, and for this account. Then show it under way until the message's `rev` changes, or a few seconds pass. |
| `BotMessage { rev, fallback, cards, rows }` *new record* | `fallback`: the message's text only repeats the cards; do not show both. |
| `BotCard`, `BotCardField`, `BotCardImage`, `BotRow`, `BotButton`, `BotSelect`, `BotOption`, `BotConfirm` *new records* | Documented on their fields. `BotButton.style`: `primary`, `secondary`, `success`, `danger`, `link` (open `url` after showing its address). `allow` non-empty and without this account's id: draw it off. `BotCardImage` is an attachment descriptor (blob, key, digest, size, type): fetch it as a photo, never from the web. |
| `message_kind` | `press` is now a known kind: `Hidden`, and `message_notifies` is false. |

## Next version — hybrid post-quantum device identity (`engine/pq.rs`, `skwod_crypto::pq`)

`docs/SECURITY.md` → "Post-quantum device identity". Additive: works against an older host
(the device then shows as classical towards the host) and with older apps (classical, "update
required"). Nothing to call for enrollment: the key is made, published and announced during key
maintenance; `pq_enroll` only does it now.

| Function / type | What it does |
|---|---|
| `pq_status() -> PqDeviceStatus` *new* | This device: `enrolled`, `pq_id_hex`, `fingerprint` (24 hex digits in six groups), `server_has_key`, `prekeys_signed`, `unreadable` (stored post-quantum state could not be read: records from devices that may have been pinned are refused, and new devices and key changes are refused, until it is repaired; everything else works). |
| `pq_reset_unreadable()` *new* | Repair for `unreadable`, only on the user's explicit confirmation: drops the pinned post-quantum keys (and makes a new own key if that was unreadable); contacts compare safety numbers again. |
| `pq_contact_full(user_id)` *new* | True when that contact has more devices than this device can check: messaging their new devices fails with an error until the user resets that contact's keys. Show the reset action then. |
| `pq_reset_contact(user_id)` *new* | "Reset this contact's security keys", only on the user's explicit confirmation: drops every post-quantum key pinned for that contact (their devices are first-use again; compare the safety number again). No other contact changes. |
| `pq_enroll()` *new* | Make (if needed), publish and announce this device's post-quantum key now. |
| `contact_pq_state(user_id) -> PqTrustState` *new* | The weakest state over the person's devices (this account: our other devices). Local state only. |
| `devices_pq(user_id) -> [DevicePqState]` *new* | Each device: `state`, `source` (`PqKeySource`), `fingerprint`. |
| `pq_update_required(user_id) -> bool` *new* | Some device of theirs runs an app without post-quantum identity: show "update required". |
| `safety_number_v3(user_id) -> String?` *new* | The post-quantum safety number (covers every device's post-quantum key); `None` while any device on either side is classical, then show the regular number only. |
| `safety_qr_v3(user_id) -> String?`, `check_safety_qr_v3(user_id, scanned) -> String?` *new* | The `skwod-safety:3:` QR, directional like v2. Try `check_safety_qr_v3` first on a scan, then `check_safety_qr`. |
| `verify_contact(user_id, safety_number)` *changed* | Refused (`Engine` error mentioning "post-quantum safety number") while this device holds a post-quantum key, anchor or conflict for the contact: compare the post-quantum number instead. Never fall back to it when `safety_number_v3` fails. |
| `verify_contact_v3(user_id, displayed)` *new* | Confirms the post-quantum number: every device's key becomes `Verified`, and the contact is verified as with `verify_contact`. |
| `accept_pq_key_change(user_id) -> u32` *new* | After the user accepts that a device now has another post-quantum key (`Mismatch`). Returns how many devices still show `Mismatch`: a key verified with the post-quantum safety number is replaced only by comparing it again (`safety_number_v3` already shows the new key). |
| `PqTrustState` *new enum* | `Classical` (update required), `NotVerified`, `Verified` ("post-quantum verified"), `Mismatch` (held). |
| `PqKeySource` *new enum* | `Directory`, `Session`, `Code`, `Verified`. |

## Next version — post-quantum server identity (`hostpq.rs`, `skwod_crypto::instance`)

`docs/SECURITY.md` → "Post-quantum server identity". Additive: every existing function keeps
its signature and behavior, and works against an older server.

| Function | Purpose |
|---|---|
| `p2p_connect_pinned(node_id, public_fallback, relay_url, routes, pq_key_id)` *free, new* | `p2p_connect_hinted` with the host's pinned post-quantum key id. Every connection must pass the host proof first; with a pin, a missing or wrong proof throws `HostKeyChanged`. The session's pin latches: the first key proven is required on every later connection of the session (re-dials included). Prove a key from an invite or pairing code on a private session made with it (never shared with other dials); store it only once `host_pq()` shows it proven and the flow succeeded (replacing a different stored key only after a fully successful pairing). `p2p_connect_hinted` is this with no pin. |
| `P2pSession::host_pq() -> HostPqState` *new* | `{status: Unchecked \| PostQuantum \| Classical, key_id}` of the latest connection. `Classical`: show "server not post-quantum". `PostQuantum` with no pin stored: pin `key_id` with source `Tofu`. |
| `host_pq_pin_offer(stored, key_id, source) -> HostPqPinDecision` *free, new* | Merge a key into the stored pin record: `Keep`, `Store{record}` or `Conflict` (block the host). Save a `Store` record only for a key the host has proven; for an offered key, call it only to check for a `Conflict`. `HostPqSource`: `Tofu < Owner < Pairing < Invite`. |
| `host_pq_pin_read(stored) -> HostPqPin`, `host_pq_pin_for_dial(stored) -> String?` *free, new* | Read a stored record; an unreadable one is an error (block), never "no pin". |
| `verify_server_identity_pq(base_url, pinned_server_public_b64, pinned_pq_key_id)` *free, new* | `verify_server_identity` that also requires the post-quantum origin proof when a key id is pinned. |
| `fetch_address_record_pq(base_url, pinned_server_public_b64, pinned_pq_key_id, last_ts)` *free, new* | `fetch_address_record` that requires the record's `pq_signature` when a key id is pinned. |
| `set_pinned_pq_instance_key(key_id)`, `pinned_pq_instance_key() -> String?` *new* | Pin the workspace's PQ instance key in the engine: the root binding, owner attestations and the instance-owner record then need its co-signature. |
| `p2p_format_share_link_pq(node_id, join_code, fallback_url, relay_url, pq_key_id)` *free, new* | Share link with `&q=` (`pq_instance_id` from `GET /api/instance/p2p`). |
| `pairing_qr_encode_v2(offer, pq_key_id)`, `pairing_qr_decode_scan(text, now) -> PairingScan` *free, new* | Pairing code v2 (`skwod-pair:2:`) and a reader for v1 and v2. Keep showing v1 until the cutover. |
| `ServerIdentity.pq_instance_id` *new field* | From `fetch_server_identity`; `None` for an older server. |
| `P2pInvite.pq_key_id` *new field* | An invite's `q=`. A malformed `q=` makes `p2p_parse_invite` fail. |
| `CoreError::HostKeyChanged { detail }` *new variant* | The host did not prove its pinned post-quantum key. Nothing was sent. |
| `clear_pinned_pq_instance_key()` *new* | The confirmed "forget this host's key": the open workspace's engine drops the pin at once. Call `set_pinned_pq_instance_key` again whenever the stored pin changes (no need to wait for the next open). |
| `host_pq_checks() -> HostPqChecks` *new* | `{owner_endorsed, conflict, warning}` (`HostPqReport{user_id, pq_key_id}` each): what other devices said about the pinned key. `conflict` (an own device, or owner-endorsed): block the host until the person keeps the key from the confirmed block screen, forgets it or pairs again. `warning` (another member): show a warning, nothing is blocked. `owner_endorsed`: offer the pin again with source `Owner`. |
| `dismiss_host_pq_warning(report) -> bool` *new* | The warning's "keep this device's key", for exactly the report shown; false if the current warning differs. The same report is not shown again; never resolves a `conflict`. |
| `keep_pin_after_host_pq_conflict(report) -> bool` *new* | From the confirmed block screen only, for exactly the `conflict` shown; false if it differs. Keeps the pin; the same report sent again blocks again. |
| `publish_beacon_address_pq(secret, content_key, address, pq_key_id, relays)` *free, new* | `publish_beacon_address` that also publishes the note with the PQ key id. |
| `resolve_beacon_verified_pq(pubkey, content_key, pinned_server_public_b64, pinned_pq_key_id, min_created_at, relays)` *free, new* | `resolve_beacon_verified` that reads both notes and, with a PQ pin, refuses a note naming another key and requires the address to prove the pinned PQ key. |

## Next version — post-quantum mailbox layer (`engine/mailbox.rs`, `skwod_crypto::mailbox`)

No function added, removed or changed in signature. The core publishes and rotates this
device's mailbox key during key maintenance (`process_control_inbox` / `maintain_keys`; never in
the notification extension) and wraps and unwraps sealed envelopes by itself.

| Function | What changed |
|---|---|
| every send (`send_dm`, key hand-offs, sibling sync) | To a device that has shown a post-quantum mailbox key, an envelope is never sent unwrapped. When its recorded key can no longer be confirmed, or the host no longer takes it and has no other, nothing is sent to that device. Each message (what a person sees as one: a chat, reply, resend, or group message; not key hand-offs or other plumbing) that misses a device this way raises the security notice `device_needs_update` (`user_id`, `device_id`), written as a system row into the DM conversation when there is one (`scope`). If no device got the message, the send fails with `CoreError.Engine` ("a device needs the latest Skwod before it can receive messages; nothing was sent to it"), and a queued send fails at once (`Fatal`, "Not sent: their device needs the latest Skwod. The conversation shows which one."), never retried silently. A message that reached other devices stays owed to this one and arrives if its key verifies again; those retries raise no new notice. While this device's own mailbox section is unreadable, sends it may cover fail with "this device's stored post-quantum state could not be read: …" (queued: "Not sent: this device's encryption state needs a repair. Open Profile → Encryption."), and no device is named. Apple shows the row ("This device of Name's (…) needs the latest Skwod. Your message was not sent to it."), and an alert only when there is no conversation to write it in. |
| `process_control_inbox` | After a new mailbox key is published it also uploads the key backup again (it carries the mailbox keys); a no-op when backup is off. |
| `enable_key_backup` / `update_key_backup` / `restore_key_backup` | The backup also carries the device's unexpired mailbox keys and its post-quantum mailbox marks. A restore publishes a fresh mailbox key at once. A backup whose mailbox part does not decode is refused, with the same error as a backup whose post-quantum identity part does not. |
| `pq_status` / `pq_reset_unreadable` | `unreadable` is also true when the stored mailbox section could not be read (sends to devices that may only take wrapped mail fail until then). The repair also clears that section: its marks and this device's mailbox keys are dropped, and mail wrapped to those keys can no longer be opened. |
| device linking (`begin_link` / `complete_link` / `approve_link`) | Both sides post-quantum: the approval bundle is hybrid (X25519 + ML-KEM). A post-quantum linker's classical bundle stops the link with `CoreError.Engine` ("the other device's keys did not arrive post-quantum sealed; start again"). QR pairing is unchanged. |


## Next version — post-quantum session proof (`engine/session_pq.rs`) and device-operation co-signatures

No function removed. Engine-state section `0xB3` (session records and what is held).

| Function | What changed |
|---|---|
| `take_security_notices` | Three new kinds about a contact's device (`user_id`, `device_id`), each also written into the DM conversation as a system row when there is one (`scope`): `session_confirming` (what that device sent arrived on a session it has not yet bound to its post-quantum key; held until it does, usually within one sync: "Waiting to confirm Name's device…"; no alert needed when `scope` is set), `session_unconfirmed` (no proof after a day; or a wrong proof, or none within three days, and then what was held is dropped and the session is not used again), `session_hold_full` (more arrived from that account on unproven sessions than is kept; the rest was refused). |
| `pending_sends` | `PendingSend.state` can be `confirming`, with the new field `confirming_for` (the contact): a direct message waiting for that contact's device to confirm its session. Not a failure; it goes out by itself, in order, once the device does, and fails after three days ("Not sent: their device did not confirm its encryption. The conversation shows which one."). Show "Waiting to confirm Name's device…". |
| every send to a contact's device | Content goes out only on a session the device has confirmed, or one that needs no confirming (a device with no post-quantum key). A bundle for a device whose post-quantum key is anchored must be co-signed under it, or no session is set up. |
| `pq_status` / `pq_reset_unreadable` | `unreadable` also covers the session-proof section; the repair clears it (nothing is grandfathered afterwards). |
| every device operation (device proof) | Also carries the ML-DSA co-signature (`x-skwod-device-pq-proof`); the pair claim carries `pq_signature`. A host holding the device's post-quantum key refuses one without it. |
| `channel_message_integrity(channel_id, message_id)` | **New.** How a channel message this device read stands against its author's signed checkpoints (`chanchain.rs`, engine-state section `0xB4`): `confirmed`, `unconfirmed` (no checkpoint covers it yet: normal for the newest messages), `mismatch` (not what its author wrote: show it marked), `classical` (author device without a post-quantum key: as before). |
| `channel_mismatches(channel_id, message_ids)` | **New.** Of those messages, the ones that read `mismatch`: one call for a screenful. |
| `reset_channel_integrity(channel_id)` | **New.** The user's reset after looking into a `channel_unconfirmed` or `channel_unsure` notice. Each author device's place in its chain in that channel is forgotten (incarnation, sequence number, head), so its next checkpoint is taken afresh, as on joining; what earlier checkpoints listed is forgotten too and the view is unsure, so nothing from that device there reads `confirmed` until its next full verified checkpoint. Every mark already raised stays: messages flagged `mismatch` (altered, inserted, removed, reordered) and a device marked for having more flags than are kept one by one. Apple: a "Reset checks" action on both rows, behind a confirmation; afterwards the earlier `channel_unsure` rows are hidden and the `channel_unconfirmed` ones stay without the button. |
| `take_security_notices` | New kind `channel_unconfirmed`: something in a channel is not what its author wrote (altered, inserted, removed or reordered, or a checkpoint withheld). `user_id` = the author, `device_id` = the channel; written as a system row into that channel (`scope` = `channel:<id>`). Once per author device and channel. |
| `take_security_notices` | New kind `channel_unsure`: the notification extension opened more of an author device's checkpoints in a channel than it keeps in full for the app (their place in the chain is still followed exactly). `user_id` = the author, `device_id` = the channel; written as a system row into the channel. Until that author's next checkpoint arrives, their messages there read `unconfirmed`. |
| `attach_cache` / the cache file | Cache schema v3: a new table `chain_rows` holds the channel-chain rows, written only when they change and in the same transaction as the engine state. Additive: a build on v2 opens the file and ignores it. The notification extension never reads or writes it. |
| channel messages | Each device that posts in a channel also posts a checkpoint now and then (`\u{2}skwod/game|pqc1:…`, a hidden kind every build since 0.56 files apart and never announces). The core never passes it on to the app. |
| (no call) | Member approvals, owner statements and bot approvals this device signed before it had a post-quantum key are co-signed after the fact when the core next reads them (`POST /api/pq/cosign-record`; an older host ignores it). |
