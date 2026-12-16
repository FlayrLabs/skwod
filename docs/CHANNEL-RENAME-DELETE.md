# Renaming and deleting channels (design, 0.58)

Status: design only. Planned for 0.58, behind its own security review.

**In one sentence:** people who manage a skwod can rename a channel, and its owner can delete
one, with the name bound to that channel and the deletion reaching every member's device.

## Today

- The host already has `PATCH /api/channels/:id` (new name or topic ciphertext, position) and
  `DELETE /api/channels/:id`, both gated on Manage Channels. Neither is device-signed, the delete
  announces nothing on the realtime topic, and the delete leaves blob files behind (message rows
  and attachment links cascade; the files are not removed by this route).
- The core has `create_channel` but no rename or delete, and no app offers either.
- Channel names and topics are sealed under the skwod's space key with **one shared AAD** for
  every object of the skwod (`SECURITY.md`, audit L4 residual): a host can swap names between
  channels, roles or the skwod itself. Renamed **skwod** names are already bound (`skwod/server-name-v2`).
- A channel's local history goes away only through `ChannelClear` from the pinned owner, the
  message author, or one of the user's own devices. Nothing the host says deletes it.

## Design

### Rename

- Who: anyone the host lets through Manage Channels (unchanged gate), from the channel's menu.
- The core seals the new name as a **bound name**: AEAD under the space key with AAD
  `skwod/channel-name-v2|<server_id>|<channel_id>` over `{v, name, topic?, by, at}` where `by` is the
  renaming user id and `at` their clock. This closes L4 for every channel renamed with it: a bound
  name opened under any other channel id fails.
- Readers apply the same rules as skwod names v2: refuse an older `at` than the newest bound name
  seen for that channel, refuse an `at` more than 10 minutes in their future, and once a bound name
  has been seen for a channel, never show a legacy (shared-AAD) name for it again.
- **Older apps** can only read the legacy column. The host therefore keeps two columns: the
  existing `name_ciphertext` (legacy form, written by the renamer too, so old apps see the rename)
  and a new `name_v2_ciphertext`. Newer apps prefer v2. Dropping the legacy write is a later step
  once no supported app needs it.
- **New channels** get a bound name too: create with a placeholder, then immediately `PATCH` the
  bound name (create-then-seal; the channel id is the host's, so the name cannot be bound before).
  Until the `PATCH` lands the channel shows as "New channel".
- Name rules are the skwod-name rules: trimmed, 1 to 100 characters, no Unicode format characters
  or blank-looking fillers, checked in the core and again by both apps.
- `by` is shown nowhere and checked against nothing yet (the core does not know roles). It is
  there so a later owner-signed roles log can check it.

### Delete

- **Who: the skwod's owner** (the plan's recommendation, pending the owner's answer). The host gate
  becomes: owner, or Administrator, **and** a device signature (op `delete-channel`). The app
  offers it to the owner only.
- The owner's app sends an **owner statement** (`kind: "channel-delete"`, `object: <channel id>`,
  `body: {"deleted_at": <ms>}`; see `RETENTION.md` → "Owner statements") together with the delete.
  The host stores it after deleting the channel.
- The host: refuses to delete the skwod's feed channel and its last text channel; deletes the
  channel's messages, reactions, attachment links and the blob files nothing else references, its
  overrides, its relayed sender-key rows, any pins and thread data the plan adds, and its voice
  room (participants are removed by the next voice-state look); publishes `channels_changed` and a
  new `channel_deleted { channel_id }` on `server:<id>`.
- Every member's device, on `channel_deleted`, at each skwod sync and at launch: fetches the
  statements, and for each valid `channel-delete` statement from the pinned owner removes the
  channel's local history, aux scope, drafts, search entries, cached attachments, read markers and
  sender keys (both its own sending key and received ones), and stops listing the channel.
- A channel the host no longer lists **without** a valid statement (an Administrator deleted it
  through an older app, or the host dropped it) disappears from the channel list, as any unlisted
  channel does, but its local history is **kept**. The app shows it under the skwod's info as
  "Removed channel: #name" with "Delete my copy". This is invariant 8: the host alone deletes
  nothing on the device.
- Undo: none. The app asks first and names the channel. A deleted channel's id is never reused.

## Threat model

- **Rename defends against:** the host swapping or replaying names (bound AAD, monotonic `at`).
  **Does not defend against:** a member with Manage Channels naming a channel something offensive
  or misleading (a moderation problem, solved by roles), or a host that colludes with such a
  member. Channel names stay readable to every member, including members a private channel keeps
  out, because they are sealed under the space key that every member holds.
- **Delete defends against:** a host or non-owner deleting history on members' devices; a host
  replaying a deletion for another channel (the statement names the channel id and is signed).
  **Does not defend against:** the host deleting the channel on its side (it can always drop
  data), members who copied messages before, or apps too old to read the statement (they keep
  their copy).
- A deletion is visible: the host could already hide a channel, so making it unreachable is not
  new power.

## What the host learns

Nothing new. It already sees channel ids, the time of each change and who made it, and the
existence of channels. Names stay sealed.

## Wire and storage changes

- **Server:** migration (number per the plan's registry) adding `channels.name_v2_ciphertext`;
  `PATCH /api/channels/:id` accepts `name_v2_ciphertext`; `DELETE /api/channels/:id` requires the
  `delete-channel` device signature and owner or Administrator, refuses the feed channel and the
  last text channel, cleans blobs and sender-key rows, and publishes `channel_deleted`. Owner
  statements: the table from `RETENTION.md` (whichever of the two lands first builds it) plus
  `GET /api/servers/:id/statements?kind=channel-delete`.
- **Core:** AAD `skwod/channel-name-v2`; the newest bound `at` per channel in the state (new
  section); accepted `channel-delete` statements in the owner-statement section.
- **Cache:** removing a channel deletes every scope of it (`channel:`, `aux:`), its reactions and
  its read marker.
- No new `Content` variant.

## FFI changes

Additive.

| Function / type | What it does |
|---|---|
| `SkwodClient.rename_channel(channel_id, name, topic?)` *new* | Seal a bound name (and the legacy form) and `PATCH`. Errors on the name rules. |
| `SkwodClient.delete_channel(channel_id)` *new* | Owner only (refused locally otherwise). Signs the statement and the op, then `DELETE`. |
| `SkwodClient.removed_channels(server_id) -> [RemovedChannel]` *new* | Channels with kept local history that the host no longer lists and no statement covered. |
| `SkwodClient.forget_channel_copy(channel_id)` *new* | "Delete my copy" for one of those. |
| `RemovedChannel { channel_id, name, last_message_at }` *new record* | |
| `ChannelInfo` | New `name_bound: bool` (the shown name is a bound v2 name). |
| `create_channel` | Same signature; now also writes the bound name (create-then-seal). |

## Migration and older clients

- **Older hosts:** rename works in the legacy form only (no v2 column; `name_bound` stays false);
  delete is refused (no `delete-channel` op) and the app hides it.
- **Older apps** see renames through the legacy column. They cannot read a delete statement: the
  channel vanishes from their list (the host stops listing it) and they keep their copy until they
  update, when the statement removes it.
- An older app that still calls `DELETE` without a signature is refused by the new host. No
  shipped app calls it.

## Test plan

- Core: a bound name opened under another channel id fails; an older or far-future `at` is
  refused; after a bound name, a legacy name for that channel is ignored; create-then-seal writes
  both forms.
- Core: a valid owner `channel-delete` statement removes every scope, reactions, keys, markers and
  cached files; a statement from a non-owner, a replay for another channel, or no statement leaves
  the copy (listed in `removed_channels`); `forget_channel_copy` removes it.
- Server: delete needs owner or Administrator plus the device signature; refuses feed and last
  text channel; blob files and sender-key rows are gone afterwards; `channel_deleted` reaches
  members only; private channel deletion is not announced to non-readers beyond what
  `channels_changed` already says.
- Live: two clients, rename seen by both, delete removes history on both; an older client keeps
  its copy and loses the channel from its list.
