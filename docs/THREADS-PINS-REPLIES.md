# Threads, pinned messages and story replies (design, 0.57 and 0.58)

Status: story replies built in 0.57; pins and threads built for 0.58 (threads: core and Apple app,
no server change). Originally: design only. Story replies are planned for 0.57 (no server change; the core only gains the shared trailer
helpers); threads and
pins for 0.58 (pins need a small server change and get the 0.58 security review).

**In one sentence each:**
- **Threads:** reply to a channel message in a side conversation that does not fill up the channel.
- **Pinned messages:** moderators keep important messages one tap away at the top of a channel.
- **Story replies:** reply to someone's story with a private message to them.

## Constraints this design works within

- **The channel body is strict.** A channel message's plaintext is exactly one `ChannelBody`
  (`id`, `reply_to`, `edited`, `text`) with nothing left over, and an older app drops anything
  else (`SECURITY.md` → "Channel messages from build 42 (wire v2) and the downgrade rule"). Adding a
  field means a new wire version that every older app refuses. `ChannelResend` tuples are fixed in
  the same way.
- **The text is sealed too.** Everything inside `text` is under the sender key and its signature,
  so the host can neither read nor change it.
- **Text already carries an invisible trailer.** Both apps append mentions as a trailer: U+2063
  followed by Unicode tag characters spelling `M1{json}`. Older apps strip a trailer they recognize
  and ignore JSON keys they do not know. This is the forward-compatible place for new metadata.
- **Private channels:** the space key is held by every member; channel sender keys only by readers.
  Nothing about a private channel's messages may go under the space key.
- **Unknown tags show as text in older apps.** A body starting with `\u{2}skwod/<kind>|` that an
  older app does not know is drawn as raw text there. So this design adds **no new tag**. (0.57
  also teaches both apps to hide unknown tags, which later features need; see the plan.)

## The trailer key registry

The trailer JSON object gets a registry, kept in the shared test vectors both apps run:

| Key | Meaning | Since |
|---|---|---|
| `m` | mentions `[[user id, start, length], …]` | build 44 |
| `e` | mentions everyone | build 44 |
| `t` | thread root message id (channels) | 0.58 |
| `s` | story reference `{ "sid", "srv" }` (direct messages) | 0.57 |
| `c` | bot command (`BOTS.md`) | bots |

Every key is optional, bounded (ids at most 64 characters, the trailer at most 4096 tag
characters, as today) and treated as hostile input. The core gains one pure function that both apps
call to read it, so the rules exist once.

## Threads

- **A thread reply** is a normal channel message whose `reply_to` is the message it answers (the
  root, or a message inside the thread) and whose trailer carries `t: <root id>`.
- **Newer apps** hide thread replies from the channel's main list and show "N replies · last
  reply 5m ago" under the root, with the avatars of the last few repliers. Tapping opens the
  thread (a sheet on iPhone, a side panel on iPad and Mac). A reply can also be "sent to the
  channel too", which posts it without `t` (an ordinary reply).
- **Older apps** show thread replies inline as ordinary replies quoting the root. Nothing is lost.
- **Validity:** `t` counts only if the root is a message of the same channel this device holds or
  can fetch, and is not itself a thread reply (one level, like the popular chat apps). Otherwise
  the message is shown inline as an ordinary reply.
- **Notifications:** decided on the device, as all notifications are. A thread reply notifies the
  root's author, everyone who has written in the thread, and anyone who chose "Follow thread";
  others are not notified unless mentioned. "Unfollow" is local. Unread counts gain a per-thread
  count; the channel's count does not include threads the user does not follow.
- **History window:** a root older than the cache shows "N replies" from the replies the device
  holds; opening it pages back with the existing "load older".
- **Deleting the root** keeps the thread readable with "Original message deleted".
- **Search** covers thread replies and opens them in the thread.

## Pinned messages

- **Who:** members with Manage Messages in that channel (who also need Read there). Up to 50 pins
  per channel; the 51st asks to unpin one.
- **Where the pin lives: on the host, as a message id.** `PUT`/`DELETE
  /api/channels/:id/pins/:message_id` and `GET /api/channels/:id/pins`, all needing Read in the
  channel (pins of a private channel never reach a member it keeps out). The host stores
  `(channel_id, message_id, pinned_by, pinned_at)` and publishes `pins_changed { channel_id }` to
  readers.
- **Why on the host and not as a sealed message:** a pin must survive history windows, new
  devices and new members, who may never receive an old sealed event. The host learns which
  message ids are pinned and by whom, but never what they say. It already knows message ids,
  authors, sizes, reply links and who reacted.
- **What the host cannot do:** invent pinned *content*. A pinned message is shown only if it
  opens in that channel under its own sealed id (wire v3). A row that does not open, or that this
  device cannot read (sent before it was keyed), shows as "Pinned message you can't read".
- **What the host can do:** pin or unpin on its own, and claim who pinned. The app therefore
  shows "Pinned" and the date, and "by <name>" from the host's record in a secondary line, not as
  a verified fact. Pins carry no notification; a channel's pin list opens from the header.
- Deleting a message unpins it. Retention removes pins with their messages. Channel delete
  removes the channel's pins.

## Story replies

- **What it is:** on a story, a reply box and a row of quick reactions. Sending one opens (or
  continues) the **1:1 direct conversation** with the story's author and sends a message there.
  It is private between the two of them, like the popular story apps. (A visible reply under the
  story, seen by everyone in the skwod, is the alternative; it is an owner question in the plan.)
- **The message** is an ordinary direct message (text, or a single emoji for a quick reaction)
  with the trailer key `s: { "sid": <story message id>, "srv": <skwod id> }`.
- **Newer apps** draw it as "Replied to your story" (or "You replied to their story") with the
  story's picture if the device still holds it, else "Replied to a story". They take the picture
  only from their own cache of that skwod's feed channel, never from anything the sender attaches,
  so a reply cannot pretend to quote a story that does not exist on the recipient's side.
- **Older apps** show the plain text of the reply in the direct conversation.
- Blocks, key holds and the "who may reach whom" rules apply as to any direct message. A member
  who cannot start a direct conversation with the author (blocked) gets no reply box.
- Your own stories have no reply box.

## Threat model

- **Threads and story replies:** the metadata is inside the sender-key or sealed-sender ciphertext,
  so the host can neither read nor forge it. A member can attach a bogus `t` or `s`: it is checked
  against what this device holds and otherwise ignored.
- **Pins:** the host can add, remove or misattribute pins (integrity of the list, not of content).
  It cannot make a pin show text the author did not write. Pins of private channels are served
  only to readers.
- **Not defended:** a reader of a thread forwarding it; a story recipient screenshotting.

## What the host learns

- **Threads:** nothing new. The host already sees each message's reply target in the clear
  (`reply_to_id` travels beside the ciphertext for the host's own use), so it could already group
  replies. It does not see `t`.
- **Pins:** which message ids are pinned in a channel, by whom and when.
- **Story replies:** that a direct message was sent, as for any direct message. Not that it is a
  story reply.

## Wire and storage changes

- **Wire:** the trailer keys `t` and `s`. No `ChannelBody`, `Content` or wire-version change.
- **Server (pins only):** migration (number per the plan's registry) `channel_pins(channel_id,
  message_id, pinned_by, pinned_at)`, primary key `(channel_id, message_id)`, cascading with the
  message and the channel; the three routes; `pins_changed`; at most 50 per channel.
- **Cache:** the core keeps a per-channel index of thread roots and reply counts (derived from
  messages it holds) and the follow flags per thread (local only).

## FFI changes

Additive.

| Function / type | What it does |
|---|---|
| `message_trailer(text) -> MessageTrailer` *free, new* | The visible text plus `mentions`, `everyone`, `thread_root?`, `story_ref?`, `bot_command?`, under the registry's limits. |
| `encode_trailer(visible, MessageTrailer) -> String` *free, new* | The inverse, so both apps write the same bytes. |
| `SkwodClient.thread_summary(channel_id) -> [ThreadSummary]` *new* | Roots with `reply_count`, `last_reply_at`, `last_repliers`, `following`, `unread`. |
| `SkwodClient.thread_messages(channel_id, root_id) -> [Message]` *new* | The thread, oldest first. |
| `SkwodClient.set_thread_follow(channel_id, root_id, follow)` *new* | Local. |
| `SkwodClient.pins(channel_id) -> [PinnedMessage]` *new* | `GET` pins, then each message from the cache or fetched and opened. |
| `SkwodClient.set_pinned(channel_id, message_id, pinned)` *new* | `PUT`/`DELETE`. |
| `PinnedMessage { message: Message?, message_id, pinned_by, pinned_at, readable }` *new record* | |
| `Message` | New `thread_root: String?` (from the trailer, after the validity checks). |

## Migration and older clients

- Threads and story replies degrade to ordinary replies and ordinary direct messages in older apps.
- Pins on an older host: the routes are missing (404) and the app hides "Pin".
- Older apps do not show pins at all. Nothing else changes for them.

## Test plan

- Shared vectors for the trailer: each key valid and invalid, unknown keys ignored, oversize
  trailer stripped, nested threads refused, `t` naming a message of another channel ignored.
- Core: thread index built from messages in any order and across "load older"; follow flags kept
  across restarts; notification rule (root author, participants, followers, mentions).
- Server: pin routes need Read and Manage Messages; non-readers get 403 and no `pins_changed`;
  the 51st pin refused; pins cascade with message and channel deletes and with retention.
- Core: a pinned id whose ciphertext opens under another id is not shown; an unreadable one is
  "Pinned message you can't read".
- Apps: an older build shows thread replies inline and story replies as plain DMs; a story reply's
  picture is taken only from the recipient's own feed cache.
