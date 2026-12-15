# Bots (0.57)

Status: built for 0.57 (both parts: the platform, and `skwod-bot` with Python and JavaScript
starters). Security review: see "Review" at the end.

**In one sentence:** members can add helper bots to their skwod, as in other group chat apps, but
each bot runs on its maker's own computer and holds its own keys, so messages stay end-to-end
encrypted and the host never reads what bots read.

## What is decided (owner)

- The bot model people know from group chat apps, made more secure.
- A bot runs on its maker's machine through `skwod-bot`, which holds the bot's keys.
- Bots can be written in any language: `skwod-bot` talks to the bot's own program over JSON lines.
  Python and JavaScript starters ship with it.
- The enabling chain: the **server's host** turns bots on for the whole server; then each **skwod
  owner** turns them on for their skwod; then **any member** of that skwod can create a bot. No
  owner approval step per bot.
- A bot gets only channels its creator can access.
- Outside its channels a bot can see channel and role names, the member list and reaction emoji
  (owner question 13: accepted, shown on the "Add a bot" screen). It never reads a message there;
  it gets no deletion notices, presence or typing.
- Not in this version (owner question 14): direct messages to or from bots, voice, the feed,
  stories.

## What a bot is

- A **bot account**: a user row with `users.kind = 'bot'` and a `bots` row (its one skwod, its
  creator, setup state). It has no password (`password_hash = '!'`, which no password verifies;
  sign-in also filters `kind = 'user'`), is a member of exactly one skwod, and its name always ends
  in `_bot` (a person cannot sign up with such a name).
- One **bot device**: an ordinary libsignal identity held by `skwod-bot`. Exactly one: a bot cannot
  link, pair, recover or back up a device (the host's route list refuses all of it).
- A bot is **never on a roster** (`Roster.members` in the core). Roster members may sign member
  approvals, are provisioned with every channel's key and may ask to be provisioned; a bot gets
  none of that. It passes four narrow gates instead (below).
- A `kind = 'bot'` account whose `bots` row is gone (its skwod or creator went) is refused
  everything (fail closed).

## The three switches

1. **Host:** `SKWOD_BOTS=1|0` forces it; otherwise the instance owner's switch (`PUT
   /api/instance/bots {enabled}`, device-proved with op `host-bots`, payload `on`/`off`; in the
   apps: a skwod's Bots screen, for the account that runs the server, and Mac Hosting settings).
   Off: no bot can be created (404), every bot session is refused
   (REST and the socket upgrade), every bot's sockets are told to drop the skwod, nothing is
   deleted.
2. **Skwod owner:** an owner statement (`RETENTION.md` → "Owner statements") of `kind: "bots"`,
   `object: ""`, canonical body `{"enabled":true}` or `{"enabled":false}`, signed by one of the
   owner's devices and sent to `POST /api/servers/:id/bots/statement` with the device-proved op
   `bots-enabled` over the statement's signed bytes, from that same device. Newest `seq` wins. The
   host re-verifies it against the owner's current device on every bot request; **every member's
   app checks it too** against the owner it pinned, and keys bots only while it says on.
3. **Any member creates** (not a bot): "Add a bot" in the skwod's menu.

## Creating a bot

1. The creator names the bot and picks its channels and permissions in the app: only channels the
   creator can read now; text channels only (never the feed or voice). Permissions are a subset of
   Read (required), Send, Add Reactions, Attach Files.
2. **The creator's app makes the setup code** (80 bits, Crockford base32, `XXXX-XXXX-XXXX-XXXX`) and
   keeps it (in its encrypted state). The host gets only `bot_setup_id(code)` (a hash): `POST
   /api/servers/:id/bots {username, setup_id}` creates the account and a 10-minute, single-use
   setup. Limits: 5 bots per creator per skwod, 50 per skwod, 10 creations an hour.
3. On the maker's machine: `skwod-bot init --server <address> --dir <dir> --passphrase-env NAME`
   (or `--keychain`). `<address>` is an `https://` address, or the Skwod key or invite link of a
   server that has none: the bot then dials it peer-to-peer, as the apps do (only the key is kept,
   never a join code). The code is read from the terminal (or a named environment variable), never
   the command line. It sends `setup_id` to `POST /api/bots/register` (unauthenticated, rate
   limited per address) and gets the bot's session; registers its device; and sends
   `key_mac = HMAC(code, "skwod-bot-key-v1" ‖ server ‖ bot ‖ identity key)` to `PUT
   /api/bots/me/key` (once, from the session bound to its one device). It prints the key's
   fingerprint and waits.
4. The creator's app (`approve_bot`, polled) checks `key_mac` with the code it kept, and that the
   key the directory serves for the bot's device (the key sessions are built against) is that same
   key. The host never had the code, so it cannot substitute a key. Then it signs the **bot
   approval**:

   ```
   sign(creator device identity key,
        "skwod-bot-approval-v1" ‖ v ‖ server_id ‖ bot_user_id ‖ creator_user_id
        ‖ bot identity key ‖ count ‖ each sorted channel id ‖ permissions ‖ seq ‖ at ‖ device_id)
   ```

   (every field length-prefixed), plus `creator_mac = HMAC(code, "skwod-bot-creator-v1" ‖ server ‖
   bot ‖ creator ‖ creator device identity key)`, and sends both to `PUT /api/bots/:id/approval`.
   The host accepts it only from the creator's session bound to the signing device, signed by that
   device, for the bot's one registered key, with a higher `seq`, and only channels of the skwod
   that are text channels the creator can read now. Widening needs both switches on; narrowing
   (even to nothing) is always accepted.
5. The bot (`bot_accept_creator`, polled by `init`) checks the approval's signature under the
   creator device's key and `creator_mac` under the code, and pins that device. So the bot does
   not take the host's word for who its creator is either. The code is then forgotten on both
   sides.
6. The creator's app sends the bot the skwod's space key (to its one device, only) and its
   channels' sender keys. Every member's app writes "<creator> added the bot <name>" (system row
   `bot_added`) in each channel **before** its first key goes to the bot there.

## Who hands a channel key to a bot (the bot gate)

A member's device includes a bot device among a channel's key holders only when **all** hold
(`Engine::bot_gate`):

- the host lists the bot among the channel's readers (`member-devices … need=read`), as for anyone;
- this device verified the bot's newest approval under a trusted device of its creator (the same
  rule member approvals use), and only ever takes a STRICTLY newer `seq` than any it has seen (kept
  even after the bot is gone, so a host can neither replay a wider approval nor bring a removed
  bot back by listing its last one again);
- the creator is on this device's roster, is not itself a bot, **and** is among the channel's
  listed readers now;
- the channel is in the approval's signed list (a check the host cannot fake);
- the approval's identity key is the key this device pinned for the bot's device;
- a valid enabling `bots` statement from the pinned owner is held;
- the "added the bot" row was shown in that channel.

If any of these stops holding (creator loses the channel, leaves, is removed or banned; the owner
turns bots off; the creator narrows the list or removes the bot), the next send **rotates** the key
away from the bot (`bot_holder_revoked`), even if the host still lists it. The same gate decides
what is shown from a bot: its sender key and rows only in a channel its approval covers with Send,
from its approved device; its reactions only with Add Reactions. Clear and delete notices go to a
bot only for channels its approval covers.

**The host's flag is a hint, never proof.** Member-device listings flag bots (`"bot": true`) and
`GET /api/servers/:id/bots` lists them; a device uses that only to know whom to look at. Someone
flagged but not proven a bot (no approval verified here) is held like any unapproved member, with
the usual notice, and is admitted by a valid member approval as usual. Only a proven bot is refused
a member approval, and a proven bot is never treated as a member even if it got onto a roster
before its approval was seen: it is taken off, and keys it held as a member rotate. Once its
approval verifies it is still listed as waiting, now labeled a bot: an approval is signed by
its creator, any member, so with the host it could name a real person who is waiting to be let
in, and a member's word never takes anyone out of "Waiting to join". When a bot is gone (the host
stops listing a bot this device verified, or the owner's signed removal), every key it held
rotates, none of its devices stays cleared for a key, nobody stays on record as having let it in
(so a later admission is shown, `member_joined`, again), and the time is kept (state section
`0xAC`): a member approval signed until then never lets that id in. Only the skwod's pinned
owner's signed removal takes the id out of "Waiting to join", and from then on only the owner's
approval signed after the removal's `at` lets it in (a removal stored before build 77 gets the
time of the first load on 77 as its floor, so an approval replayed from before is refused). A bot known gone is never part of a first roster's baseline (it is held,
with the notice), and this device's own "Let in" for a bot the owner removed is refused unless
this account is the owner. It
gets no `removed_at` (that mark is for removed members; it was only ever held), and a person on
the roster is never struck off on a bot's account. Owner removals are never evicted; what the
host's listing alone recorded is kept per skwod, at most 2,048 each, and a record dropped to stay
in bounds leaves its time as that skwod's floor for every approval of someone not yet a member
(fail closed). The other bot records are bounded per skwod as well (build 78): verified approvals, highest-seq records and setups started here at most 2,048 each per skwod, the host's hints at most 256. Highest-seq records are kept per (skwod, bot), so a host that names one skwod's bot under another never moves or drops the first skwod's record. A record that anchors trust is never dropped (a bot with a live verified approval, one the owner removed, one the host stopped listing that is still on record as gone, a `skwod-bot`'s own, and one whose seq is ahead of this device's clock); of the rest the lowest seq goes first, and the skwod's floor rises to it (it never goes back): no approval at or before it is taken for a bot this device has no record of there (fail closed). An approval whose seq is more than 10 minutes ahead of this device's clock is refused, like one dated that far ahead. Every check uses the highest bound that applies: the bot's record in that skwod and any unattributed record, or, with no record there, the unattributed record and the skwod's floor. A state from before build 78 keeps every record unattributed (no guess about its skwod, so a host's hint never chooses one): each counts in every skwod and is kept for good. (Before build 78 those maps shared one cap over every skwod and dropped the alphabetically first id, so one skwod's churn could push out another's replay records. Before build 77 a removed bot could linger in member lists until a reload, an
owner's removal refused every later member approval for that id for good, and the removals kept
were the newest 2,048 across every skwod.)

## What the host enforces

- **One permission function.** `structure::effective_permissions` (which every route, the
  key-directory audience and the socket use) computes a bot's mask as: its approval's permissions,
  only in the approval's channels (text, not the feed), **∩ its creator's permissions there right
  now ∩ the bot maximum** (Read, Send, Attach Files, Add Reactions), and **nothing at all while
  the host's or the skwod owner's switch is off**. Roles and overrides never apply to a bot. A
  creator who loses a channel takes the bot out of it at once. Because every path uses this one
  function, a switch turned off also stops an open socket from re-subscribing, blob downloads,
  and the key directory listing the bot as a reader (so members' apps rotate away from it).
- **A deny-by-default route list** (`bots::bot_allows`), checked in the `AuthUser` extractor (every
  authenticated route) and at the socket upgrade. Open to bots: its own session, its one device and
  the key directory, its skwod's channels, roles, members, approvals, statements and bots
  (read-only), messages, reactions and attachments in its channels, uploads, the instance's public
  identity. Everything else is refused, including routes added later.
- **No presence, typing, DMs, lookup, invites, voice, push, pins, read states.** The socket never
  delivers presence or typing to a bot and ignores its own; member listings show a bot everyone as
  offline; a direct conversation with a bot is refused.
- **Rate limits** on top of `skwod-bot`'s: 120 writes a minute, 60 messages a minute, 5 messages in
  5 seconds per channel.
- **Removal wipes access.** `DELETE /api/bots/:id` (creator or skwod owner), kicking or banning the
  bot, the creator leaving or being kicked or banned, the creator's account being deleted, or the
  skwod being deleted removes the bot account (its sessions, device and mailbox go with it) and
  tells members to rotate (`member_removed`) and the bot's sockets to drop the skwod.
- **Older apps.** Sessions carry `capabilities` (`PUT /api/auth/capabilities`, kept across token
  rotation). The host leaves bot accounts out of member and member-device lists for sessions that
  did not say `bots`.

## How older apps behave

- An older app never admits a bot: no classic member approval exists for it, so its roster gate
  holds it; it gives it no keys and does not show its posts (rows from non-roster authors are
  dropped before anything is decrypted or asked for again). The host also leaves bots out of its
  member lists. A bot therefore cannot read what members on older apps write, and they do not see
  its posts, until they update.
- The one residual: a dishonest host could list a bot in a brand-new older-app member's first-look
  baseline (the same insider exposure that baseline already has).
- Older hosts: no bots; the app hides everything (`host_supports = false`).

## What a bot can see outside its channels

Shown on the "Add a bot" screen:

- **Every channel's and role's name, including private channels it cannot read**, and the skwod's
  name and picture (sealed under the space key, which a bot needs to react and to name its
  channels).
- **Reaction emoji** (same key). The host serves reactions only for channels the asker may read.
- **Which channels are private** (the listing's `restricted` flag), never who can read them.
- **The skwod's member list** (ids, names, roles).
- Not: any message outside its channels, deletion or clear notices for channels it cannot read,
  presence, typing.

## The `skwod-bot` program (`core/skwod-bot`)

- A Rust binary on the same core the apps use: a headless member with the same certificate,
  address and transport checks.
- **Keys at rest:** its libsignal store (SQLCipher) and its session token (sealed with
  ChaCha20-Poly1305) are encrypted under one store key: Argon2id over a passphrase (at least 12
  characters; `--passphrase-env` or `--passphrase-file`) and a random salt, or (opt-in,
  `--keychain`) a random key in the macOS Keychain or Linux Secret Service. Windows: passphrase
  only. Files are written owner-only. The bot's own program never receives a key, session or
  passphrase: it starts with a cleared environment (only `PATH`, `HOME`, locale and similar, plus
  the maker's own `BOT_*` variables), never the passphrase's variable. **It does run as the same OS
  user**, so it could read the store files, a passphrase file or (on macOS and Linux) the keychain
  item itself; a maker who does not trust the program runs it as another user or in a sandbox.
- **The bot's program is a child process.** `skwod-bot run --dir DIR … -- python3 bot.py` starts it
  and talks over its standard input and output: one JSON object per line, UTF-8, at most 256 KB per
  line (a longer line is refused and skipped without being buffered). No port is opened.
- **Events** (skwod-bot → program): `ready {bot, permissions, channels}`, `message {channel, id,
  author, author_name, text, reply_to, created_at}`, `message_edit`, `message_delete`, `reaction
  {channel, message_id, user, emoji, added}`, `command {channel, id, author, name, args}`,
  `press`
  (below), `channel_added {channel, name}`, `channel_removed {channel}`, `channel_renamed {channel,
  name}` (a channel already in scope gained a name, e.g. one `ready` listed without a name, or was
  renamed; a program may ignore it), `error`. Only what arrives after the bot starts (no history).
- **Files are metadata (build 78).** A message that carries a file has `attachment {name, mime,
  size, kind, caption?}` and its caption as `text`; never the file's key, digest, blob id or
  preview. Another app message kind (a shared song, …) has `kind` and empty `text`. The program
  asks for a file with `download` (below): `skwod-bot` fetches it (the host serves it only to
  readers of its message), checks it against the digest its sender sealed in, decrypts it and
  writes it where the program said. Before build 78 the program got the raw body, file key
  included, as `text`. A maker whose program reads raw bodies itself opts in for that bot with
  `skwod-bot run --attachment-keys` (the program cannot turn it on): `text` is then the raw body
  as before, and `attachment` is there too.
- **Requests** (program → skwod-bot), each with the program's `id`, answered `ok` (with
  `message_id` for `send`) or `error`: `send {channel, text, reply_to?}`, `edit` and `delete` (its
  own messages only), `react`, `unreact`, `register_commands [{name, description}]`,
  `upload {channel, path, caption?, reply_to?}` (a file up to 25 MB, with the Attach Files
  permission), `download {channel, message_id, to}` (the file of a message that arrived in that
  channel while the bot runs, at most 25 MB, into `to`: a directory, where the file's own name is
  used, or a new file's path; never inside the bot's own directory and never over an existing
  file; answered `ok` with `path`, `name`, `mime` and `size`; 30 a minute). `send` and `edit` also
  take `cards` and `rows` (below). `set_status` answers "not supported".
- **Checks on every request:** only channels in its current verified scope, only permissions its
  approval grants, only its own messages for edit and delete, sizes, and rate limits (5 messages in
  5 seconds per channel, 60 a minute). A program refused 30 times in a minute is stopped and
  restarted after a minute; the third time `skwod-bot` stops. A program that exits is restarted with
  backoff (1 s doubling to 60 s).
- **Session upkeep:** the token is rotated weekly like the apps do. When it runs out anyway (30
  idle days, or a year in total), `skwod-bot run` **signs the bot back in** by itself: it asks `POST
  /api/bots/login/challenge {bot_id}` for a one-time nonce (2 minutes, single use) and answers
  `POST /api/bots/login` with a device-op signature (op `bot-login`, target the nonce) by its one
  device's identity key. The host gives a session bound to that device only while the account is a
  bot account the host made, its approval names that device's key, and both switches are on; a
  person's account never gets one. Rate limited per address and per bot. No new code or approval.
- **Starters:** `core/skwod-bot/examples/python/echo.py` and `examples/js/echo.mjs`, standard
  library only, each with a tiny helper module (read events, write requests, `download`); and
  `examples/python/cards.py`, an approval card with buttons.

### Commands

- `register_commands` records the bot's commands in `skwod-bot`; a message `/name args` in its
  channels produces a `command` event (as well as the `message` event). Running a command is an
  ordinary end-to-end encrypted channel message: there is no interaction endpoint on the host, so
  the host never sees commands or their answers.
- **Later (owner decision):** the hidden `\u{2}skwod/botcmd|` listing message and "/" autocomplete
  in the apps wait until the 0.57 unknown-message safety is on most installs; cards and buttons are built
  (below). Until then commands are plain `/name args` messages.

## Cards, buttons and menus

A bot's message can carry cards (a color bar, author, title and link, text, fields, pictures, a
footer, a time), rows of buttons, and menus. A press reaches the bot's program as a `press` event.
Everything stays end-to-end encrypted, and the host needs no change: it sees one ordinary message
for the card and one for each press, and never a label, a choice or who may press.

```json
{"type":"send","id":1,"channel":"<id>",
 "cards":[{"title":"Deploy web?","url":"https://example.com/run/1","color":"#f5a623",
   "description":"Waiting for **approval**.",
   "fields":[{"name":"Service","value":"web","inline":true}],
   "image":{"path":"/tmp/errors.png","alt":"Errors in the last hour"},"footer":"Approvals"}],
 "rows":[{"buttons":[
   {"id":"approve","label":"Approve","style":"success","allow":["creator"]},
   {"id":"deny","label":"Deny","style":"danger","allow":["creator"],"confirm":{"title":"Deny it?"}},
   {"label":"Logs","url":"https://example.com/logs"}]}]}

{"type":"press","channel":"<id>","id":"<the press>","message_id":"<the card>","user":"<user id>",
 "user_name":"sam","action":"approve","values":[],
 "message":{"text":"","cards":[{"title":"Deploy web?","image":"keep"}],"rows":[]}}

{"type":"edit","id":2,"channel":"<id>","message_id":"<the card>",
 "cards":[{"title":"Deploy web?","description":"Approved by **sam**.","color":"#2ecc71"}],
 "rows":[{"buttons":[{"id":"approve","label":"Approve","style":"success","disabled":true}]}]}
```

- **Answer a press by editing the message** (`message` in the event holds its cards and rows, ready
  to change and send back). An edit replaces the cards and rows with what it carries; leaving them
  out removes them. `"image": "keep"` keeps a card's picture; an edit cannot add one.
- **`text`** may be left out: apps that cannot draw cards, notifications, quotes and search then
  show the cards in words. With `text`, apps that draw cards show it above them.
- **Buttons:** `style` is `primary`, `secondary`, `success`, `danger`, or `link` (an https `url`,
  which the app shows before opening; nothing is sent to the bot). `disabled`, `confirm {title,
  text?}` (the app asks first) and `allow` are optional.
- **Menus:** a row `{"select":{"id","placeholder","options":[{"value","label","description?"}],
  "min?","max?"}}`; the choices arrive in `values`.
- **`allow`** lists who may press: user ids, or `"creator"` (the bot's maker, whose device the setup
  code proved). A bot cannot verify who the skwod's owner is, so for an owner-only button the owner
  makes the bot, or gives their user id. Empty: anyone in the channel. `skwod-bot` enforces it
  before the program hears of the press; apps draw the button off for everyone else. **Use it for
  anything that matters**, and decide on `user`, never on `user_name` (the host's claim).
- **Pictures** are files on the bot's machine (PNG, JPEG, GIF or WebP, at most 4 MB), sent as
  encrypted attachments; a web address is refused, so no app ever fetches one. They are sent as
  they are: clean out what should not be in them (a photo's location) first.
- **Limits:** 5 cards; 15 fields a card; 5 rows; 5 buttons a row; 25 options; title 256, text 3000,
  field name 256 and value 1024, label 80 characters; ids `[A-Za-z0-9._:-]{1,64}`; all of it at most
  16,000 characters as JSON (one outside ASCII counts 6 or 12).
- Members who may read but not write in a channel cannot press there: a press is a message.
- Not yet: text-input forms, "/" autocomplete, replies only one person sees (every member of the
  channel can decrypt a channel message, so a label saying otherwise would not be true).

### On the wire

- **A card** is a text message ending in an invisible trailer, like mentions: U+2063, then `C1` +
  ASCII JSON in Unicode TAG characters, at most 16,384. Every app since build 44 strips a trailer it
  does not know and shows the text. It is a card only to apps that find its author among the bots
  they verified: from anyone else the message is its text. JSON that breaks any limit is no card.
- **A press** is a channel message `\u{2}skwod/press|{bot, message, rev, action, values, at}`, a
  kind no app draws, announces or counts (0.57 apps included: an unknown kind is hidden and quiet).
- **What the host cannot do:** forge one (it is sealed by the presser's device, which is who
  pressed); replay it (a sender-key message opens once, under the id and in the channel it was
  sealed for); redirect it (bot, message and that message's revision are inside); or hold it back
  and deliver it later (`at` must be within 15 minutes of the bot's own clock, and an edit changes
  the revision). It can drop one, or see that a member posted something.
- **What `skwod-bot` checks** before the program sees a press: its own id; a message of its own in
  that channel, as it stands now; the same revision; a control on it, on, with choices that fit;
  `allow`; the time; not a bot; not seen before; at most 5 in 5 seconds per person. Anything else is
  dropped silently. Presses made while the bot is not running are not delivered.
- **Text is only text.** What a program sends, in a message or on a card, loses any trailer and any
  invisible data character first, and what members write reaches the program without its trailer:
  a bot that repeats a member's words cannot be made to post that member's buttons as its own.
- Members' apps hold presses like any message: a modified app of someone in the channel could show
  who pressed what.

## Threat model

- **Defends against:**
  - the host reading what bots read or say (bots are ordinary end-to-end members);
  - the host adding a bot, swapping its key, widening its channels, replaying an older approval, or
    keeping it keyed after the owner turned bots off (setup-code MACs, signed approval, highest-seq
    rule, owner statement, all client-checked);
  - a bot reading channels its creator cannot read (host intersection, the creator-is-reader check,
    the signed list);
  - a bot escalating (no management permission; a fixed maximum on the host and in the approval);
  - the bot's program being handed keys (it never gets them; since build 78 not a file's key
    either, unless its maker runs `--attachment-keys`) or another local process driving the bot
    (no listening port).
- **Does not defend against:**
  - **accepted for v1 (owner decision):** the bot's program runs as the same OS user as
    `skwod-bot`, so a program that goes looking can read the store files, a passphrase file or the
    keychain item. Run an untrusted program as another user or in a sandbox; a built-in sandbox
    mode is planned for a later version;
  - a malicious or careless bot maker: whatever a bot reads, its maker can read. The "added the
    bot" row in each channel says so ("Bots can read this channel; their maker can see what they
    read").
  - a stolen maker machine (with the passphrase or an unlocked keychain): the bot's keys are as safe
    as that machine. The creator or the owner removes the bot; every member's next send rotates it
    out.
  - an insider host naming an admitted member as a channel reader (the existing residual of "Who
    holds a channel's key"); the signed channel list limits what that does for bots.
  - a dishonest host listing a bot in a brand-new older-app member's first-look baseline.
  - a dishonest host withholding a newer (narrower) approval or a "bots off" statement from a
    member's device for a while: that device keeps keying the bot under the newest valid records it
    has. Removal by the host itself (it stops listing the bot as a reader) still rotates.

## What the host learns

That a bot exists, who created it, its name, which channels it is granted and its permissions,
when it connects (last seen) and from which network address (the maker's machine, unless relayed),
and when it posts, like any member (`SECURITY.md` gap 1). Nothing of content, commands or answers,
and never the setup code.

## Wire and storage

- **Server:** migrations `0030_bots` (`users.kind`, `bots`, `bot_approvals`,
  `sessions.capabilities`) and `0031_bot_login` (`bot_login_challenges`); owner statements of kinds
  `bots` and `bot-removed`. Routes: `POST /api/bots/login/challenge`, `POST /api/bots/login`, `GET|PUT /api/instance/bots`,
  `GET|POST /api/servers/:id/bots`, `POST /api/servers/:id/bots/statement`, `POST
  /api/bots/register`, `GET /api/bots/me`, `PUT /api/bots/me/key`, `DELETE /api/bots/:id`, `POST
  /api/bots/:id/setup`, `PUT /api/bots/:id/approval`, `PUT /api/auth/capabilities`. Device-signed
  ops `bots-enabled`, `host-bots`. Realtime `bots_changed`.
- **Crypto:** `skwod_crypto::bot` (`BotApproval`, `bot_setup_id`, `bot_key_mac`,
  `bot_creator_mac`, `bot_fingerprint`, the `bots` statement body). Signature domain
  `skwod-bot-approval-v1`; MAC domains `skwod-bot-key-v1`, `skwod-bot-creator-v1`.
- **Core:** state sections `0xAA` (verified approvals, highest seqs, bots statements, known bots,
  pending setups, a bot's own pins; its layout is frozen), `0xAB` (bots removed by the owner, per skwod) and `0xAC` (since when a bot is gone, per skwod, on the owner's word or the host's; build 77), and `0xAE` (build 78: highest seqs per skwod and bot, and each skwod's floor; `0xAA`'s highest seqs are kept as a mirror for older builds). A section that does not decode is kept as it was and no bot is trusted until it does (and, for `0xAC`, no member approval signed before that load is taken for anyone not yet a member). System row kind `bot_added`. No new `Content` variant.
- **FFI:** additive, `FFI-CHANGES.md` → "0.57 — bots".

## Test plan (what exists)

- Server (`server/src/bots_tests.rs`, `bots::tests`): the switches in order; the statement only
  from the owner's device; names; setup codes single use, short lived, hash only; no sign-in, no
  second device; approvals only from the creator's bound device for the bot's key and readable text
  channels, never replayed; the permission intersection (roles never count, the creator losing a
  channel removes it, host and key directory); the route list (deny by default); no DMs with bots;
  no presence; the host's rate limit; member lists without bots for older apps, kept across
  rotation; removal by creator, owner kick, creator leaving, skwod deletion; orphaned accounts
  refused.
- Core (`engine/tests_bots.rs`): each gate failing alone withholds the key; the "added" row before
  the first key; rotation when a holder stops passing; rows need Send and the approved device,
  reactions need React; notices skip bots outside their channels; approvals verified and never
  replayed; the host's flag never keeps a member out; the hint set is bounded; the fingerprint is of
  the approved key; state survives a restart.
- End to end (`skwod-core/tests/bots_live.rs`, a real server): host enables, owner enables, a member
  creates, `skwod-bot init`'s calls, approval, the bot reads a message in its channel and replies,
  every member reads the reply labelled as a bot's, the bot is refused a channel its creator cannot
  read (host and key handout), the owner turns bots off, removal ends its session.
- `skwod-bot` (`protocol.rs`, `keys.rs`, `tests/starter_live.rs`): request checks (scope,
  permissions, ownership, sizes), floods, commands, oversized lines, the passphrase key; the Python
  starter (and the JavaScript one where Node is installed) echoing against a real server.

## Removal by the skwod owner

The bot's maker removes it by first signing an empty approval with a higher `seq`. The skwod
owner removing **someone else's** bot signs an owner statement of kind `bot-removed` (`object` the
bot's id, body `{"seq":<newest approval seq seen>}`) and sends it with `DELETE /api/bots/:id` and
the device-proved op `bot-removed`; the host refuses an owner's removal without it. Every member's
device keeps a valid one (checked against the pinned owner) and refuses that bot's approvals from
then on, whatever a host lists later.

## Decisions taken (owner, 2026-12-09)

1. Bots sign themselves back in with their device key (above).
2. The owner's removal of someone else's bot is owner-signed (above).
3. `botcmd` and "/" autocomplete wait (above).
4. The same-user bot program is accepted for v1; a sandbox mode later (threat model).
