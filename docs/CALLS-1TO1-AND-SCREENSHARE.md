# 1:1 and group direct-message calls, and screen sharing (design)

Status: **built for 0.57** (server, core, iPhone/iPad/Mac): 1:1 and group direct-message calls,
and screen sharing from the Mac with watching on every Apple platform. Sharing from iPhone and iPad
comes later; Android is a request to its maintainer. Differences from this design as built: the
app opts in to DM rings itself (`enable_dm_calls`, see `FFI-CHANGES.md`) instead of the core
declaring the capability; DM rings have their own record (`DmRingInfo`) instead of a new
`RingInfo` field; and a callee can decline (`POST /api/dms/:id/ring/decline`, which tells the
caller). What the host learns is in `SECURITY.md` → "Direct-message calls and screen sharing".

**In one sentence each:**
- **Direct-message calls:** call someone (or a group conversation) straight from the conversation,
  with voice and video, without a skwod voice room.
- **Screen sharing:** show your screen, or one window, to the people in a call.

## Today

- Calls exist only as skwod **voice rooms**. The host mints a 10-minute LiveKit token for a
  voice channel to a member with Connect (`POST /api/channels/:id/voice-token`, fail closed when
  no call server is set up, ADR-007). The room is `skwod-<channel id>`.
- Media is end-to-end encrypted with LiveKit's frame encryption. Each device makes a **random
  media key per call** and sends it over sealed libsignal sessions (`Content::VoiceKey { channel_id,
  call_id, index, key }`) to the devices allowed in the call (`need=voice`: Connect on that
  channel, intersected with the participants and the roster). A participant who leaves triggers a
  new key at the next index (polled every 2 s; gap 10 in `SECURITY.md`).
- Ringing is per channel (`POST /api/channels/:id/ring`, in memory only, 45 s), delivered on the
  `user:` topic and as a contentless `call` wake through the push gateway.
- `voice_state` events (who is in which room, muted, camera, **screen**) go to members who may see
  the channel. The `screen` flag exists, but no app publishes a screen track.
- Over p2p, media is carried to the host's own LiveKit through the member's existing connection
  (QUIC datagrams), so LiveKit never sees the member's address. The call-server address is checked
  in the core (`call_url.rs`); the DNS-rebinding and ICE/TURN residuals in `SECURITY.md` → "Voice /
  video" apply to every call kind below.

## Design: direct-message calls

### Where the call runs

Through **the host's call service**, the same LiveKit the voice rooms use (recommended, and an owner
question). A conversation lives on one host, so its call does too. If the host has no call
service, the call button explains that and nothing else happens (fail closed).

The alternative (devices connect to each other directly, signaling sealed through the mailbox)
would keep the host from learning who calls whom, but it shows each side's network address to the
other, needs NAT traversal Skwod does not have outside iroh, and doubles the media stack. It is
recorded as a later option.

### Who may join

- `POST /api/dms/:conversation_id/voice-token`: only a current participant of that conversation,
  only while no block exists between the two sides of a 1:1, only for a conversation that passes
  the "who may reach whom" rules (both have written, or they share a skwod), and only for an
  account out of the waiting room. Room `skwod-dm-<conversation id>`. Same 10-minute token, same
  fail-closed answer, same `tunnel` flag.
- A group conversation (3 to 10 people) works the same way: any participant may start or join.
  Someone who left the group (`POST /api/dms/:id/leave`) is refused.
- The host removes from the room anyone who is no longer a participant, within one voice-state
  poll, as it does for voice rooms.

### Media keys

- A new sealed variant `Content::DmVoiceKey { conversation_id, call_id, index, key }` (appended;
  older apps cannot decode it and drop it). Sent only to the **verified, non-held** devices of the
  conversation's participants **as this device holds them**: the group set fixed when the
  conversation began (`Grouped`), never the host's participant list. Intersected with who is in
  the room.
- A contact whose key change is on hold (build 55) is not sent a key. Calling a held contact is
  refused with the same "waiting for you to accept <Name>'s new key" message DMs use.
- Rotation on leave, the 2 s poll and the one-key-per-sender-device rule are as for voice rooms.

### Ringing

- `POST /api/dms/:id/ring` / `DELETE` (cancel). Rings the other participants' devices: a `ring`
  event on their `user:` topic and a `call` wake through the gateway, exactly like a room ring. The
  host keeps the ring in memory (45 s) and writes nothing.
- DM rings use a **new event name**, `dm_ring` (and `dm_ring_cancel`), and a new list,
  `GET /api/dm-rings`, so an older app never mistakes one for a room ring. `GET /api/rings` keeps
  returning room rings only.
- **Older apps must not be reached by a ring they cannot show**, on any path: an iPhone app woken by
  a VoIP push has to report a call to the system, and an open socket or a ring list could show a
  broken ring screen. So the app declares the capability **on its session** (a `dm_calls`
  capability sent when the session is bound to its device, kept with the session row). The host
  sends `dm_ring` events, `call` wakes for DM rings, and `GET /api/dm-rings` answers only to
  sessions that declared it. This covers the Mac and Android builds without push registration
  too. Older apps get nothing and see a missed-call row later (the caller's app writes "Missed
  call" into the conversation as an ordinary sealed message when nobody answered).
- On iPhone and iPad the system call screen (CallKit) shows the caller only from the app's own
  contact book after it fetched the ring; the wake carries no caller. On Android, the full-screen
  call screen; on the Mac, the in-app banner and ring. App lock hides the name ("Skwod call").
- Calls are shown in the conversation as rows ("Call, 12 min", "Missed call") written by the
  devices themselves, never by the host.

## Design: screen sharing

- **In any call** (voice rooms and, once built, direct-message calls). A participant shares the
  whole screen or one window. Everyone in the call sees it as a large tile they can zoom, with
  the sharer's name.
- **Who may share:** anyone who may speak in that call (recommended; an owner question). The
  host's token grants the screen source only with Speak. No new permission bit in this version.
- **Encryption:** the screen track uses the same frame key as the sharer's camera and microphone.
  No key change. Both platforms' LiveKit builds must be checked to encrypt the screen-share
  source as they do the camera (a test below proves it on the wire).
- **Mac (first):** ScreenCaptureKit with the system's content picker (macOS 14 and later), so the
  person chooses exactly what is shared and the system shows its recording indicator. Needs the
  Screen Recording permission. Skwod's own windows stay hidden from capture as they already are.
  A banner in the call says "You are sharing your screen" with Stop.
- **iPhone and iPad (later):** sharing the whole device screen needs a **broadcast upload
  extension**: a separate app extension, its own App ID and provisioning profile, and a shared App
  Group. Its frames reach the main app over a local socket inside the App Group container; the main
  app encrypts and publishes them, so the media key never leaves the main app. The extension has to
  fit Apple's memory limit for extensions. Sized separately.
- **Android:** MediaProjection with a foreground service (`mediaProjection` type). A request to the
  Android maintainer.
- **Watching** works on every platform as soon as the apps draw a remote screen track.
- **Notifications during sharing:** the apps suppress their own banners while this device shares.
  The person is told that other apps' notifications can show.

## Threat model

- **Defends against:** the host and the call service hearing or seeing a call or a shared screen
  (frame encryption, keys only over sealed sessions to devices this device pinned); the host adding
  someone to a direct-message call (keys go to the conversation's fixed member set, not the host's
  list); a held or blocked contact receiving a key.
- **Does not defend against:** a participant recording; the call service dropping or degrading
  media; the host refusing tokens (no call). Within 2 s of leaving, a participant can still decrypt
  (gap 10). Sharing the wrong window is a person's mistake, which the system picker and the banner
  try to prevent.
- **Residuals carried over:** DNS rebinding of the call-server name between check and dial, and
  ICE/TURN servers from the call service reaching WebRTC unchecked (`docs/CALL-DIAL-FILTER.md`).

## What the host learns

- **Direct-message calls, new:** the host learns **who called whom, when, and for how long**
  (from the token requests, rings and the room's participants), and whether video or screen was
  on. Today it knows that a conversation exists and how many sealed deposits flow, but deposits
  are anonymous. Nothing about calls is written to the database; it is in memory and in LiveKit's
  room state. Over https, LiveKit also sees each participant's address; over p2p it does not.
- **Screen sharing, new:** that a participant is sharing (the existing `screen` flag in
  `voice_state`) and the bitrate. Never the picture.

## Wire and storage changes

- **Server:** `POST /api/dms/:id/voice-token`, `POST`/`DELETE /api/dms/:id/ring`; rings and
  `voice_state` for DM rooms go only to that conversation's participants, on their `user:` topics,
  never a `server:` topic; tokens carry `canPublishSources` (microphone and camera, plus
  screen-share for Speak); sessions carry a `dm_calls` capability; new realtime events `dm_ring` /
  `dm_ring_cancel` and `GET /api/dm-rings`. One migration: a `capabilities` column on sessions
  (shared with bots, whichever lands first; see the plan's registry). Calls themselves stay in
  memory.
- **Sealed:** `Content::DmVoiceKey` (appended in the order in the plan's registry).
- **Push gateway:** no change (`kind: "call"` already exists).

## FFI changes

Additive.

| Function / type | What it does |
|---|---|
| `SkwodClient.dm_voice_token(conversation_id) -> VoiceToken` *new* | Like `voice_token`, for a conversation; the URL goes through the same `call_url` check. |
| `SkwodClient.ring_dm(conversation_id)` / `cancel_dm_ring(conversation_id)` *new* | |
| `SkwodClient.send_dm_voice_key(...)` / the existing voice-key calls | Extended with an optional `conversation_id` (exactly one of channel and conversation). |
| `RingInfo` | New `conversation_id: String?`; `channel_id` empty for a DM ring. |
| Session binding | Declares the `dm_calls` capability (no app call: the core sends it). |
| `SkwodClient.pending_dm_rings() -> [RingInfo]` *new* | `GET /api/dm-rings`. |
| Screen sharing | No core change: the media stack is in the apps. |

## Migration and older clients

- **Older hosts:** no DM routes (404); the call button is hidden. Screen sharing works with any
  host (it is a track in an existing room), but older apps cannot watch it.
- **Older apps:** never sent DM rings on any path (session capability, new event and list); they see "Missed call" rows as
  ordinary messages; they drop `DmVoiceKey`. In a voice room, an older app sees that someone is
  sharing (the existing indicator) but not the screen.

## Test plan

- Server: DM token only for participants, refused after a block, after leaving a group, from the
  waiting room, and with no call service (503); DM `voice_state` and rings never reach a
  non-participant or a `server:` topic; DM ring events, wakes and the DM ring list only for sessions with `dm_calls` (an older session gets none of the three); non-participants
  removed from the room within one poll.
- Core: `DmVoiceKey` sent only to the fixed member set's verified, non-held devices; a host-added
  participant gets nothing; rotation on leave; a DM key is never accepted for a channel call or the
  reverse.
- Media: a captured packet of the screen track is encrypted (not decodable without the key), on
  both platforms' LiveKit builds; a participant who left cannot decrypt after rotation.
- Apps: CallKit and Android full-screen ring for DMs, Mac banner, app-lock label, missed-call
  rows; Mac picker, banner, Stop; Skwod's windows absent from the shared picture.
