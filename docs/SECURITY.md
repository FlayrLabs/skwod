# Security model

> Skwod's message protocol is **Signal's official `libsignal`** (v0.110.0, ADR-011). The protocol
> itself is audited and widely deployed. How Skwod *uses* it — everything described below that is
> not libsignal — has **not** had an independent audit. "Remaining gaps versus Signal" at the end
> is part of the model, not a footnote.
>
> **What you can check here.** The protocol, the key directory, sealing, device linking, key
> backup, call keys, the sync engine and the p2p transport are the Rust core (`core/`) and the
> server (`server/`), both in this repository in full; every app runs that core. Parts of this
> document also describe what the apps themselves do (how each stores keys on the device,
> notifications, update checks, link previews). The apps' source is not published, so those
> parts describe the official builds and cannot be checked against source here.

## Threat model

The server is **untrusted infrastructure**, even though the operator owns it. We defend message
content, private keys and (as far as described below) sender identity against: the server operator,
the hosting provider, anyone who compromises the server or its backups, and a network attacker.
Self-hosting decides *whose box*; E2EE decides *whether the box can read the messages*.

## What libsignal provides (and what we configure)

| Property | Mechanism |
|---|---|
| Session setup | **PQXDH**: X25519 + Kyber-1024. Every bundle carries a KEM key: a one-time Kyber prekey while they last, the signed **last-resort** key after. A device cannot register without one, so there is no classical fallback. |
| 1:1 sessions | **Double Ratchet + SPQR** (the "triple ratchet"; mandatory in this libsignal release). A session counts as usable only if PQXDH-established and SPQR-ratcheting. |
| Channels | **Sender Keys**. One sender key per device per channel, handed over pairwise sessions to every device of every member who may **read that channel** (next version; see "Who holds a channel's key"). |
| Sender anonymity | **Sealed Sender v1** for all pairwise traffic (see "Metadata"). |
| Identity verification | Signal's **numeric safety number** (version 2, 5200 iterations), per device pair. |
| Prekey hygiene | Signed prekey + last-resort Kyber key rotate weekly (old ones kept 30 days for in-flight setups); one-time keys are refilled below a low-water mark; one-time keys are deleted on use; a replayed last-resort setup message is rejected. |

### Identity keys never change by themselves (build 45)

Until build 45 the policy here was "a changed key is accepted on receive with a notice, refused on
send for a verified peer". That was wrong for Skwod, and it was the critical finding of the
build-44 audit (C1): the **host issues sender certificates**, so it could mint one naming a
contact's device under a key of its own, deposit a PQXDH PreKey message, and libsignal would make
that the active session for the contact and record the host's key as theirs. The engine noticed
the key was not the pinned one and dropped the *content* — but kept the session and the identity,
so the next thing sent to that contact (a DM, a channel sender key, a voice key, the account key
for a sibling device) was encrypted to the host. It worked against verified contacts, and the
safety number did not change. Builds ≤ 44 are exposed to this against a malicious host.

What holds now (`skwod-crypto/src/store.rs`, `skwod-sync/src/engine.rs`):

- **The pin is the authority.** The key this device holds for a peer comes from its own trust
  decisions only — the vouched key of a sibling, the pinned or link-chain-verified key of a
  contact's device. Not from a certificate, a bundle or a session.
- **Receive.** A sealed envelope is opened in two steps. The outer layer and the certificate are
  checked first, which changes nothing. Before libsignal sees the inner message, the certificate's
  key and (for a PreKey message) the identity inside it must both equal the pin. Otherwise the
  envelope is dropped there: no session is started or replaced, no identity is recorded, no
  prekey is consumed, no sender key is handed out again, no session repair is triggered. There is
  no trust on first use on receive: a pinned device with nothing yet in the libsignal store is
  protected the same way.
- **The store refuses on its own.** A key on record is never replaced by a message or a bundle,
  in either direction, verified or not. The only path that changes one is an explicit decision
  (`accept_identity`: the user accepted a contact's changed devices, or the device's own trust
  chain names another key), and that retires the session made with the old key.
- **Rollback.** Whatever fails after the checks (a bad MAC, bad padding) leaves the store exactly
  as it was — session, identity, one-time prekeys, last-resort replay memory.
- **Send.** A session counts only if both it and the recorded key are for exactly the pinned key,
  checked when the session is chosen and again inside the store at the moment of encryption. A
  session that got there any other way — including one planted on a build ≤ 44 install — is
  retired and rebuilt from a bundle, which is checked against the same pin.
- **What the user sees.** An envelope under a certificate that names a known device with another
  key raises an `identity_changed` notice (the device, and whether that contact was verified), at
  most once an hour per device. Sends are **not** held because of it: the pins did not change, so
  what is sent still goes only to the keys the user trusted, and holding sends would hand the host
  a way to mute any conversation by injecting one envelope. A contact's key really changing still
  goes through the device-set rules below (since build 55 held for every contact until the member
  decides — see the next section).
- **Devices nobody vouched for.** A message from a device the server lists for a contact but that
  no trusted device linked is read without accepting its sender (`sealed_peek`: nothing is kept)
  and held for the user. The envelope is remembered by hash so it is held, and later delivered,
  once; and what is held is dropped if the key the directory lists for that device changes.

What this does not change: the first time an account is seen its listed devices are pinned (trust
on first use of the *account*, gap 4 below), and the host can still drop or delay envelopes.

### A contact's key change is held until each member decides (build 55)

Before build 55 a changed key was held only for a **verified** contact. For everyone else a reset,
a restore without a link or a reinstall made the contact's new key one more listed device: the
member was asked about it, but the DMs and the channel went on around it. Build 55 makes the rule
the same for every contact (`skwod-sync/src/engine/keyhold.rs`):

- **What is a key change.** A device the server lists for a contact that no device of theirs the
  member already trusts vouched for (linked), and that this member never accepted. A reset, a
  restore without a link and a reinstall are key changes. A device linked and vouched for by a
  trusted device of theirs is not. The first time an account is seen is trust on first use, with
  no hold.
- **Held both ways, for this member only.** Until THIS member accepts or verifies:
  - DMs to that contact wait in the outbox as `held`; nothing is encrypted to the new key. They
    go out by themselves, in order, after Accept. A DM held for one contact never stands in front
    of anything else (other conversations, the channels).
  - In channels and groups, only the held device is skipped: everybody else, including the
    contact's other trusted devices, is reached as usual.
  - What the new key sends is read without accepting it (`sealed_peek`), kept only in the held
    store, never shown, never in a notification preview, and never as an undecryptable row. At
    most a content-free "Message held: <Name>'s security key changed", once per hold, and only
    with a name the app trusts for that person. Accept inserts what was held in the order it
    reached the mailbox; Block discards it.
  - The held store is bounded: 50 per contact, 200 in all, 30 days (by the mailbox's time).
- **Verify decides too.** The account safety number counts the contact's live devices AND their
  held keys — the devices they have now, which is what their own screen counts — so after a reset
  it is the number on their new phone. A match takes on exactly the held keys it covered, delivers
  what they sent and marks the contact verified (and tells the member's other devices, as Accept
  does). A blocked key is not counted.
- **Each member decides alone; the host has no say.** The decision is local and travels only to
  the member's OWN verified devices (`Content::KeyDecision`, sibling sync, as verifications do
  since build 49).
- **Accept names exactly what the banner showed.** The banner carries a fingerprint over the
  contact's live devices and the held keys. Accept and Block are refused (`IdentityChanged`) if
  that set changed in between, and a key listed after the banner was drawn stays held.
- **A Block wins over any accept.** A blocked key is never part of the accept fingerprint, the
  decision or what is told to siblings. An accept, here or from a sibling, never lifts a Block,
  whenever either was made: a sibling's accept that names a key blocked here does not apply, and
  one made before a Block that arrives after it does not undo it. A sibling's Block applies to
  keys still held here (it does not un-accept one already accepted here). Only the member's own
  Unblock, on that device, lifts a Block. A blocked key neither holds a contact nor un-verifies
  a verified one: it is not theirs to this member.
- **One hold per contact.** A contact who reinstalls again before anyone accepted makes no further
  notice or notification: the new key supersedes the unaccepted one in the same hold, and what the
  superseded key sent is dropped. That is quiet ONLY when every key held before has left the
  listing. If the held set grows (a held key still listed and another appears beside it), the
  member is told again and the banner's fingerprint changes, so an Accept drawn for the old set
  is refused and the extra device needs a fresh Accept.
- **Forward secrecy for the channels.** A newly accepted device receives the sender's CURRENT chain
  only, and resends answer only for messages since that device was keyed (`keyed_at`). What was
  written in a channel while the key was held does not become readable to it.
- **What the host can and cannot do.** A malicious host can list a device for a contact and so
  PAUSE that contact's DMs for a member until the member decides — a visible denial of service,
  as dropping envelopes already is. It cannot read anything: nothing is encrypted to a held key,
  and what a held key sends is never shown unless the member accepts it. Re-presenting a key the
  member blocked, beside a genuine new one, gets that key nowhere.
- **Compatibility.** The state is in its own tagged section (`0xA4`) of the state blob and of the
  key backup; a build ≤ 54 skips it. A build ≤ 54 sibling drops the new `KeyDecision` message
  unread (its own rules apply there: nothing it holds is lost, it just asks its user again).

## What is not libsignal

Each of these uses audited RustCrypto / dalek crates and is small on purpose.

| Piece | Scheme | Why it exists |
|---|---|---|
| Message padding | Signal's: `plaintext ‖ 0x80 ‖ 0…` to 160-byte buckets, on every pairwise and channel message | libsignal leaves padding to the application |
| Attachments | Signal's attachment scheme: fresh 64-byte key per file, **AES-256-CBC + HMAC-SHA256**, plaintext zero-padded to Signal's size buckets, SHA-256 digest of the blob carried inside the E2EE message | libsignal has no attachment API. CBC+HMAC rather than AES-GCM-SIV because it is what Signal ships, it binds the blob by digest, and it has no single-shot size ceiling |
| Channel/space names, beacon note, backup payload | ChaCha20-Poly1305, random nonce, static key | metadata that is not a message |
| Key backup | Argon2id (64 MiB, t=3) wraps a random backup key; see below | no enclave exists on a self-hosted server |
| Device linking | libsignal identity-key signature + HMAC-SHA256 under a one-time code; see below | libsignal has no multi-identity account model |
| Server instance identity | Ed25519 (the key invites pin) | authenticates the *server*, and signs the sealed-sender trust root |
| Local cache | SQLCipher | holds the libsignal store and decrypted history |

## Key exchange on every connection (next version)

Every TLS connection the core and the server open themselves agree their keys with the hybrid
post-quantum group **X25519MLKEM768** (X25519 combined with ML-KEM-768) when the other end supports
it, and fall back to a classical group (X25519, P-256, P-384) when it does not. One setup,
`core/skwod-tls`, is used for all of them, with rustls on aws-lc-rs passed explicitly:

- the p2p transport: every iroh endpoint (host, member, throwaway), and iroh's own TLS connections
  from it (relays, the pkarr lookup);
- the core's HTTPS client and realtime WebSocket to a host reached at an `https` address, and the
  beacon's Nostr relays, directly or over Tor (`skwod-sync/src/outbound.rs`, which a test keeps the
  only place that opens such connections);
- the server's outgoing requests (`server/src/outbound.rs`: push gateway, APNs, FCM, the call
  server's checks, music previews).

The same provider is installed as the process default, so a library that builds TLS on its own
(arti's link connections) uses it rather than ring. Tests: `two_skwod_ends_agree_on_the_hybrid_group`
and `a_hybrid_only_server_accepts_skwod_and_refuses_a_classical_client` (skwod-tls),
`skwod_endpoints_negotiate_the_hybrid_group` and
`the_real_host_accepts_new_members_on_the_hybrid_group_and_old_ones_on_x25519` (skwod-net
`tests/pq.rs`), and the ClientHello checks in both `outbound.rs` files.

What this does and does not change:

- **Only the key agreement.** Who the other end is is proved as before: by the host's iroh node key
  (Ed25519) on the p2p transport, by a WebPKI certificate over `https`/`wss`. Message encryption is
  libsignal's and unchanged.
- **Additive.** Older apps and servers, which offer only classical groups, still connect on X25519,
  either way round; nothing is refused for being classical.
- **Not covered:** Tor circuit handshakes (arti's own, classical); requests the apps make
  themselves (URLSession, OkHttp) and voice/video media; TLS a reverse proxy in front of a server
  terminates (its own settings decide); the push gateway's connections from Cloudflare to Apple and
  Google; third-party relays and services that do not offer the hybrid group.

## Metadata

All **pairwise** traffic — direct messages, sender-key distributions, space keys, provisioning,
voice keys, device-sibling updates — is sealed-sender encrypted per recipient device and deposited
in that device's **sealed mailbox**. The deposit request carries no credentials (no Authorization
header, and the loopback front injects none); authorization is the recipient's *delivery key*,
which the server hands out only with that device's directory entry (i.e. to accounts allowed to
contact it). The mailbox table has no sender column.

**Channels a member may not read (build 52) are hidden, not withheld.** The channel list now
says per channel whether the asker may read it (`can_read`), and the apps leave those channels
out so they do not open to an error. That is cosmetic: the host still sends every channel's
encrypted metadata (id, encrypted name and topic, type, position) to every member of the server,
as before build 52. Message reads, live events and attachments are what the permission
actually guards.

**The deposit travels on a connection of its own (build 53).** Before build 53 a deposit went
over the same connection as the device's signed-in requests (through p2p: the one member
connection per device and host; over https: possibly the same TLS connection), so a host could
link a deposit to the device by connection, and from there to its account. Now every anonymous
request — sealed-sender deposits, the trust root, the session-less pair request and its claims —
goes another way (`ApiClient::anonymous`, `skwod-core` `p2p.rs` → `SealedPool`):

- **p2p:** over a *throwaway member*: a new iroh endpoint with a new random key and its own
  OS-assigned UDP port, dialed under the session's relay setting (relays off stays off: the
  dial is refused by the relay gate, and nothing is sent another way; with relays allowed the
  throwaway holds a gate lease and closes with everything else when they are turned off). It is
  never used for a signed-in request: only the content type crosses this path, never an
  Authorization, build, device-proof or rotation-key header. Its handshake carries its own key,
  the protocol's fixed ALPN, and a proof of work bound to that key. Requests close together share
  one throwaway (it takes requests for 2 s after the last one began, 8 s after its dial at most;
  a burst is one dial), and each is closed after its window. The session-less pair request and
  its claims (they carry a username, an identity key and a device signature) have throwaways of
  their own and never share one with deposits or the trust root; the throwaway a claim's
  approval came back on takes nothing more. Throwaways are capped per session (3 per kind, one
  dial at a time), so a host that hangs holds only its own session's (6 at most); a loose
  process-wide cap of 16 (dials in flight plus live throwaways) bounds the endpoints, sockets and
  relay connections they cost in all. Everything
  before a request is sent (waiting for a dial, a slot, the dial) is bounded by 15 s, a request
  that was waiting on a dial that failed fails with it instead of dialing again, and an anonymous
  request gets 10 s end to end — one with no answer closes its throwaway at once.
  If no throwaway can be dialed, the request fails — it never falls back to the member connection.
  Build 65: the pair request and its claims (and only they) try **once more, on a new throwaway**
  (a new key, socket and relay connection; another 15 s) when nothing was sent — never after a
  request went out, never over the member connection. The core tells the two apart by type: a
  dial that failed (or a stream that could not be opened) is *not sent*; a request handed to the
  stream with no answer back is *no answer*, and so is anything that fails after the host has
  answered at all (a 428 asking for more work): a host cannot make the device retry a request, and
  solve its stamp again, by asking for the most work and then refusing the second try. The app
  asks a not-sent pair request again at most 10 times. A throwaway is dialed with the session's address plus
  the relay the member connection reaches the host through at that moment (an allow-listed relay
  only; it is the host's address, nothing of this device's). The new device may dial its pairing
  throwaway right after Continue, before the request (`warm_pairing`): nothing is sent on it until
  the request, and it closes after 8 s if none comes.
  Where it goes is decided before its random pause: a front that goes away during the pause
  leaves the request with no way, never a plain HTTP request to the front's URL.
- **A signed-in request between two anonymous ones of one flow ends the window.** In a send, a
  device lookup, prekey bundle or certificate fetched before the deposit makes the deposit dial a
  new throwaway. A deposit answered "gone" (stale delivery key) is re-sent only after the
  recipient's devices are looked up: on a new throwaway, after a random pause of 250–1250 ms.
- **https:** every anonymous request is made by an HTTP client of its own: a new connection
  (nothing pooled with signed-in requests or with earlier anonymous ones), no TLS session to
  resume, no cookies, no user agent.
- A random pause of up to 200 ms before each anonymous request, so it does not follow the
  signed-in request before it (typically the recipient's device list) at a fixed interval.

What the host can still learn — the throwaway removes linkage by **connection and key only**:

- **The source address.** Unless the path is relayed, the host sees the IP address (and NAT
  mapping) a deposit came from, which is usually the same as the depositor's member connection.
  iroh may also offer the host the device's local address candidates for hole punching, the same
  ones the member offers. A host that correlates by address can still link a deposit to the
  device behind it, especially when few members share that address.
- **Timing.** A deposit usually follows the depositor's own signed-in requests (fetching the
  recipient's devices) within a second or two; the pause narrows that, not removes it. The
  "gone" sequence is the clearest case: the host answers "gone" for a device of user U, the
  member then looks up U's devices, and a deposit to U follows 250–1250 ms later. The new node
  id removes the shared endpoint, not this sequence. The re-deposit also carries the same
  envelope bytes as the first one (only the delivery key changes), so the host can tie the two
  deposits together whatever connection they use.
- **Across flows.** The window is ended only when a signed-in request sat between two anonymous
  ones *of one flow* (a send, a pairing). Two sends within 2 s of each other with no lookup in
  the second still share one node id, even if some other signed-in request (a sync, say) went out
  between them. The host learns that the same device sent both, not which one. The rule is
  enforced by a count of the engine's own signed-in requests (`ApiClient::requests_sent`): only
  those end a window. The app's own requests through the loopback front, and the core's other
  clients, are not counted, so they never end one.
- **The batch.** One deposit request carries an envelope for each recipient device, so the host
  sees the recipient set of a send; requests within one window share one node id.
- **Per-source limits.** Over p2p the deposit limit is per node id, and every batch has a new one;
  what bounds a flood there is the host's admission (new connections per source address, proof of
  work beyond that) and the per-recipient limits.

The recipient-side guarantees (no sender column, no sender in the stored ciphertext) are as before.

Sender certificates are libsignal `SenderCertificate`s (6 h — `CERTIFICATE_TTL_MS` in `server/src/keydir.rs`; a removed device can deposit "as" its account for at most that long) issued by the host server. Their
trust root is signed by the server's Ed25519 instance key — the key the invite pins — so the
server cannot swap in another authority later.

**Blocks** work without the server knowing senders: a block makes the server refuse the blocked
party any directory entry or bundle for the blocker (on every path, including the per-server
member-device list), the blocker's device rotates its delivery key, and whatever still arrives
from a blocked user is dropped on the device.

The delivery key is a bearer capability: whoever was handed it can deposit until it changes. A
device therefore replaces it (device-signed; `rotate_delivery_key`) when someone who holds it
should not — a block, a member removed from a server we share, a contact's device removed, and
**when this account leaves or is removed from a server** (found by comparing the server's list of
our servers with the last one, at most every 5 minutes) — at most once per 10 minutes, and in any
case every 7 days. The notification extension never does this; the app does on its next sync.

## Story music (what Apple and the host learn)

A story can carry a song from Apple's catalogue. The song itself, and which part of it plays,
are inside the end-to-end-encrypted story: the server never reads them from the message. What
plays is Apple's ~30 second preview of the song, an audio file on Apple's CDN — and fetching a
file tells whoever serves it who asked.

**Viewers never fetch it from Apple.** If they did, Apple would see the IP address of every
person who opens the story, and when. Instead the viewer's app asks its own Skwod host
(`POST /api/music/preview`, members only), the host fetches the file and hands it back.

Who learns what, honestly:

- **Apple** sees the host's address ask for a preview (once per ten minutes per song — the host
  keeps a short in-memory cache). It does not see viewers.
- **The host** learns that *this signed-in session* asked for *this preview* at *this time*:
  which song, when, which account. It is not told which story or whose — that stays in the
  encrypted message — but a host that also watches message timing can often guess. The server
  writes none of this down: the request is not logged, the URL travels in the request body (so
  it is in no access log, the server's or a reverse proxy's), and the cache is memory only.
  A host running modified software could record it. This is the same trust a host already has
  for attachment downloads: it serves them, so it knows who fetched which blob.
- **"Play story music only when I tap"** (Profile → Privacy; off by default) is for members who
  would rather the host not learn it unasked: with it on, opening a story fetches nothing, and
  the song is requested — still through the host — only when the viewer taps it.

**Song cards in chats and feed posts follow the same rule.** Tapping play on a card fetches
the preview through the host, exactly as a story does, and the card's cover is fetched through
the host too (`POST /api/music/artwork`) instead of loading from Apple when the card scrolls
into view. So the host additionally learns which covers a session's app displayed — in
practice, which song cards were on that person's screen and when — and with tap-to-play on,
nothing about a card (cover or audio) is requested until its play button is tapped; it shows a
placeholder until then.

Playing the **whole track** in-app is the viewer's own opt-in: "Play full songs with my Apple
Music account" (Apple apps, Profile → Privacy, off by default). It uses the viewer's Apple
Music subscription on that device, so Apple sees which songs that person plays — which is what
the setting says. Apple Music access is asked for only when the setting is switched on. With
it off, without access, or without a subscription, a card plays the preview through the host.
Stories are not affected: they always play the part their author chose, through the host. (The Android app's song cards show no cover and play nothing
in-app; they only open Apple Music on a tap.)

The artwork endpoint has its own, equally narrow rules: only
`https://is1…is5-ssl.mzstatic.com/image/thumb/…` (those five exact names; `is1` is the one the
catalogue was seen to return), only `image/jpeg`, `image/png` or `image/webp` (never SVG),
300 kB, 600 requests an hour per account, the same address checks and redirect rule, its own
small cache, nothing logged.

The preview endpoint is not a proxy either. It fetches only `https://audio-ssl.itunes.apple.com/itunes-assets/…`
audio files (exact host, checked on the parsed URL), connects only to public addresses it
resolved itself, follows at most two redirects and only to that same host, relays only audio
content types, stops at 4 MB and 15 seconds, and allows an account 120 requests an hour.

What still goes straight to Apple, from the device of the person doing it:

- **Picking a song.** Searching (MusicKit on Apple devices when authorised, otherwise Apple's
  public iTunes Search API; always the latter on Android), the artwork in the search results,
  and hearing the part while choosing it is the *poster* using Apple Music — except that the
  audio they hear while choosing also comes through the host. The poster chose to use Apple
  Music; viewers did not. Search is not sent through the host: it would hand the host every
  keystroke of what a member looks for, which is worse than Apple seeing a search.
- **"Open in Apple Music"** opens Apple's app or site, on a tap.

## Link previews (what a site, and which services, learn)

A link preview (the card under a message with a link: who posted it, title, the post's text, a
small picture, and whether it is a video) is made on the **sender's** device (per-device setting "Link previews", on by default; its
description says that the site, or its preview service, sees the device's IP address). Since 0.55
(owner's call) it is made automatically: when the sender types or pastes a link into a new
message, the first link is fetched once it looks finished (something typed after it, or it
arrived in one paste) and a short pause in typing passes (about 700 ms), and the card's × removes
it (that link is then not fetched again for the draft). A link with a query string (`?…`, which
can carry a one-time sign-in or reset token) is fetched automatically only when a big site's
provider rebuilds the requests from the post's id, so the query is never sent; any other link with
a query is fetched without a tap only (since build 79) when the query cannot be such a token:
nothing is left of it once the parts that only track a share are removed (`utm_…`, `fbclid`, `si`
and the like, which are never sent), or every name left is one known to pick a page with a
number (`id`, `page`…), to say how to show it with a word (`lang`, `sort`…), or to be a search
whose words don't look like a code, on an address that doesn't speak of signing
in, confirming, unsubscribing or the like (`LinkPreviewRules.queryIsPlain`). Any other is fetched
only when the sender taps "Add preview". The rule can't know every site: a site that puts a
one-time code in a query named like a page number would have it used by the preview. A
draft the app loads (kept from before, given back after a failed send) is never fetched for until
the sender edits it; an edit of a sent message fetches nothing; nothing is fetched with the
setting off or while a proxy is configured. Sending never waits for a fetch. The card travels
**inside the end-to-end encrypted message**: recipients never fetch the page, the picture or
anything else, and the host never sees the link or the card.

**How the sender's device fetches** (Apple `LinkPreviewFetcher`, Android `LinkPreviewFetcher`):

- https only, the default port, no credentials in the address. The name is resolved once and
  **every** address it gives must be public: not private, loopback, link-local, CGNAT, multicast,
  documentation or benchmarking ranges; for IPv6 global unicast only, with Teredo (2001::/32),
  6to4 (2002::/16) and documentation refused, and a mapped or NAT64 (64:ff9b::/96) address judged
  as the IPv4 address it carries. The connection goes to that vetted address (no second lookup),
  its remote endpoint is checked again before a byte is sent, and every redirect hop (at most 3,
  https only) is vetted the same way.
- One plain request: a fixed generic user agent (`Mozilla/5.0 (compatible; LinkPreview)`, nothing
  about the app, device or user), `Accept`, identity encoding. No cookies, no cache, no
  `Accept-Language`, no TLS session resumption or tickets (nothing links one preview to another).
- Never through or around a proxy: with any proxy configured, Apple fetches nothing; Android
  fetches nothing and its client uses no proxy.
- Limits: 12 seconds for the whole preview (every request, picture included); a page is read to the
  end of its head, at most 512 KB (cut), all of it parsed; at most 128 KB of a provider's JSON
  answer and 5 MB of picture (refused past that). A link that is itself a picture shows that
  picture under its file name. The
  picture must be JPEG, PNG, WebP or GIF (Apple also HEIC) by its own header, within a pixel cap,
  and is redrawn on the device as a small JPEG with no metadata before it goes into the message.

**What the card carries (rich previews).** The sender's device keeps the post's author line, its full
text (line breaks kept, at most 4000 characters) and a video flag, read from the same answers listed
below (no endpoint was added for them). They ride as new optional keys in the same trailer; older
apps ignore them and show the title and one line of text as before. Recipients treat all of it as
plain text from the sender: control, format and bidi-override characters are removed, nothing in it
is a link, and the card's origin line is still the address's real host. The trailer stays within the
bound every app since 0.54 accepts: the full text is shortened, and the picture made smaller, to fit.
A Reddit text post's own text is read from the embed page already asked for its picture.

**A preview still loading at Send (0.55.2).** Sending never waits. If the preview for the draft's
link would have been made automatically (the rules above: typed or pasted, no query unless a
provider rebuilds it, setting on), the fetch goes on after the send and, when it gives a card, the
sender's device edits its own sent message to carry it (marked `"l":1`). The mark alone proves
nothing, as any sender can set it: a reader hides "edited" only when it can check the edit itself,
against the text it saw before the edit for the same skwod, conversation, author and message id (never the id alone; kept in memory only): that text had no preview, the edited
text without its preview is byte for byte the same, and the preview's address is a link in it. A
message first seen already edited (or after a restart), a changed text, a replaced preview or a
second late update shows "edited". Older apps show "edited" for every late preview.
Nothing else is fetched or contacted than before; the edit is an ordinary end-to-end encrypted edit
of the sender's own message, made only while the message still exists and still shows that link.

**Which hosts are contacted.** For most links, only the link's own site (its page, then the
picture the page names). The site sees the sender's IP address and the link, exactly as if the
sender had opened it, plus the generic user agent.

Some big sites don't describe their posts to a plain request (measured: YouTube's page is built by
script, Reddit answers with a script challenge, TikTok's page has no tags). For links to these
sites, and only these, the device asks a fixed list of endpoints instead, each address rebuilt from
the post's id, so a share link's own tracking query (`?si=`, `?igsh=`, `?s=…&t=…`, `?_t=`) is never
sent. The list is in code (`LinkPreviewProviders.endpointHosts` / `ENDPOINT_HOSTS`) and nothing else
is ever asked on a provider's behalf; a provider's redirect may lead only to another listed host.

| Link | Asked, in order (stops once it has text and a picture) | Who sees the sender's IP and the post |
|---|---|---|
| X (`x.com`, `twitter.com`) status | `x.com/<user>/status/<id>` (the page; a post it gives only the author's profile picture for has no picture of its own: its text is the card, and nothing more is asked); only if it gives no text or no answer about the picture: `api.fxtwitter.com/<user>/status/<id>`; then `publish.x.com/oembed` (text only) | X; **fxtwitter, a third party** (a public, open-source service run independently of X), only when X's page gave nothing usable |
| YouTube (`youtube.com`, `youtu.be`, shorts) | `www.youtube.com/oembed?url=https://www.youtube.com/watch?v=<id>` | YouTube (Google) |
| Reddit post (`reddit.com/r/<sub>/comments/…`; a `redd.it` or `/comments/<id>` link without its subreddit gets no preview, as neither endpoint answers for it) | `www.reddit.com/oembed` (title, author), `embed.reddit.com/…/comments/<id>/` (the picture) | Reddit |
| Reddit share link (`reddit.com/r/…/s/…`) | one request to it; only its redirect (a post on Reddit) is used, then as above | Reddit |
| TikTok video (`tiktok.com/@…/video/<id>`) | `www.tiktok.com/@<user>/video/<id>` (title and cover from the page's own data) | TikTok |
| TikTok short link (`vm.tiktok.com`, `vt.tiktok.com`, `tiktok.com/t/…`) | one request to it; only its redirect (a TikTok video) is used, then as above | TikTok |
| Instagram post or reel | `www.instagram.com/p/<code>/` (its `og:` tags) | Instagram (Meta) |

For these links the picture (from a provider's answer, or from X's or Instagram's own page) is used only on that provider's own image hosts, and so is every redirect it gives (audit L36)
(`pbs.twimg.com`; `i.ytimg.com`; `i.redd.it`, `preview.redd.it`, `external-preview.redd.it`;
`*.tiktokcdn.com`, `*.tiktokcdn-us.com`; `*.cdninstagram.com`, `*.fbcdn.net`), which then see the
sender's IP too, as they would when the post is opened. A big site's own page title (on a login
wall or bot check, just the site's name) is never used as a card.

**The user agent.** It is generic and is not any company's crawler: the app does not impersonate
another service to get a site's preview tags, and does not imitate a browser's fingerprint. Where
a site serves nothing useful to it, the provider endpoints above are used instead.

**What the in-app explanation says.** The one-time explanation reads "that site (or, for some big sites, its preview service) sees your IP address", which covers the provider endpoints in the table, fxtwitter included.

**Turning it off.** "Link previews" off: no chip, this device never fetches anything for a preview,
and sends none. Received previews still show (they were made by the sender). Someone who doesn't
want a site, or fxtwitter for an X link, to see their address should leave it off or not tap "Add
preview".

## Multiple devices

Each device has its own libsignal identity. A device is added to an account only by **linking**:
the new device shows an 80-bit one-time code; the user types it into a device already on the
account; that device signs the new device's identity key. The code keys an HMAC in each direction,
so neither side can be handed a device of the server's choosing. The server refuses to register an
unlinked extra device — and clients do not rely on that: each keeps a **verified sibling set**
derived from link-signature chains, sends sync copies and keys only to verified siblings, and
grants "my own device" privileges (synced messages, space keys, provisioning) only to them, and
only over a session whose identity key is the vouched one. A stolen session token cannot enrol a
device. "This account has had a device" is a durable server record, not the current device count,
so emptying the device list does not reopen first-device registration. Removing a device needs a
signature from a device on the account. Lost every device: restore the key backup (same identity,
new prekeys), or **reset** the account's devices (new identity; contacts see a new device and
safety number) — which waits 7 days, during which any device still on the account cancels it
automatically and warns its user. A registration-lock PIN waives that wait, but only a PIN that has
itself been in place for 7 days; setting or changing the PIN needs a device signature (and the
current PIN, if any).

**Rule: a session token alone never changes account security.** Every such mutation needs a
signature from a device on the account, an identity-key proof, or the hold: device linking
(link signature), device deletion, PIN set/change/disable, key-backup write/delete, delivery-key
rotation, **deleting the account** — one's own, or anyone's as the owner (device signature); prekey upload/rotation/rekey (signed by the stored identity key);
reset (seasoned PIN or the cancellable hold, claimed atomically). Device signatures cover the
request's contents (the new PIN, the backup blob/salt/KDF cost, the new delivery key), travel in a
header rather than the URL, expire after 10 minutes and are accepted once — so observing one does
not let a token holder replay it or swap the payload. Reading the encrypted backup
blob still needs only the token — that is what makes recovery on a new device possible — which is
why its passphrase must withstand offline guessing.

### Adding a device by QR (build 48)

The same linking, with the code going the other way, and **no password on the new device**.
A device already on the account shows a QR (Profile → Devices → Add a device):
`skwod-pair:1:<node id>.<relay region|->.<username>.<user id>.<code>.<expires>.<commitment>`
(`core/skwod-core/src/pairing.rs`, strictly versioned and parsed). The server side is
`server/src/pairing.rs`; its tests are `server/src/pairing_tests.rs`, and
`core/skwod-core/tests/linked_devices_live.rs` runs the whole exchange against a real server.

- **Off unless the host turns it on.** The routes answer 404 unless the operator sets
  `SKWOD_QR_PAIRING=1`; `GET /api/instance/p2p` reports it as `qr_pairing`, and the apps offer
  "Add a device" / "Scan from your other device" only when it is on.
- **The QR is not a credential, and never a reason to type a password.** Anyone can print one,
  so it might name a host and an account the person never chose. The new device therefore asks
  for nothing secret. Before it dials anything it asks **"Add this Mac (or iPhone) to @<username> on <skwod>?"**, naming
  the skwod only by a workspace this device already has, otherwise by the host's short key (never
  by a name from the QR or the host), and saying that a code from someone else would add this
  device to *their* account. Only on Continue does it dial the node id (the transport proves the
  host holds that key) and open its encrypted store. Cancel, denial or expiry delete the store
  and key it created.
- **What a forged QR can still do (the residual).** Someone who hands the person a QR of their
  own (their host, their account, their offer) can approve the resulting request on their own
  device. The new device then joins **the attacker's account**: it holds nothing of the person's
  (no keys, contacts or messages of the person's account ever reach it), but whatever the person
  goes on to type there is the attacker's to read. The two questions are the defence: "Join … as
  …?" before dialling, and **"Approved on your other device · <host short key>"** before entering,
  so a host or account the person does not recognise can be cancelled (Cancel there deletes the
  local store; the device row the attacker's server created is left with nothing behind it).
- **Only offers the existing device registered can be asked for.** Before showing the QR the
  existing device registers the offer with a device-signed `POST /api/e2ee/pair-offers` (offer id
  = a hash of the QR's code, the username, an expiry the server stores as at most 5 minutes; a
  minute of clock skew is cut back, not refused). The new device's session-less
  `POST /api/e2ee/pair-requests` (offer id, username, identity key, an HMAC under the code, the
  hash of a poll secret only it knows) is stored only for a registered, unexpired, unconsumed
  offer for that username. Anything else gets an identical 200 with a decoy request id that never
  completes, and nothing is stored: no oracle for usernames or offers, and nobody without the QR
  can fill an account's requests or block its pairing.
- **Its own table.** Pair requests live in `device_pair_requests` (migrations 0019, 0020), not in
  `device_link_requests`: nothing in the typed-code `/link-requests` flow can list, approve or
  replace one.
- **Commit, then reveal.** The QR carries a 128-bit commitment (`skwod_crypto::link::pair_commitment`)
  to a 32-byte nonce that stays inside the existing device's core. When that device first reads a
  request whose proof verifies, it **pins** the requester's identity key and only then releases
  the nonce for exactly that key (`POST …/:id/reveal`, once; a different nonce or key is refused,
  and a different key showing up later burns the offer on the device). The claim hands the nonce
  to the request's own (key- and secret-proving) device, which checks it against the QR's
  commitment and stops if it does not match.
- **Five emoji, picked among decoys.** Both devices compute five emoji (30 bits) as an HMAC under
  the code over the account, the requester's key and the nonce
  (`skwod_crypto::link::pair_confirm_indices`). Because the key is fixed before the nonce exists for
  anyone but the existing device, someone holding the code (a photographed QR) **and** the server
  can no longer grind a key until its emoji match: each attempt is a single 2^-30 guess, and the
  offer allows one. The existing device does not show the real set to approve with a tap: it shows
  **four sets** (one real, three random decoys that each differ from it in at least two places,
  shuffled, stable for the offer) and the person picks the one the new device shows, or "None of
  these". A wrong pick denies the request and burns the offer. A right pick waits about two
  seconds, checks once more that the request is uncontested and still that key, and approves only
  that identity key (its link signature over the key is verified by the server, which also refuses
  an approval before the reveal). Residual: if someone who photographed the QR is the only one to
  ask (the person has not scanned it yet), the person has no new device to read from and should
  choose "None of these"; a blind pick would still be right 1 time in 4.
- **Two devices presenting one code: nobody is approved.** A second request for the same offer
  never replaces the first; it silently marks the offer contested (and consumed), and a contested
  offer is never revealed, approved or claimed. The existing device then says "Someone else also
  scanned this code…".
- **The session goes only to the approved key, and is never left loose.** After approval the new
  device claims ONE session (`POST /api/e2ee/pair-requests/:id/claim`), signing with the approved
  identity key over the request, the offer and the poll secret; the poll secret alone gets nothing.
  The session is created first and the row is claimed and records it in one conditional UPDATE; a
  claim that loses deletes its session. Registering the device takes the row in its own
  transaction with one conditional UPDATE (uncontested, claimed, not yet registered, by that very
  session, offer unexpired) and refuses otherwise; binding fails if the session is gone. A session
  claimed but not yet registered is **revoked** when the request is contested or expires. The link
  bundle stays sealed to the new device's identity key and authenticated under the code, exactly
  as for a typed code.
- **Consumed, expiring, single use.** The server consumes the offer on approve, deny, contest and
  register; register marks the request instead of deleting it, so a later request for the same
  offer opens nothing. Every step (read by offer, reveal, approve, claim, register) checks the
  offer's own expiry. Contested, denied and expired are told only to the request's own
  key-proving device. The new device refuses an expired offer (or one claiming a longer life), and
  the existing device refuses to look up or approve with it after the expiry or after one use.
  Pairing raises no "a device wants to join" alert.
- **Rate limits.** The session-less create is gated like signup and login: over p2p it needs a
  proof-of-work stamp (the app's local proxy attaches it), then per-caller and per-population
  limits. The claim is polled every couple of seconds, so it asks no work: a per-caller window,
  then the cheap check (the 256-bit poll secret matches) before anything else, then a ceiling of
  60 signature checks a minute **per request** — only the request's holder can reach it, so a
  flood of wrong guesses never blocks the real device. Deny needs a session bound to a current
  device and is limited per account; offer registration, reveal and reads are limited per account.
- **Platforms.** iOS and Android scan with the camera. The Mac scans with its own camera (0.56.1:
  AVCaptureSession + Vision, started only by an explicit tap, frames never kept, stopped on every
  exit) or reads one from an image; a pasted code takes the same path. Both devices show the code's
  last four characters, taken from the decoded offer, so the person can match them.
- **It always gets through, and never twice (build 65).** On a real Mac the first pair request
  once failed with "could not be reached anonymously": either its throwaway was not dialed within
  15 s or the request went out and no answer came (0.56.1 could not tell which; not reproduced —
  measured cold throwaway dials take 0.15–1.3 s. From the code: iroh gives up a handshake that
  hears nothing after about 10 s, which leaves one short try in 15 s). Now the request tries a
  second throwaway inside the core, and the app asks again — by the error's type (`NotSent`),
  never by its words, so a host's message cannot make it repeat or stop — with a gentle backoff
  while the code lasts. A request that may have gone out (`NoAnswer`) is not repeated by the app.
  If it ever is, it is the same request: the new device keeps its identity key and poll secret
  for that code, and the host answers the same device's repeat with the same request id instead
  of marking the offer contested. The device that shows the code asks before Cancel throws a
  waiting code away, and closes by itself once the new device is approved.
- **What the new device remembers (0.56.1).** A code it has answered is kept for a day only as a
  one-way hash in its preferences, so a stale or already-used code is refused with a plain message
  instead of being sent again. On the Mac, the sign-in screen may offer a code copied after the
  screen appeared: the clipboard's change count is checked, and its text is read unasked only when
  the person has set the system's paste permission for Skwod to Always Allow; it is never logged.

### Sibling sync (build 49)

A newly linked device starts with the account's keys and nothing else: no contact book, no
verifications, no avatars, no history (the link bundle carries siblings, the account key, space
keys and owner pins; sender keys start at the link). Build 49 adds a sealed channel between the
account's OWN verified devices (`Content::SiblingState` / `SiblingStateRequest`, `engine/b49.rs`)
that carries the contact book, the core's verifications and the avatar cache.

- **Who can send.** Accepted only when the sealed-sender identity of the session equals the
  sibling key this device verified through the link chain, and the device is not tombstoned.
  Anything else is dropped silently. Older builds cannot decode the appended variants and drop them.
- **Where state came from.** Every pending verification and inbox entry keeps the vouching
  sibling's device id AND identity; it is purged, and re-checked before use
  (`apply_pending_verified`, `take_sibling_payloads`), when that sibling is removed, re-keyed or
  tombstoned.
- **Verifications.** Merged only for exactly the device set this device holds; never downgrade or
  replace a verification made here; never override a hold (an unvouched device). A contact the
  user un-verified here is never re-verified by a sibling; after accepting a changed device set,
  only a verification dated later counts (`cleared`, set by `set_verified(false)` and
  `accept_identity_change`; `SiblingState` carries each verification's time).
- **Different keys are a hold, not a silent drop.** If a sibling verified set S and this device
  holds (or later pins) other keys, the contact is marked verified-for-S: an `identity_changed`
  notice (was_verified) and nothing is sent until the user verifies again here.
- **Fail closed on the snapshot.** The identity snapshot goes first, split over as many envelopes
  as it needs (never truncated). An app payload entry is applied only for users in that sibling's
  snapshot whose set agrees with this device's (or whom this device has not pinned): the core
  hands the app `vouched_users`; everyone else is skipped.
- **Names and avatars (apps).** A name the user set here wins; a synced name is at most KNOWN —
  and only UNVERIFIED when it collides with someone the user knows or has unusual characters.
  Avatars: decodable, ≤ 96 KiB each, ≤ 120 KiB per payload, newer than held, clear tombstones
  honoured. Blocks are never synced. A skwod's or server's picture also goes over when it is set
  or learned (Apple, 0.57), because a sibling may hold no pinned owner for that skwod and then
  rightly drops the channel message: someone else's only after its pointer was checked against
  the owner pinned on the sending device. The picture of each other server this device is signed
  in to is kept in the open server's own encrypted cache, for its tile; no host is told.
- **Limits.** 120 KiB per payload, 64 payloads held, 24 shares per 10 minutes, a request answered
  at most once per 10 minutes per device; the normal sealed mailbox carries it, so the host sees
  what it sees for any sealed message.
- **Server names (v2).** A rename is sealed with AAD `skwod/server-name-v2|<server_id>` over
  {version, name, by}; readers refuse an older version, a version more than 10 minutes in the
  future (which could otherwise lock the name), and the legacy form once a v2 name was seen.
  **Residual:** `by` is not yet checked against the owner or a MANAGE_SERVER member (the core
  does not know admins); a member who holds the space key and MANAGE_SERVER-less access cannot
  rename through the host (it checks MANAGE_SERVER), but a host colluding with any member could
  serve a member-sealed name. Binding renames to a device signature of an authorised member is
  the follow-up.
- **Device names are bound to their device (next version, audit L3).** A device name is sealed
  under the account key with AAD `skwod/device-name-v2|<identity key>`: the identity key of the
  device it names. A name counts as verified only when it opens bound to the key THIS device
  holds for that device (itself, a verified sibling, a restored sibling not confirmed yet) —
  never a key the host lists. So the host can no longer show one device's name on another ("remove
  the stolen laptop" removes the device that is named so). Everything else is shown marked "Name
  not verified": a name in the old form (constant AAD, 0.54), or a name on a row this device
  holds no key for (bound only to the key the host lists, which proves nothing). A row listed
  under a key held here for ANOTHER device shows no name at all. Once a device has put up a bound
  name, a name in the old form is never shown for it again (remembered in the state and the
  backup), and old-form names are shown at all only for 90 days from the first time this build
  lists the devices; after that they read as unnamed. Each device seals its own name again the
  first time it sees it in the old form. **Limits:** the host can still serve a device's own older
  bound name (no version), and a sibling still on 0.54 cannot read the new form and shows such a
  device as unnamed until it updates.
- **Channel, role and space names are not bound to their object (audit L4, residual).** They
  share one AAD under the space key, so a host can swap names between objects of one space. The
  object's id is assigned by the server when it is created, after the name is sealed; binding
  needs a create-then-seal step that both apps and older builds understand, and is the
  follow-up (renamed server names are already bound: v2 above). **0.58:** channels created or
  renamed by a 0.58 core get a bound name (see "Channel rename, channel delete and pins
  (0.58)"); channels never renamed since, and role names, are still swappable.
- **History is not transferred (yet).** See `docs/HISTORY-TRANSFER.md` for the design.
- **Tracked residuals for build 51** (with history transfer):
  - **M2 — legacy server names are not bound.** A name in the creation-time (legacy) form is
    accepted while no v2 name has been seen for that server; a host could swap legacy names
    between servers that share a key until the first rename. Binding the creation name (v2 at
    creation, once every client reads v2) closes it.
  - **L5** — deferred with the history transfer, as reviewed.
- **Payload formats** are fixed and shared by both apps (see `b49.rs`): `contacts.v1` is a JSON
  object user id → {name, level, known?}; `avatars.v1` a JSON array of {key, img?, ts}.
- **Server names** also refuse Unicode format characters (Cf: zero-width, direction marks, tags)
  and blank-looking fillers, in the core and in both apps' validators alike.

### Read markers between our own devices (next version)

A conversation read on one device stops showing as new on the account's others. The markers
are `reads.v1` (`b49.rs`): a JSON object of conversation id → {message id, time}, at most 500
entries — ids only, never text, never people.

- **Not through the sealed mailbox.** A sealed envelope wakes every recipient device (the host
  wakes for every envelope alike, and senders are not listened to on that), so markers sent that
  way would put "New activity" / "New message" on the user's phone each time. Instead each
  device keeps ONE slot on the host (`user_devices.reads_ciphertext`, `PUT
  /api/e2ee/devices/:id/reads`, `GET /api/e2ee/sibling-reads`): written by that device over its
  own signed-in session (last writer wins), read by the account's devices on their normal sync
  (at most once a minute; never by the notification extension). Nothing is published and nothing
  wakes: no event, no push, nothing shown.
- **Sealed to our own devices, signed by the device that wrote it.** The slot is AEAD-sealed
  under the account key — the key that already seals device names, which only the account's
  verified devices hold — with AAD `skwod/reads-v1|<device id>`, and padded to 2 KiB buckets: the
  host cannot read it. Inside, the content is signed with the writing device's identity key (a
  device operation `reads-slot` over the account, the device id and a counter, covering that
  device's identity-key fingerprint, its generation and the body). A reader takes a slot only if
  the signature verifies under the identity key it holds for that device as a verified sibling
  (not removed, not tombstoned), for the generation the server lists for it now (a re-keyed or
  restored device's old install is refused), and with a counter above the last one it accepted
  from that device (persisted across restarts, bounded to 64 devices).
- **What the host learns.** That this account's device wrote an opaque, bucketed blob at that
  time — the same as any signed-in call (a fetch, a presence ping) already tells it — and nothing
  of what was read. Unlike most calls it is also kept: the time of each device's last write
  (`reads_updated_at`) is stored with the slot, so it is on disk and in the host's snapshots until
  the next write or the device's removal. No sealed-sender path is involved, so nothing on the
  anonymous path is linked to the account. Writes are rare (`ReadsSyncRule`: only when something was read; on the Mac on a
  jittered timer, never at the moment focus changes; on iOS when the app goes inactive; at most
  every 2 minutes), capped at 64 KiB and rate-limited (40 writes per device
  per hour; 20 on hosts before this change, where a long stretch of reading catches up later); the core has its own budget of 6 per 10 minutes. The user can turn it off (Privacy →
  "Sync what I've read").
- **What it can do.** Only a current sibling's own key can produce a slot that is taken, and an
  older slot cannot be served again, so a removed device that kept the account key — even with
  the host's help — cannot write one, and the host cannot roll a device's markers back. Within a
  genuine slot a receiver still moves a marker only FORWARD and ignores one dated more than 10
  minutes ahead. The host can also withhold a slot or serve the last one again; the latter is
  refused, the former only delays read sync. A device's generation only ever goes UP on a
  reader (audit L2, next version): a host that lists a lower one again cannot make the install
  a restore replaced count as current.
- **A removed device loses the account key.** When a device leaves the account (removed here,
  removed by a sibling, or no longer listed), every remaining device replaces the account key
  with a fresh random one at the next *epoch* and sends it, sealed, to the remaining verified
  siblings only (`AccountKeyEpoch`, and inside `SiblingSync`, below); each puts its device name
  up again under it, and writes its next read slot under it. Between two keys the higher epoch wins, at the same epoch the
  smaller key, so concurrent rotations converge. A key is taken only from a current verified
  sibling, never one more than 2^20 epochs ahead. The last two keys are kept for *opening*
  names and slots written before a sibling caught up, for 7 days after they were replaced;
  nothing is ever sealed with them, and after that nothing sealed under them is opened.
  **Limits:** what was written before the removal stays readable to that device (and the
  host); so does what a sibling writes in the window before it gets the new key. Within the
  7 days the removed device (with the host) can also plant a device name under an old key
  (slots are signed, so it cannot plant one).
  **A sibling still on 0.54** cannot read `AccountKeyEpoch`. It takes the new key only if it
  happens to be smaller (about half the time at the first rotation, less after each one it
  takes); otherwise it shows the updated devices as unnamed at once, and it keeps sealing its device name under
  the old key until it updates, so the removed device (with the host) can go on reading that
  one device's name. After 7 days the updated devices stop showing that name (it reads as
  unnamed) rather than show what the removed device can read. 0.54 writes no read slots, and
  chats never use this key, so nothing else is exposed. An install a restore replaced (same
  device, new install) is not treated as a removal and keeps the key.
- **Compatibility.** A host before this version has no slot and answers 404: read sync is simply
  off there, quietly. A 0.54 client never reads or writes the slot and is unaffected.
- **Story seen-state and the feed's "new posts" are NOT synced:** they stay in each device's
  encrypted cache (`FeedUnread`), per skwod and account.

### Message history for a new device (0.57)

When the user approves a new device with "Also send my message history" on (the default: the
last 90 days, at most 200 MB; 30 days or everything as choices), the approving device sends it
the history it holds, sealed so that only the new device can open it (`HISTORY-TRANSFER.md`,
"As built"; `engine/history.rs`, `skwod_sync::history`, `skwod-core/src/history.rs`).

- **Sealed end to end.** The approving device writes the rows it may hand over into an archive,
  seals it in chunks under a fresh random 32-byte key (ChaCha20-Poly1305, AAD
  `skwod/history-v1|<transfer id>|<chunk index>|<last>|<sha256 of the manifest>`), and uploads
  the chunks as ordinary blobs. The key, the manifest and every chunk's SHA-256 travel only in a
  sealed `HistoryOffer` over the libsignal session between the two devices. No new cryptography:
  the AEAD is the one that seals names and backups.
- **Bound to the pairing.** Every sealed history message is accepted only from one of our own
  verified devices, under the identity the link chain verified, and not removed. An offer is
  accepted only for a request the new device made itself (a newly linked device asks
  automatically; Settings asks one device), from the device it asked, once per transfer, at the
  current account-key epoch or later, with a manifest naming that transfer, that request, the
  sender and this device. The automatic request is answered only by the device whose user
  switched it on when approving, within 30 minutes, and only for the device that approval was
  for (by its identity key); a request from Settings is always put to that device's user. At most three
  transfers a day per sibling, one at a time.
- **What the host learns.** The number of chunks and each one's padded size (padded to 1 MiB, or
  64 KiB under a small per-file limit), that this account uploaded them then, and that the same
  account, from the new device's session, downloaded and deleted them. It already knows a device
  was added. The request, offer and status are sealed messages like any other between the
  account's devices (each wakes the recipient like any message: the automatic request is sent at
  most three times). It does not learn which conversations, how many messages, or anything they
  say. The chunks carry no download token: only this account can fetch them, and the host
  removes any it is not asked to delete within 24 hours (unfinished or unreferenced uploads).
- **What the host can do.** Withhold, delay or delete chunks (the import stops and says so;
  "Try again" on the approving device). It cannot swap, reorder, drop, add, truncate or replay
  chunks unnoticed (each is pinned by the sealed digest list and its AAD; the last chunk names the
  row count), nor make a device accept an offer it did not ask for.
- **A transfer cannot widen what the new device sees.** Both sides leave out channels the
  account cannot read now (asked of the host afresh), channels removed by an owner statement and
  "Removed channel" copies, rows from people this device blocked, undecryptable placeholders,
  game state, held messages and system rows. Deleted messages travel as tombstones.
- **A transferred row proves nothing.** It is the approving device's statement of what it
  decrypted, filed with `transferred_from` and shown as history: it never pins a key, approves a
  member, confirms a channel's placement, or replaces a row the device received itself. The same
  author's message received later replaces it (keeping a transferred deletion); nobody else's
  message can take its place by reusing its id. It raises no notification. Rows are checked for shape (ids,
  sizes, `MAX_TEXT`, times not in the future) and capped (200 MB sent, 20 MB per conversation,
  256 MiB / 1024 chunks / 2 million rows accepted).
- **Limits.** A device the user wrongly approved (the forged-QR residual above) gets the history
  too: the switch is on the same screen as the approval, so the same decision covers it. A
  compromised approving device holds the history anyway. While the archive is on the host, a
  later compromise of the new device's sealed session (not of its stored state) would expose it;
  it is deleted after the import and swept after 24 hours otherwise.
- **Retention.** A channel row past the skwod's retention period (by when it was sent, or when the
  sending device first had it) is neither sent nor taken, and an imported row keeps the sending
  device's first-seen time, so it expires when the original does, not a period later.

## Key backup (opt-in)

Signal protects PIN recovery with an enclave that rate-limits guesses. A self-hosted server has no
such thing and its operator is in the threat model, so anything stored there can be attacked
**offline**. Therefore: backup is off by default; it requires a generated 160-bit recovery key or a
passphrase of ≥ 14 characters that is not a PIN; the passphrase is stretched with Argon2id and the
parameters travel with the backup (weak or absurd parameters returned by a server are refused:
below 19 MiB / 2 passes, above 256 MiB / 6 passes). The backup holds the identity key, pinned peer
identities, verified siblings and space keys — never sessions, sender keys or prekeys.

**A passphrase is the weak option, and the host can attack it offline.** The host holds the salt,
the parameters, the wrapped key and a verifier, so every guess costs it one Argon2id run and
nothing else. Since build 45 a passphrase must also pass a guessability estimate
(`backup::passphrase_guess_bits`, at least 2^50 guesses): common password stems, keyboard and
alphabet runs, repeats and years are priced as the few choices they are, so `password123456` and
`qwertyuiop1234` are refused. It is a pattern check, not a dictionary: an ordinary phrase it does
not recognise passes, and may still be guessable by someone who knows the user. The generated
160-bit recovery key is the option that does not depend on any of this.

**Freshness.** A backup carries a sequence number inside what the recovery key seals. An install
refuses to restore a backup older than one it has itself uploaded or restored. A *fresh* install
has nothing to compare with, so a host can still serve it an older blob that opens under the same
key; what such a rollback would bring back is contained (audit M2):

- **Restored siblings are unconfirmed.** Every device the backup lists as a sibling comes back
  unconfirmed: nothing is sent or synced to it, nothing it vouches for is admitted, nothing it
  sends is read, and it can never confirm itself or another device — so a stolen device a
  stale backup still lists gets nothing, whatever the host lists. A restored device is
  confirmed only by the sibling set of an already-confirmed sibling, or by the user ("Is this
  your device?" on the Devices screen). **With no confirmed sibling at all, every restored
  sibling stays unconfirmed until the user confirms it.** The user is the residual: confirming
  a device that was in fact removed brings it back (unless its removal is on record here).
- Removals win: a confirmed sibling sends its removal record, and a removed device is never
  re-admitted. Backups also carry the contacts' removal records (a section of their own; older
  backups still restore), and a device answers a contact's restore (its session reset) with
  its own account's removals.
- Every restored contact is re-read from the directory under the usual link rules.

The server keeps serving the earlier contents of the same recovery key for the hold period on
purpose (they are what the owner restores from if a current device buries a good state), so
the client cannot rely on it to serve only the newest.

**The approval code** shown for a restore that waits for another device is 80 bits (16
characters) since build 45; at the 32 bits it had, someone able to file a competing request could
grind a look-alike in seconds.

The registration-lock PIN is a separate, purely server-side gate on an account reset (online,
5 tries then a lockout). It protects no key material and is stored as an Argon2id hash.

**Restoring with a young recovery key.** A backup under a recovery key younger than 7 days is
served only to a session that is one of the account's current devices. A new sign-in instead
files a restore request (`POST /key-backup/request`: the device the backup was written by — the
server's record — and the hash of the install's secret). It is the same request as any recovery:
every device is told and shown the same short code, one of them approves or refuses exactly that
request with a device signature, the seasoned registration PIN grants it, and un-cancelled it
completes after 7 days. Only then is the backup served, and only to the install presenting the
secret behind the request; the re-key that follows uses the same grant. A request by itself
opens nothing, and one made without the recovery key gets — even if approved — a ciphertext it
cannot open and a re-key it cannot sign.

**Several restore requests for one device (build 45, audit L1).** A restore request used to be
replaced by the next one filed from another install, which reset its approval: anyone with the
password could keep the owner's restore from ever completing. Now:

- Every install files a request of its own, beside the others — up to three live at once per
  device (pending, approved, or past an uncontested hold and not yet used); a fourth is refused
  until one is cancelled, used or expires. No filing replaces, voids or resets another.
- Every device of the account sees each request with its own code and approves or cancels each
  one on its own; it is told, and woken, on every filing, and told in so many words when more
  than one install is trying ("more than one install is trying to restore your account").
- **The hold grants only an uncontested request.** When a second request is filed for the same
  device, every request still waiting is marked contested. A contested request completes only by
  an explicit approval from a current device, the seasoned PIN or the recovery key — never by
  waiting. So an attacker's request filed beside the owner's never completes by itself.
- Approving one request (or the PIN granting one) ends every other request for that device in
  the same transaction, and while a request is granted and not yet used no new request is filed.
  Filings and approvals are serialized per device (a lock row written first in each
  transaction), so the cap holds under concurrent requests, on SQLite and Postgres alike.
- Limits: three new filings per day per server-issued session (a sign-in costs a rate-limited
  password check), and ten per account per day counting only filings that were made — a refused
  attempt costs nobody anything. The PIN and the recovery key file no request and are outside
  every limit and cap.

*Accepted residual:* someone who has the password can keep a request contested (file one beside
it), which blocks the hold-only path. They cannot take the device over or cancel the owner's
request, and every filing is announced to every device. The owner completes the restore by
approving it on a current device, with the PIN, or with the recovery key; an owner with none of
the three and an attacker who keeps filing has no way back but changing the password (which ends
the attacker's sessions).

## Changing the password from the app (0.57)

Profile → Encryption → Password → Change… (iPhone, iPad, Mac). The app sends the current and the
new password through the core (`change_password`), over its usual connection to that skwod's host,
with a proof signed by this device over the new password (`POST /api/auth/password`). Nothing
about it is new on the host or in the core; this is the first app screen for it.

- **What the host learns:** the old and the new password, in the clear inside TLS (or the p2p
  connection), as at sign-in: the host stores only a salted hash of the new one (a PHC string). It already
  learns the password at every sign-in.
- **What it does:** the host checks the old password and the device proof, stores the new hash
  and ends every OTHER session of the account (their push registrations with them); this session
  carries on. The app says so twice (on the form and in the confirmation): the person's other
  devices on that skwod are signed out and must sign in again. A password is per skwod; another
  skwod's account is untouched.
- **What it does not change:** identity keys, the recovery key, the key backup passphrase, the
  account PIN, the messages. The form says so.
- **Limits:** 8 to 1024 bytes (as the host counts), the new password differs from the current one
  and is typed twice; the host allows 10 tries an hour. Failures are shown in the app's own words
  (wrong current password, too many tries, rejected, sign-in ended, connection), never the host's
  text. Fields are `SecureField`s with the system's password content types.
- **The Mac that hosts the skwod:** it signs its owner in again with a login saved in the
  keychain (`HostManager.ownerLogin`). When the instance owner changes the password from that Mac,
  on that skwod (the local address), the saved login takes the new password; nothing else is
  written.
- **Tests:** `PasswordChangeTests` (form rules, byte counting, the warning's content, every
  failure's sentence and that no host text reaches the screen).

## The ban list and unbanning from the app (0.57)

Skwod settings → Banned (iPhone, iPad, Mac), for people who can open Skwod settings and whom the
host lets read the list. The core calls existing routes (`list_bans` → `GET
/api/servers/:id/bans`, `unban_member` → `DELETE /api/servers/:id/bans/:user`); the host refuses
both without Ban Members. No host or core change.

- **What the host learns:** that this account looked at the list or lifted a ban, as for any
  moderation call. It already holds the list.
- **What is shown, and how far it is trusted:** the list is the host's word. Each name goes
  through the contact book's rules (`ContactTrust`, the kick/ban dialog form, so a name the
  directory has not confirmed says so); the reason is the moderator's text as the host stored it
  (plain text, one line, cut at 300 characters). The screen says that the host can read ban reasons.
- **Unbanning** asks first and says the person needs a new invite to come back; it re-admits
  nobody and tells them nothing. A refusal (403) hides the card; other failures are shown in the
  app's words, never the host's text.
- **Tests:** `BanListTests` (reason shaping, a stable order that does not follow the host's,
  the confirmation and result copy, refusals and failures).

## When a session ends, and when it does not (build 51)

The app drops its stored token only when the HOST refused the CURRENT token, twice, and what was
asked is still what is bound and stored (`session_check`, `SignOutRule`). A refusal of this device's
own front — a credential that was replaced, a front that is suspect or re-keyed — is a local error
(`SignInReplaced`; over the port a 503 with `x-skwod-front`, which is stripped from anything a host
answers): never forwarded without an Authorization, so it can never come back as the host's 401.
The host is told a session is over only by a sign-out, the removal of an entry or the account's end —
not when a skwod moves to another address, its host changes, or relays cannot be confirmed off
(`SessionEnd`); and not while another entry of the device uses the same session.

**Rotation.** `POST /api/auth/rotate` supersedes the old token (5 minutes of grace, no sliding) and
issues a new one. Its answer can be lost. The client therefore makes a random *rotation key*, stores
it before asking, and sends it along; within the grace — never extended — the old token may be
rotated again by whoever presents the same key, as long as the token issued in its place has not been
used — and it is answered **the same token** (build 52): a token issued for a key is derived from the
old token and the key with a secret only the host has (`instance_secrets.rotation_secret`), so a
repeated request — the client asking again, or a duplicate of the first request that arrives late,
after the client stored the answer — changes nothing and costs nobody the session. A sign-out ends the
whole sign-in: the token itself and the tokens it replaced that are still in their grace; and,
when the sign-out is made with the old token within its grace AND presents the rotation key, the
token issued in its place while unused (an answer still outstanding). An expired token, or an old
one without its key, ends nothing but itself: a leaked old token cannot sign the device out. A password change or an
account reset made with the old token keeps, besides the caller, only the token issued in its
place, and only when the request presents that rotation's key and the token is unused: without
the key — a thief who rotated a stolen token — "sign out everywhere else" ends it too. What somebody holding a copy of the *old
token* gains: nothing. Before the owner rotates, a stolen token can be rotated by the thief, as it
always could (the owner then finds the session ended). After, it is refused for rotation, as it always
was: the key was never on the wire before that request and is not derivable from the token. Somebody
who holds the token AND the key has read this device's secure storage. Older hosts ignore the key
(and refuse, as before); older apps send none (and are refused a second rotation, as before).
*Residual:* when the answer is lost and the client never asks again within the grace (the app stays
suspended), the session is lost — the user logs in again with the password — and the token nobody
holds stays valid, unknown to anyone, until its own idle expiry (30 days). It cannot be dropped with
the grace: the host cannot tell it from one that was stored and not yet used.

## Turning relays off (build 51)

A member endpoint that may use public relays exists only under a **lease**
(`core/skwod-net/src/relay_gate.rs`): taken from the process's one relay gate before the endpoint
is bound, and given back only when its close has *finished* (a close that hangs keeps it; a dropped
dial, member or session is closed in the background and keeps it until then). One task per endpoint
owns the lease and the close, and nothing can drop that task, so there is nothing to keep lists of.
Off means: no lease is given any more, every lease is revoked (dials, voice hand-shakes and
registrations in progress stop; endpoints start closing), and success is reported only when not one
lease is left — otherwise the app disconnects every session and says so. The gate starts closed in
every process (the app, the notification extension) until the stored setting has been applied. It
is per process: a notification extension already running when the setting changes finishes under
the setting it started with (seconds). A *host's* own endpoint is the server process's
`--public-fallback`, not under this gate.

**Remembered routes** (`core/skwod-net/src/routes.rs`). With relays off a member first tries where it
last reached the host directly. Such an address comes from the selected, non-relay path of a
connection whose TLS proved the host's key — never from anything the host says; at most four; global
ones only from sessions without relays, for 3 days. Everything but RFC 1918 / unique local addresses
(port 1024 and up) and globally routable ones is refused. A private one is kept with the member's own
address at the time (IPv4 exactly, IPv6 its /64), for 14 days, and tried only while the system's own
address towards it is still that one: not on another network, a tunnel or a mobile network, and not on a
look-alike network with the same subnet unless it also gave this device the same address. What such a
first packet carries: the protocol name `skwod/1` (QUIC Initial keys are public) and the sender's address
and port, not the host's node id (iroh sends no SNI) and not who we are (our certificate goes out only
after the host's key is proved). They are kept in the device-only Keychain / the encrypted store, with the workspace, deleted
on sign-out, removal and erase, and are in no backup, log, link or sync. Turning relays off revokes
first; the routes are read afterwards, from a sample already taken. *Residual:* a host can have its
members send a few packets to addresses it names, as with any iroh host: its NAT-traversal candidates
over a live connection are not filtered (its DHT record is, to globally routable addresses and, from the
next version, to the allow-listed public relays an invite may name: audit 2026-12-03, L24). And a host
that held an address for a while can give it up: whoever has it next may receive a first packet.

## The loopback front and other local processes (build 51)

A p2p skwod is reached through a **front**: a small HTTP proxy inside the app process at
`http://127.0.0.1:<port>/<128-bit secret>` (`skwod-net/src/proxy.rs`), which carries every request
over the iroh connection to the host. Every other program on the same device can reach
127.0.0.1, so the front is designed on the assumption that a local process may probe it, flood
it, or sit on its port the moment the app lets go of it.

**One front per (host, account), for the life of the process.** Its port and base URL do not
change when the connection to the host dies (they change only when the front re-keys, below): the core dials a fresh endpoint and swaps it in
behind the same front (`P2pSession.reconnect`). Streams already open on the old connection finish
or fail there; the front never replays one (a repeated channel send is deduplicated by the host by
its message id). Replacements are paced (at least 10 s apart after one that worked, 5 s doubling
to 60 s after failures); a relay-setting change is not paced, and turning relays **off** closes
every relay-capable connection at once (current and draining) — the front forwards nothing until
a compliant connection exists (fail closed).

**The session token is never sent to the loopback port.** The core keeps the token per front and sets it only
on an explicit sign-in (`P2pSession.sign_in`, `rotate_token`, pairing) — never as a side effect of
building a client. Sign-in hands out an opaque random credential `front-<128 bits>`; the app's
core client, its own HTTP and WebSocket code all present only `Authorization: Bearer front-…`, and
the front replaces exactly that credential with the token on its way to the host. The core's
own API requests (log-in and sign-up with their passwords, pairing, everything JSON) do not use
the loopback port at all: they go to the host in process over the member connection (with the
same proof-of-work stamps). What still crosses loopback: the app's own HTTP and WebSocket
requests (carrying only the credential), blob transfers of the core (credential only), and the
LiveKit SDK's traffic (below). Any other
`Authorization` a client sends is refused; so is an unknown, guessed, older or signed-out credential
(never forwarded without one). **Injection is opt-in**: a request with no `Authorization` gets none — sealed-sender
deposits (the core's anonymous client) stay anonymous. A client of a front never holds the real
token; proofs that hash it resolve it in process. Logout and push unregister go over the member
connection directly, not through the port, and logout clears the token (and the voice bearer)
before it returns. Sign-in, rotate, logout, clear and a re-key are serialized: a re-key never
re-arms a session a sign-out ended.

**What a local process can and cannot do.**

- *Guess or flood.* A connection must name the secret in its first request line within 3 s (1 s
  when the waiting queue is three-quarters full) or it is closed. The request line's shape is
  checked byte by byte as it arrives, and the connection is closed at the first byte that cannot
  belong to a well-formed `METHOD /<path>` line (an oversized line gets 431); the secret itself
  is compared once, whole, without an early exit, when the line is complete
  (`core/skwod-net/src/proxy.rs`, `strip_secret`). At most 64 connections may wait to name the secret; a newcomer always gets in,
  evicting the oldest idle one, else the oldest still-incomplete one. Only connections that named
  the secret count against the 256-connection cap. A refused or evicted connection, an EOF, a
  reset or an unanswered challenge is never a verdict on the port (it is "slow", and retried).
- *Sit on the port.* A port the front holds is never released while the process lives; only the
  OS can take it away (iOS reclaims a suspended app's sockets). When the front moves to another
  port (a re-key it could not prove in place), the old listener is **parked**, not closed: it stays
  bound for the life of the process and answers every connection with the same 404 and a close
  (reading nothing; at most 8 at a time, the rest are dropped), so nothing else can bind it and
  catch what a stale client still sends there. At most 16 are parked; past that a front that would
  have to move stays distrusted and forwards nothing instead. A listener whose port can be bound
  again holds nothing (the OS took it) and is not parked. (A front that is shut down — sign-out,
  leaving the skwod — retires its URL first and then lets the port go.) The in-process liveness
  challenge is recognised, once, by its exact (own address, front address) pair, registered before
  it connects, and never waits in the pre-auth queue: a flood can neither evict nor delay it. It is
  answered by the front itself and never forwarded: nothing naming its path, in any spelling (under
  `/lk`, percent-encoded, other case, extra slashes), reaches the host over p2p. A proof
  that fails — in any check — makes the front SUSPECT at once. A running call may only DELAY the
  re-key of a front that did not answer (it stays suspect and is asked again); a port that answers
  as not ours, or a listener that is gone, is re-keyed at once, call or no call. Back in front,
  every front is suspect until proved except the one carrying a connected call with live audio,
  which is challenged at once. Going to the background the app
  marks the front SUSPECT (`P2pSession.suspend`), and so does a listener failure: the core then
  sends nothing to it — log-in and sign-up included — and the app sends nothing either, until
  `ensure_front` (the first thing it does on becoming active) proves it ours **in process**:
  accept-loop state plus a one-time nonce that must reach this front's own handler (a reply from
  whatever listens on the port proves nothing). Until proved, the front is *unverified* and
  forwards and injects nothing; once a port answered as NOT ours, no later challenge restores
  trust (sticky) — only a re-key does. A front not proved ours **re-keys**: always a new secret
  and a new credential, the old URL retired first; in place on the port it still holds when the
  challenge was merely unanswered (busy, flooded), else listening again on the same port if it can
  be had. Nothing is ever sent to a loopback URL that has a front's shape but is not a live front.
- *What a squatter could receive* if it took a reclaimed port: nothing from the core (suspect), at
  most an app request racing the suspend (an opaque credential — useless elsewhere and dead after
  the re-key — and the old secret, dead too). It cannot obtain the session token or a password.
- *LiveKit.* The LiveKit room JWT (a separate, short-lived, room-scoped credential minted by the
  host) is still handed to the LiveKit SDK, which sends it to the front's `/lk` URL. It is protected
  by the front's port never being released while the process holds it; if the OS reclaims the
  listener during a call and another process takes the port before the re-listen, the SDK's
  reconnect could hand that process the JWT (room-scoped, short-lived) until the call is
  re-joined. Voice media authorization uses the session's own token, read in the core — never one
  handed in by the app — and none after a sign-out. Not substituted in the
  front: the SDK's own token handling is not ours to rewrite, and could not be verified without
  call tests. On `/lk` the front passes one `Authorization: Bearer <jwt>` (how the SDKs send the
  room token) only when it is the request's sole credential and has a JWT's shape (three base64url
  segments, at most 8 KiB); with an `access_token` in the query, or anything else, every
  `Authorization` is dropped. The token source is never asked on `/lk`, and no Skwod credential
  (session token, `front-…`) has that shape, so none reaches LiveKit.

**Retries never double a message.** A channel send that failed mid-swap and is retried by the
outbox carries the same message id; the host answers `duplicate: true` for its own repeat
(`server/src/messages.rs`, `send_message`; tested in `server/src/content_tests.rs`).

**Residuals (not covered by the front).**

- *The macOS host talking to its own local server.* The Mac app that hosts a skwod reaches its own
  server child over plain `http://127.0.0.1:<port>` with the session token in the header (no p2p
  front: it is the same machine). That token does cross loopback, and a local process able to sit on
  that port while the server is down could receive it. The server proves its pinned key before the
  app sends anything (`HostManager.gatedBase`); the token is the owner's own session on their own
  host.
- *The iOS notification extension.* It runs in its own process and makes its own p2p connection
  when it decrypts a push; its front lives only for that short run and follows the same rules, but
  it is a separate front with its own port.

## Voice / video

Each device generates a **random** media key per call and sends it, over sealed libsignal sessions
only, to the devices of the people in the call. When someone it was sent to leaves the call (or
stops being a member), a new key is generated at the next key index and sent only to those who
remain. If keys cannot be set up the client refuses to join (ADR-007).

**Who is in a call is visible to the server's members (build 47).** The host
always knew it: it mints the room tokens and runs (or configured) the SFU. The server now reads
each voice room's participants from LiveKit's room service (loopback for the managed SFU;
nothing is written to the database) and publishes them — user id, microphone muted, camera and
screen share on, join time — as `voice_state` events on the `server:<id>` topic. Each one is
handed only to a member who may see that voice channel (Read Messages and Connect on it),
checked before every delivery; the same rule filters the rosters handed to a socket when it
subscribes and `GET /api/servers/:id/voice-state`. A private voice channel's participants are
therefore never sent to members who cannot see it. A permission change applies from the next
event and the next subscribe: a client that just lost access keeps what it was already shown
until it reconnects. Media, media keys and who is speaking never pass through the server.
The same look also removes from a room anyone who may no longer be in it (no longer a member,
or no longer holding Connect on the channel through an override, a role or a channel change),
within one poll (2 s while a call is going on). Kick and ban did this at once already; until
the next version any other loss of access left the person in the call until they hung up
(audit 2026-12-03, L19). Losing Speak alone does not remove anyone: the token minted before
still lets them publish until it expires (10 minutes).
Identities the SFU lists that are not members of the server are dropped.

**Where a call may connect (build 52).** The call server's address comes from the host, and a
malicious owner could answer with an address on the member's own device or network (another
app's service, the router, a printer). The core checks it before either app sees it
(`skwod-core/src/call_url.rs`), the same way over p2p and https, and never takes anything the
host says (its voice settings included) as an allowance:

- the address is read by a standard (WHATWG) URL parser; anything ambiguous — non-ASCII,
  whitespace, backslashes, percent-encoding or a user name in the host part — is refused;
- the core's own tunnel address (the p2p call path) is accepted as it is;
- anything else must be TLS (`wss` / `https`; next version, audit L9): a cleartext address would
  carry the call token and the signalling past every network on the way. The one exception is the
  Mac's own loopback call server, below;
- an IP address is accepted only when it is global unicast (the transport's own rule; every
  IPv6 form with an IPv4 address inside it, other than `::ffff:a.b.c.d`, is refused). The one
  exception: a Mac signed in to the server it hosts itself, at `127.0.0.1`, reaches that
  server's call server at the same address — only when the Mac app registered that exact base
  as the server it runs and proved (`set_hosted_here`); a base that merely looks like loopback
  (a p2p front, a port-forward to another machine) never qualifies;
- a name is refused when it is single-label or under a local suffix (`.local`, `.localhost`,
  `.lan`, `.home`, `.home.arpa`, `.internal`, `.intranet`, `.corp`, `.private`); any other name
  is looked up, and every answer must be global unicast;
- the apps are handed the normalized address that was checked.

**Residual:** the media engine looks the name up again when it connects, so a name whose answer
changes between the check and the dial (DNS rebinding) is not caught. What gets through is one
WebSocket handshake to that address, carrying a call token the host itself issued. Closing it
fully needs an address filter at dial time inside the media stack. Build 53 looked at the options
(`docs/CALL-DIAL-FILTER.md`): neither SDK can take one on Apple without a large patch, so the
recommended fix is for the core to dial the checked address itself and hand the apps a loopback
tunnel, as it already does for p2p calls. It is not implemented yet. The same note records a
separate, wider residual. The ICE candidates and TURN servers that the call server sends go
straight to WebRTC, unchecked, so a malicious owner can make a member's device send STUN/TURN
requests to addresses it chooses.

### Direct-message calls and screen sharing (0.57)

**Direct-message calls** (a 1:1 or group conversation of up to 10 people) run through the same
call service as voice rooms (room `skwod-dm-<conversation id>`), with the same frame encryption.
Each device's random per-call key travels sealed (`Content::DmVoiceKey`, its own variant, so it is
never taken for a voice room's key) and only to:

- the people this device has the conversation **bound** to (fixed at its first use here, from a
  sealed message or the user's own send; never the host's participant list), so the host cannot
  add a listener by adding a participant;
- who are in the room right now (a leaver rotates the key within the 2 s poll, gap 10);
- on the devices a direct message to them would go to: a contact whose key change is on hold here
  gets nothing, and a 1:1 call with a held contact is refused before joining.

A device accepts a DM call key only from someone the conversation is bound to. The host mints a
token only for a current participant of a 2-to-10-person conversation; in a 1:1 also only without
a block either way and while the two may still reach each other (the rules a direct message
obeys). The reconciler removes anyone in a DM room who no longer qualifies (left the group, a
block, no longer reachable) within one poll, and the p2p tunnel admits a DM room on the same rule.

**What the host learns, new:** **who called whom, when, and for how long**, who joined, and
whether camera or screen sharing was on — from the token requests, the rings (`POST
/api/dms/:id/ring`) and the room's participants as the call service lists them. None of it is
written to the database (memory and LiveKit's room state only), but a malicious host can log it.
Before, it knew that a conversation exists and saw anonymous sealed deposits. Over https the call
service also sees each participant's network address; over p2p it does not. Each participant's
app is told who is in the conversation's call (`dm_voice_state`, on their own `user:` topic only,
never a `server:` topic). The host still never sees media or media keys.

**Rings reach only apps that can show them.** An app opts in on its session (`PUT
/api/auth/capabilities`, `dm_calls`; carried across token rotation). DM ring events, the DM ring
list and the call wake through the push gateway (contentless, as before) go only to sessions that
opted in; older apps get nothing and see the caller's "Missed call" row later. The host learns
which of an account's sessions run an app that can take DM calls (a coarse version signal it could
already infer from the build header).

**Not defended against (DM calls):** a group's member set on a device is fixed when the group
was accepted, as for its messages, so someone who left a group stays among the people that
device keys; a host that keeps them in the room keeps them hearing the call. Leaving a group is a
server-side act the other devices do not authenticate (the same gap as group messages). The
capability is kept per session, not per app build: installing an older build over the same
signed-in session leaves `dm_calls` declared, and that build is then woken for DM rings it cannot
show (the call screen flashes and goes). Tokens for DM rooms carry `canPublishData: false`, so
nobody in a DM room (a participant the host added included) can send LiveKit data messages.

**Screen sharing** is a track in an existing call, encrypted with the sharer's frame key like the
camera; no key change. Room tokens name the publishable sources (`canPublishSources`: microphone,
camera, screen share and its audio) only for a member with Speak; in a DM call everyone may speak.
**What the host learns, new:** that a participant is sharing (the existing `screen` flag) and the
track's bitrate; never the picture. Receiving apps draw a remote screen track only when the call
service lists it as end-to-end encrypted, the same rule as camera video. Residual: that the
patched Apple LiveKit build encrypts the screen-share source on the wire was checked in the SDK's
code path (one frame cryptor per published track, whatever its source), not by capturing packets.

## Key storage

- **Apple:** the SQLCipher key is a `ThisDeviceOnly` Keychain item (not synced, not in backups),
  one per workspace. Its class is decided by `KeyAccess` (unit-tested):
  - **`WhenUnlockedThisDeviceOnly`** (unreadable while the screen is locked) on macOS always,
    and on iOS whenever **app lock is on** or **"Show message text in notifications" is off** —
    i.e. whenever nothing has to decrypt on a locked phone. This is what build 44 did everywhere.
  - **`AfterFirstUnlockThisDeviceOnly`** only on an iPhone with app lock off and previews on.
    **Trade-off (build 45, the one Signal makes, with the same classes):** the key is unreadable
    from boot until the device is first unlocked, and readable after that even while the screen
    is locked — so that a notification arriving on a locked phone can say who wrote and what
    (decrypted on the device by the notification extension). The cost: someone who takes a
    locked, running phone and can extract data from it gets the key, and with it the cache —
    the libsignal identity, sessions and history. A user who does not accept that turns
    previews off or app lock on, and the key goes back to `WhenUnlocked` at that moment.
  - The class is moved in place (`SecItemUpdate`; never delete-and-re-add) at launch and
    whenever one of the two settings changes, in both directions. Nothing is ever `Always`.
  - The cache files are `NSFileProtectionCompleteUntilFirstUserAuthentication` (the container
    default, now stated explicitly); what gates them is the key.
  - The **workspace list** (server addresses and session tokens) is `AfterFirstUnlock`, as in
    every build so far: a call push that starts the app on a locked phone has to ask the skwod
    who is ringing. It cannot be split into a token-less record for the extension — the
    extension needs the session token to sync before it can decrypt anything.
  - **What the notification extension is told about conversations** — their titles and whose
    rows may be announced under each — are Keychain items under the cache key's rule (build 45
    kept them in the app-group preferences, a plain plist), and are deleted while app lock is on
    or previews are off, when nothing reads them. The app-group preferences hold settings,
    message ids and timestamps, and (audit L34) the ids of conversations — as notification
    thread keys and in the per-conversation sound memory — which for a direct message include
    the contact's user id. No names, no text. From build 65 they also hold, per skwod, the
    app icon's unread count (see "The unread count on the app icon", under Push notifications).
  - **One value is readable before first unlock**: until when *every* signed-in skwod is muted
    as a whole (a time in an unprotected file — no skwod, no conversation). Only while it runs
    does a restarted phone nobody has unlocked show the passive line; a single muted skwod or
    conversation never hides another's notification (docs/PUSH.md, "What a wake may make the
    device do").
  - **Mutes** (which conversations, or which whole skwod, the user muted and until when) never
    leave the device. They are Keychain items too: the conversation list follows the cache
    key's rule; the skwod's own mute — a time and nothing else — is `AfterFirstUnlock` on iOS,
    so the extension can make a muted skwod's wakes passive even with app lock on. (Android:
    in the encrypted preferences, next to the session.)
  - **A narrower notification key (assessed, not built).** Ideally the extension would hold a
    key that opens notifications only, and the identity and history would stay `WhenUnlocked`.
    With the cache as it is that is not possible: decrypting a message advances a libsignal
    session (or a sender key), which lives in the same SQLCipher database as everything else,
    under one key — which is also why Signal opens its whole database from its extension.
    Two ways to get there, neither small: (a) split the cache into two databases — ratchet and
    sender-key state under an after-first-unlock key, history and contacts under a
    when-unlocked one — with the extension queueing what it decrypted for the app to file
    later; the identity key still has to be readable (prekey messages), so this protects
    history, not the identity. (b) a protocol change: senders additionally seal a short preview
    to a per-device notification public key; only that private key is after-first-unlock. That
    protects identity and history fully, but adds a ciphertext per recipient device per message
    and gives previews weaker forward secrecy unless the key is rotated; it touches the core,
    the FFI and all three apps. (a) is the realistic next step.

  The key lives in the data-protection keychain on both
  iOS and macOS (see gap 9 for unsigned Mac builds). On iOS the cache and its key sit in an App
  Group / keychain group shared with the notification service extension, and nowhere else.
- **Android:** the SQLCipher key lives in `EncryptedSharedPreferences` under an Android Keystore
  master key (StrongBox when available, else TEE).
- **A cache that does not open is never deleted (next version, audit M2).** Only SQLite's "file
  is not a database" under the stored key counts as a wrong key; then the file (with its side
  files) is moved aside to `<cache>.unreadable`, or `<cache>.unreadable-<n>` when that is taken —
  an earlier set-aside copy is never replaced — and the app tells the user. A cache that is
  busy or locked (the notification extension holds it), an I/O error or a damaged journal fails
  the open instead, and it is tried again later: nothing is set aside. Erasing the device (or a
  skwod) deletes every set-aside copy too, since each still holds a keyed identity, and they are
  kept out of backups like the cache.
- **A saved state that does not parse is never overwritten (next version, audit M3).** A state
  from a newer build, a downgrade or damage is copied, inside the same encrypted cache, to a
  side slot of its own (`engine-state.unreadable`, then `-1`, `-2`…, never replaced) before
  anything else can be stored, and the reset is recorded so the app tells the user that this
  device starts again (link or restore). If the copy cannot be made, the cache is not used.
- **What the apps may keep beside the core.** The apps' own key-value calls share the cache's
  table with the core, but cannot read or replace the core's backup-key configuration or its
  `trust|` pins (next version, audit L10).

## Upgrading from builds ≤ 40

The in-house protocol those builds used cannot be converted. On first launch of an upgraded build:
locally decrypted history and space keys are kept; a fresh libsignal identity is generated; the
device registers again (the first device of an account freely, further ones by linking); the user
is told encryption was upgraded; and the first contact with each previous peer raises a "safety
number changed" notice. Old builds get an explicit "update required" from the server.

## Push notifications

Operators with their own Apple/Google keys can still use the **direct** mode (`APNS_*`, `FCM_*`
env; silent data-only pushes; no shipped app registers for it). A direct token is checked when
it is registered and again before it is used (Apple: hex only — it becomes part of a URL
path), belongs to the session that registered it, and an account holds at most eight. Everyone else's iOS installs — and Android installs with Google Play services — are woken through the **blind push
gateway** (`push-gateway/`, the only thing the app publisher runs; APNs for iPhones, FCM for
Android):

- The app first registers with the **gateway** (proving by a silent push that the APNs or FCM
  token is its own) and gets a *wake credential* for this one skwod; it hands the server only that:
  `{ provider: "gateway", gateway, wake_credential, device_id }` (`POST /api/push/register`).
  The server never sees an APNs, PushKit or FCM token (nor which platform the credential is for), the credential is useless anywhere else, and
  the device can revoke it at the gateway without the server's cooperation. `docs/PUSH.md` is
  the contract. The row is tied to the session: logout, session expiry, account deletion
  (cascade) and device removal delete it. Removing a device removes that device's rows only.
- **Transition (builds ≤ 44).** Older apps hand the server their raw tokens
  (`apns_token`, `voip_token`, `topic`, optional `wake_tag`) and the server wakes with them.
  Both shapes are accepted until the steps in `docs/PUSH.md` "Plan to drop raw tokens" are
  done. While that lasts, three things from the 2026-11 audit stay true for raw rows: the same
  token is known to every skwod the phone is in (they can link the accounts by comparing); a
  raw token already registered to another account on this server is refused with 409, which
  tells the caller that token has an account here; and the first account to register a token
  holds it until its session ends. None of the three applies to a credential.
- The gateway URL is hostile input: https only, default port, a public DNS name (no IP literals,
  no internal suffixes), re-resolved at send time with every answer required to be globally
  routable, the connection pinned to the checked address, redirects never followed. And a
  member cannot pick the host: the server calls only the hosts on its allowlist
  (`SKWOD_PUSH_GATEWAYS=host1,host2`, else the publisher's gateway baked into the build), or,
  with neither, the one host the instance **owner's** app registered first. The rule is applied
  at registration, at startup and again each time a wake is about to be sent.
- A wake is `POST <gateway>/v1/wake {"credential","kind"}` and nothing else: no server
  identity, sender, channel, message id or content, no identifying header. (For a raw row:
  `{"token","kind","topic"}` plus the optional `tag` the device chose; the publisher's gateway
  refuses that shape with `410` since the 2026-12-03 audit, M9.) A failed wake is retried once
  after a jittered pause; the gateway does not count a wake the provider did not take, so the
  retry is not refused by the burst limit (audit L27, from the gateway deploy that carries it).
- **Android through FCM: on by default in the official build (0.54 and later).** The published
  APK is the FCM build. On the first foreground with a Skwod open, the app creates an FCM token
  and a Firebase Installation, with no prompt, and registers with the gateway. **To turn it
  off:** Preferences, "Push through Google (FCM)": every credential is revoked, the FCM token and
  the Firebase Installation are deleted, and the app keeps its persistent connection instead.
  Signing out of a Skwod revokes only that Skwod's credential; the FCM token and the
  Installation stay until the switch is off. Builds made without the Firebase values (your own,
  or F-Droid-style) contain no Firebase code. The gateway sends a *data-only* FCM message (no
  `notification` block, no collapse key) carrying only `kind` and `skwod_cred`; the device's
  `tag` stays sealed in the credential. The app decrypts and builds the notification itself.
  Google sees the FCM token, the package, priority, TTL and time of each message, and its data:
  `kind` and `skwod_cred` — an opaque random registration id, one per Skwod the phone registered
  with, replaced at every registration and renewal (credentials last at most 30 days). So Google
  can count how many Skwods wake a phone and tell their wakes apart while a credential lasts — not
  which Skwods they are, who sent what, or any content. No `tag`, no collapse key, no notification
  text, no analytics label. The Google service account
  is a Worker secret of the gateway alone. On the phone, the Firebase Messaging SDK registers a
  Firebase Installation (an installation ID sent to Google to manage the token); the app adds no
  Analytics, Crashlytics or other measurement and turns their auto-collection off in the
  manifest (the Android app's push spec). Phones without Google Play services keep the
  persistent connection.
- **Who is woken.** For a channel message: the members who may *read* that channel, minus
  anyone who has blocked the author. For a direct message: the other participants, minus
  blockers. Sealed mail names no sender, so it cannot be filtered that way: any deposit the
  recipient's delivery key admits wakes them (bounded by the mailbox limits and the
  coalescing below). Mutes are not known to the server — a muted conversation still wakes the
  device, which then stays quiet.
- Every message wakes alike. The server is not told which messages deserve a notification (see
  "What a message looks like to the server"); the device decides after decrypting.
- **The unread count on the app icon (iOS, build 65)** is computed on the device and nowhere
  else: no push carries a badge, and no count goes to the server or the gateway. The number is
  the Mac dock's — unread direct and group messages that are not muted, plus mentions of the
  user; nothing for a muted skwod. While the app runs it counts the skwod on screen and writes
  that number into the shared container; while it is closed the notification extension adds the
  new messages it decrypted (each once) and puts the sum over the signed-in skwods on the
  notification. **What the shared container holds for it**, in the app-group preferences (a plain
  plist, like the other notification state), per skwod: two numbers (the count the app last
  wrote, and what the extension added since) and the ids of up to 500 messages already counted
  (by the extension, or by the app for rows the server dated ahead of the device's clock, so
  none counts twice) — message ids only, of the kind those preferences already hold; no text, no names, no
  conversation ids. Plus the on/off setting ("Show unread count on the app icon", on by default;
  off clears the badge, deletes every skwod's part, and nothing is counted or kept while it is
  off). Signing out of a skwod (or the server ending its session) and deleting its data delete
  its part. The app-group preferences, these ids among them, are part of the device's backups
  (iCloud or a computer), like the rest of those preferences; the encrypted cache is not.
  **Limits:** a wake the extension does not decrypt — previews off, app lock on, the app holding
  the cache, a host that did not answer — leaves the number as it is: every event wakes alike,
  so such a wake is never known to be a message. With previews off or app lock on, the number
  therefore moves only when the app runs. The app counts only the skwod on screen: another
  signed-in skwod keeps the number the app last counted for it (plus what the extension added)
  until it is next on screen, even if its messages were read meanwhile on another device. Reads
  synced from the account's other devices are picked up by the app's own sync, never by the
  extension, so a conversation read elsewhere stops counting when the app next shows that skwod.
  The badge itself is visible on the home screen, app lock or not, as any app's is.
- A session that is about to expire takes its push registration with it; that install gets one
  last wake first, so the app can tell its owner it was signed out instead of going silent.
  Those last wakes are sent one by one, each a random 0–4 minutes after the sweep that found
  the expired session, not together. A rotated session token carries the registration over.
- Wakes are scheduled per registration. The first message wake of a burst waits a random
  0–750 ms (a call: 0–150 ms); then comes a quiet period (20 s / 5 s), and whatever arrived
  during it is ONE more wake after a random 1.5–6 s (a call: ≤ 0.4 s). So one registration is
  woken at most about every 21–26 s while a chat is busy — some 23–28 times in ten minutes —
  which is under the gateway's budget for one credential (30 per ten minutes). This is the
  gateway path. A host that set its own APNs/FCM keys and has devices registered with direct
  tokens (no shipped app registers that way) sends those one push per message, at once, with
  no coalescing or jitter (`server/src/messages.rs`; audit 2026-12-03, L20).
- **A device is not woken for an event it is handed in-band and reads.** *Handed*: a socket
  of that install is subscribed to the event's topic — an open socket that is not (a
  conversation it has not subscribed to yet, or a socket that subscribed to nothing) silences
  nothing. *Reads*: an install is woken when it says it left the foreground, and when it does
  not answer the probe that follows an event on its connection within 3 s ± 750 ms
  (`SKWOD_WS_ACK_MS`). A socket that fell behind and had events dropped is woken for them,
  including a call wake if a ring was among them. What the server cannot tell apart: whoever
  holds an install's session token, subscribes and answers the probes *is* that install to
  it, and that install is then not woken.

**What the gateway, Cloudflare and Apple still learn.** Stated plainly:

- *That* a credential (and so a device) was woken and *when* — to within a second for the
  first wake of a burst, ± the jitter after it. Members of one channel are woken within a
  second of each other, so someone who could watch wakes arrive could cluster devices into
  groups. The gateway does not log, and stores only HMACs (keyed by a secret,
  `RATE_KEY_SALT`, which it requires) for rate limiting.
- *Who calls.* Cloudflare's edge sees the calling server's IP address with every wake, next
  to the credential. For a self-hosted skwod that is the host's home address, and the set of
  credentials one address wakes is that skwod's exact list of iOS devices — not their
  accounts, names or tokens, but a stable membership list. The Worker uses the address only for
  a per-caller rate limit (an HMAC of it, kept one minute, not linked to the credential); the
  network operator sees it regardless.
- *How many skwods a phone is in, and which wake came from which.* Each credential is a
  separate budget row, and the APNs payload carries the registration id (`skwod_cred`) and
  the per-skwod `tag` the device chose. Both are stable for as long as the registration
  lives — the tag survives signing in again — so the gateway and Apple can count a device's
  skwods and tell their activity apart. Neither value says which skwod, who, or what. Google
  (Android, FCM) gets `skwod_cred` alone — no tag, no collapse key — so it can do the same
  only for as long as each credential lives (at most 30 days).
- *The device's own address*, at Cloudflare's edge, when it registers or revokes
  (`docs/PUSH.md` "Limits").

## The host admin page

A separate listener (default `127.0.0.1:3477`), not part of the API router — it cannot be reached
over p2p or through a reverse proxy in front of the API. In containers it binds `0.0.0.0:3477`,
but who may use it is `SKWOD_ADMIN_ACCESS`: `local` (the default) refuses every peer that is not
on the machine itself, whatever the bind or port publishing, and lets it in with a one-time token
printed to the container log (or the admin password); `lan` lets anyone who can reach the port
try, and then only with the admin password (12+ characters, required; there is no one-time token
in that mode). It can start/stop hosting, show and mint
invites (friend invites it mints still need the owner's approval in the app), switch local
discovery, and show counts. It cannot read content (nobody can) and shows no member identities.
In `lan` mode it is plain HTTP: someone sniffing that LAN while you type the password could take
over the page — and with it, before the owner has signed up, the owner invite. Claim the server
right away.

### What a message looks like to the server

Every channel message is one opaque envelope, and the server is given **no field that says what
kind it is**: a chat line, a like, a comment, an avatar update and a chess move are stored the
same way, announced the same way (`message`, with no describing field) and wake devices the same
way — one contentless push per message, coalesced and jittered per device, bounded by the
gateway's per-token limits. The same holds for sealed mail: a direct message, a sender key and a
call key are indistinguishable deposits. Which of them deserves a notification, and which belong
in the visible history (game state is kept in a separate cache scope so it cannot crowd chat out),
is decided by the recipient **after decrypting** (`message_notifies`, `message_is_hidden`). A
"silent" flag and a separate server-side lane for game traffic were considered for build 43 and
rejected for exactly this reason.

What the server can still tell about channel traffic, beyond the routing metadata in gap 2:

- **Size and timing** of each envelope. Pairwise and channel messages alike are padded to
  160-byte buckets before encryption (`skwod-crypto/src/padding.rs`, applied in `store.rs` to both
  the sealed-sender and the sender-key path), so a length reveals a bucket, not a message length.
- **What a sent file says about itself (sender's choice, audit L32).** Photos and videos are
  re-encoded or scrubbed before they leave. One that can't be (a format the app does not
  rewrite, a damaged file) is not sent unless the sender, asked for that one send, says to send
  the original as a plain file — then it goes like any other file, with whatever it records
  (place, device, tags). A folder is sent as a zip of its files, which are not cleaned either.
  Any other file (a PDF, a document, an archive) is
  sent as it is: its name, and whatever its own format records inside it (author, software,
  edit history), go to the recipients — inside the encryption, so never to the host.
- **That a message has attachments, how many, and their sizes.** A channel send names the blob
  ids it refers to so the server can link them — that link is what lets other members download
  the file, lets access follow channel permissions, and lets the file be deleted with the
  message. Not avoidable without making every channel attachment a bearer capability that
  survives a member's removal. DM attachments do not have this: the uploader registers only the
  hash of a random download token, the token travels inside the encrypted message, and the
  download carries no session — the server sees an upload by an account and, later, an anonymous
  fetch.
- **Which pictures a device downloads, and when** (Apple and Android apps). The full picture of a chat
  message (up to 15 MB, not on a metered or Low Data connection, never the feed) is fetched when
  the message syncs, not when it is looked at, so a download's time says when the device synced
  (which the host knows anyway), not when anyone read it. A message from someone this account
  **blocked** is fetched under exactly the same rule, and the bytes are dropped as they arrive:
  never decrypted, never written to disk, never shown (build 54 review, M7). This is belt and
  braces, not a secret kept: the host already knows who blocked whom, because it enforces blocks
  (see **Blocks** above). Channel history leaves a blocked author's rows out before the apps see
  them, so their channel pictures are simply not fetched; that reveals nothing the host lacks. Own messages,
  system rows, rows this device could not decrypt and deleted ones are never prefetched, whoever
  wrote them (`AttachmentPrefetchRule`).
- **Which videos a device downloads, and when** (Android). A video up to 30 MB is fetched when it
  comes on screen, never on a metered connection or with Data Saver on (a tap still plays it), so
  its download tells the host roughly when someone looked. That is the owner's choice
  (`MediaPreview.videoLoadsOnSight`). Larger videos wait for a tap.
- **Edits, deletions and reactions** are separate API calls and visible as such (the emoji is
  sealed; its keyed tag lets the server count equal reactions without learning which emoji).
- **Which device of the author** sealed a message or an edit (`author_device_id`; readers need
  it to pick the sender key).

### Message kinds and the trailer (0.57)

Both are decided **on the device, after decrypting**, and the host learns nothing new from them.

- **Unknown kinds show as nothing.** An app body may start with `\u{2}skwod/<kind>|`. Until 0.57 an
  app drew a kind it did not know as raw text (and announced it). From 0.57 the core says what a
  body is (`message_kind`): the known kinds are an explicit list, and every other tagged body, a
  malformed one included, is `Unknown`. The apps draw an unknown kind nowhere (the message list,
  reply previews, search) and the core keeps it out of notifications and unread counts
  (`message_notifies` is false for it). It stays in the conversation's cache, so the build that
  learns the kind shows it. Risk accepted: a kind that should show but is missing from the list is
  hidden; the list is pinned by tests in `skwod-sync`. A member's text that imitates one of the
  core's own rows (`sys`, `undecryptable`) still has its control character stripped by the core
  and shows as the plain text it is.
- **The trailer.** Metadata a message carries for newer apps rides in the invisible trailer both
  apps have written since build 44 (U+2063, then TAG characters spelling `M1{json}`), inside the
  end-to-end encrypted text: the host can neither read nor change it. The core now reads and writes
  it (`message_trailer`, `encode_trailer`) under one set of limits: at most 4096 TAG characters, at
  most 50 mentions, ids bounded, every key optional, unknown keys ignored, anything malformed read
  as absent. Mentions are shape-checked there; whether a range may replace text on screen is still
  each app's mention-token rule. Keys: `m`, `e` (build 44), `s` (0.57, story replies). An `s` id
  is 1 to 64 bytes of `[A-Za-z0-9._:-]`, so it can carry no markup, path or direction override.
- **A tag is compared byte for byte.** Whether a body starts with `\u{2}skwod/` is decided on its
  bytes, as the core decides it, never on characters: a combining mark right after the `/` or the
  `|` would otherwise join it into another character, and the body would be drawn raw by one
  program and treated as an unknown kind by the other (0.57 review).
- **A conversation rings only for what it draws.** In a direct or group conversation a body the
  conversation hides (a feed post, a story, an unknown kind) does not notify either, so a banner
  never points at something the recipient cannot see, read or report (0.57 review).

### Story replies (0.57)

A reply to a story is an **ordinary 1:1 direct message** to the story's author (text, or one emoji
from the quick reactions), sealed like any other, with the trailer key `s: {"sid", "srv"}` naming
the story and its skwod.

- **What the host learns:** that a direct message was sent, as for any direct message. Not that it
  is a story reply, which story, or that the sender looked at the story.
- **What the recipient trusts:** nothing of the story from the message. The `s` key is the
  sender's word. A newer app draws "Replied to your story" with the story's picture only when its
  own cache of that skwod's feed holds a story with that id, posted by the right person (the
  recipient, for a reply received; the other person, for one sent), not deleted and within its
  day. The picture is that cached story's own thumbnail, read from the device's cache without any
  request. Otherwise it says "Replied to a story", with no picture. So a reply cannot quote a story
  the recipient never had, nor someone else's story.
- **Older apps** strip the trailer and show the reply's plain text. Blocks, key holds and the
  host's rules about who may open a direct conversation apply as to any direct message.
- **Not defended:** a recipient screenshotting or forwarding the reply; the sender learning the
  recipient's choice of reply.

### Voice notes (0.57)

A voice note is an **ordinary encrypted attachment**: AAC in an MP4 container, mono, 32 kb/s,
24 kHz, at most 15 minutes, named `Voice message.m4a`, `kind: "audio"`, with a fresh key per file,
padded to the attachment size buckets, the key and digest inside the end-to-end encrypted message
(channels link the blob to the message; direct messages carry a download token), as for any file.
The descriptor gains one optional object, `voice: {"ms", "wave"}`.

- **What the host learns:** that a message carries one attachment of a padded size. Not that it is
  audio, nor that it is a voice note, nor its length. **Known gap in the first Apple build:** a
  voice note is downloaded when it is first played, not when the message syncs (only pictures are
  fetched at sync time so far), so the host can see roughly when each recipient first listened.
  The design calls for the picture rule; until it is applied, this is what the host can infer.
- **The `voice` object is hostile input.** It never makes the descriptor unreadable (a wrong shape
  reads as empty); `ms` is clamped to 0 to 15 minutes and used only until the decoded file gives
  the real length; `wave` is cut to 64 samples, and anything that is not base64 is no wave.
- **On the recording device:** recording starts only from a tap, never during a call, and the
  microphone is released on every way out. The recording is written to the app's private,
  protected staging folder (no backup), never to the photo library or the clipboard, and is
  removed once it has been encrypted for upload, or when the note is canceled; a launch sweeps any
  that a crash left behind.
- **Not defended:** a recipient recording or forwarding the audio.

### Channel messages from build 42 (wire v2) and the downgrade rule

A channel message is `version byte || sender-key ciphertext`. Since build 43 (wire v3) the
plaintext carries the message id, the reply target and the edit flag, so the server cannot move
content between rows or invent a reply or an edit. Build 42 (wire v2) sealed the bare text; almost
all older history is v2 and stays readable. The version byte is **outside** the ciphertext — it
is the server's claim — so nothing is decided by it (`Engine::open_channel_message`):

1. A plaintext that is exactly a v3 body **is** a v3 message, whatever label it was served
   under. Relabelling a v3 message as v2 changes nothing: its sealed id, reply target and edit
   flag are used, and served under another message's id it is dropped (never shown as text).
2. Any other plaintext under a v2 label is a build-42 message. It is shown as plain text and
   the server-supplied `reply_to_id` and `is_edited` are **ignored**: no reply link, no edit
   marker.
3. Per channel and sender device: once that device has been seen writing v3, a build-42 body it
   sealed **later** is refused (no row, no placeholder, no re-ask). "Later" is the sender's own
   statement, not the server's and not a clock: every sender-key message carries, under the
   sender's signature, its distribution id, chain id and a counter that only increases. When
   the first v3 from a device is seen, the distributions it had announced so far are recorded
   (persisted in the engine state, section `0xB5`); a v2 body is accepted only under one of
   those, and only at a counter value below the lowest v3 seen on that chain. Old rows fetched
   after newer v3 ones (scrolling up) really are earlier on that counter, so history stays
   readable in whatever order pages arrive.

What a malicious server can still do with build-42 bodies: serve one that this device has not
opened yet (a sender key opens each message once) in any row — under any message id, position or
date — or withhold it. It cannot change the text, show it twice, attach a reply or an edit marker
to it, create one, or do any of this to a v3 message. Rule 3 is defence in depth on top of rule
1: no honest build writes v2 after v3, so the only bodies it refuses come from a sender that
itself went back to v2. Rows already in the local cache keep what was stored with them.

## What the server stores, and for how long

| Data | Kept until |
|---|---|
| Channel/DM message ciphertext (and any mention list stored with it), attachments (ciphertext), reactions | deleted by author/moderator, purged by a moderator, or the space/account is deleted; channel messages also when the skwod owner's retention period has passed (0.58: swept every 5 minutes, in batches) |
| Sealed mailbox envelopes | the device acknowledges them (deleted at once from the live database; see the snapshot row below); undelivered: 30 days |
| Post-quantum mailbox key (public record and its signatures; next version) | replaced by the device's next one (weekly), or the device re-keys or is removed |
| Sessions (token hash) | logout, or expiry: 30 days after the last use, at most 1 year after sign-in — swept every 5 minutes. A rotated token's predecessor: 5 minutes |
| Attachment uploads never finished, or finished and never referenced (no channel link, no download token) | 24 hours |
| History-transfer chunks (0.57: ciphertext, no download token) | the new device deletes them after importing; otherwise 24 hours (the rule above) |
| Push registrations / tokens (gateway credentials, raw tokens of builds ≤ 44, direct tokens) | logout, session expiry, removal of that device, account deletion, or the gateway reporting the credential or token dead. Direct tokens: at most 8 per account |
| Presence (`status`, `last_seen_at`) | the last socket closing sets offline at once; a heartbeat older than 3 minutes is cleared by the sweep and the timestamp erased |
| Typing indicators | never stored (relayed in memory) |
| Read states | while the user is in that space; orphaned rows are swept |
| Device-proof replay records | 10 minutes |
| Device-link requests | 10 minutes |
| Used one-time prekeys | next sweep |
| Dead invites (expired/revoked) | 7 days after they died |
| Key backup (ciphertext) under a recovery key that was replaced or retired | 7 days after that key left force; at the next sweep when it was reported compromised |
| Resolved join requests and abuse reports | 90 days |
| Local database snapshots (`<data>/snapshots`, SQLite only, unencrypted, 0600 in the 0700 data folder) | daily copies: the newest 7 (one a day while the server runs); the copy taken before a migration: 30 days (until the next version, with no age limit: audit 2026-12-03, L18). Whatever was deleted on the live database, acknowledged sealed mail included, can remain in them that long |
| Rate-limit keys (IP or node id) | in memory only, ≤ 1 hour, never logged; one exception: a source's share of a crowded mailbox (`sealed_src:<source>:<recipient device>`) is kept 24 hours |
| Membership, roles, channel structure, public keys, usernames | while they exist (the social graph is server-visible — gap 2 below) |

**Logs.** At the default level the server logs lifecycle events and errors only: no IP address,
node id, user id, channel id or message id. (The one line that used to name the channel of every
pushed message was removed.) The p2p stack's own logs, which contain addresses, are suppressed
unless `SKWOD_P2P_DEBUG=1`.

## App updates

Skwods are mostly peer-to-peer and have no web address, so the apps do not update from the Skwod
they are connected to. Releases are published in one public place, the GitHub repository
`FlayrLabs/skwod-releases` (binaries and feeds only), and every install reads the same feed:
`…/releases/latest/download/appcast.xml` on macOS (Sparkle) and `…/manifest.json` on Android. iOS
updates through TestFlight / the App Store.

**What GitHub is trusted for: availability of updates, and first installs.** An update installs
only if it carries the publisher's signature, made on the release machine with keys GitHub never
holds (below). A **first install** is different: the site's download buttons fetch `Skwod.dmg`
and `skwod.apk` from the same releases repository, and nothing the app already trusts can check
them, because there is no app yet. Check a first download yourself against the signing
identities under "Checking a first install" below, which are published here, in the source
repository, not in the releases repository.

- macOS: an EdDSA signature over the archive, checked against `SUPublicEDKey` in the app before
  anything is unpacked, plus Developer ID signing and Apple notarization.
- Android: an Ed25519 signature over the build number and SHA-256(apk), checked against the key
  pinned in `Updater.kt`; the system then also insists on the same apk signing certificate and a
  higher version code. Installing always takes the user's tap.

**The feeds are signed too** (from the first release that includes them; older installs still read them
unsigned until they update):

- macOS: the appcast must carry Sparkle's EdDSA feed signature (`SURequireSignedFeed`, with the
  fallback to an unsigned feed switched off), so the version, release notes and links in the
  update window are the publisher's. The feed address is fixed in code and cannot be redirected
  through the app's preferences.
- Android and iOS: `manifest.json` contains a statement signed by the same publisher key —
  build numbers, release notes, the apk's address and digest, and the TestFlight / App Store
  link the iOS banner opens — and the apps read nothing else from the file. An unsigned or
  altered manifest offers no update at all. The iOS link is additionally opened only if it is
  https on `testflight.apple.com` or `apps.apple.com`.

**Post-quantum signatures (ML-DSA-65).** Every signature above is Ed25519, and Apple's and
Google's code signing and Sigstore's certificates are RSA or elliptic-curve: a quantum computer
able to break them could forge all of them. Releases therefore carry a second signature, by a
separate publisher key with ML-DSA-65 (FIPS 204), over the same signed statement, and that
statement pins every download by its SHA-256. Each build that pins this key's public half
(`pqPublisherKeyB64`; empty until the key is published, and then from the next build on) requires
it, and treats a missing or invalid one like a missing signature:

- macOS: the statement and its ML-DSA-65 signature are inside the appcast item, and pin the
  archive's address, length, SHA-256 and the exact EdDSA signature Sparkle will check. Before
  Sparkle downloads anything, the app verifies the ML-DSA-65 signature and refuses an item it does
  not pin exactly. Sparkle then installs only an archive whose Ed25519 signature is that pinned
  one; another archive with the same signature would need a second preimage of SHA-512, which a
  quantum computer does not make practical even though it could recover the Ed25519 key.
- iOS: the update banner and its link are read only from a manifest whose ML-DSA-65 signature
  verifies, as well as the Ed25519 one; the Mac's "up to date" check reads the same.
- Android: the manifest carries the same signature over the same statement (which pins the apk's
  SHA-256); the Android app's check of it is being added by its maintainer.
- Server images: `deploy/verify-image.sh` requires, besides cosign's signature, an ML-DSA-65
  statement over the image digest (`deploy/image-signatures/`), once `deploy/release-pq.pub`
  holds the key. OpenSSL 3.5 or newer checks it.

What stays classical: Apple's Developer ID, notarization and App Store signing, and Android's apk
signing, belong to Apple and Google, and Skwod cannot replace them; the post-quantum layer is
checked in addition, by the app. Builds from before the key existed, and anything they install,
are protected by Ed25519 only.

Whoever controls the repository, GitHub's CDN or the network can therefore withhold an update, but
cannot get one installed, cannot put text or links into the update prompt, and cannot point an
iPhone at a look-alike beta. The Android app talks to GitHub over https only, starts every
request at `github.com` under the release repository, and follows redirects only to `github.com`,
`release-assets.githubusercontent.com` and `objects.githubusercontent.com`, checking the scheme,
host and port again on every hop.

**What this does not give you** (details and the plan: `RELEASE-SIGNING.md`):

- *Freshness is bounded, not proven.* An old signed build that is still newer than yours can be
  served again ("you are being held back" looks like "nothing new"). On Android and iOS the
  signed statement expires after 120 days, and a manual check then says it cannot confirm you
  are up to date. Sparkle's feed has no expiry, so the Mac (next version, audit M13) also reads
  the signed statement, which names the macOS build, on the same daily schedule and remembers
  the newest one it has seen: an expired statement, one issued before or naming an older build
  than one already seen, one that does not verify, or one naming a newer build that the feed
  does not offer, shows "Can't confirm Skwod is up to date" — on automatic checks too. Android below 13 cannot verify the
  statement at all and is only told that a newer build exists.
- *The signing keys are online.* They are files on the release machine and values in a secret
  store, not a hardware token or an offline signer; whoever steals them can sign an update.
- *Builds are not reproducible.* A release names the commit it was built from inside the signed
  statement, but nobody else can rebuild it and compare. That commit is the publisher's private
  monorepo commit; the public source of the same build is the `skwod-v<n>` tag of
  `FlayrLabs/skwod` (the export of that commit), which the release notes name.
- *Self-hosted Docker images are published and cosign-signed* (`ghcr.io/flayrlabs/skwod-server`,
  keyless, by the source repository's release workflow). A tag is only a name the registry can
  move: pin by digest and check the signature with `deploy/verify-image.sh`
  (`docs/SELF-HOSTING.md`, `docs/UNRAID.md`), or build the image yourself. Anyone with write
  access to the image package could push a tag; only the release workflow can produce a
  signature that check accepts.

**Checking a first install.** The official signing identities, as published here:

| What | Identity |
|---|---|
| Android apk signing certificate, SHA-256 | `5a:a6:3f:f4:af:89:29:87:e3:1a:e7:80:c0:76:f7:83:bd:e8:98:68:4a:6e:a2:cc:86:95:8b:85:ef:34:05:1f` |
| Apple Developer ID (Mac app and DMG) | `Developer ID Application: Flayr Labs LLC (NRNU83UJ68)`, Team ID `NRNU83UJ68` |

- Android: `apksigner verify --print-certs skwod.apk` must show exactly one signer with that
  SHA-256 (Android's own installer then refuses any update with another certificate). The same
  value is in the site's `assetlinks.json` (`https://skwod.io/.well-known/assetlinks.json`).
- Mac: `codesign -dv --verbose=2 /Applications/Skwod.app 2>&1 | grep TeamIdentifier` must say
  `NRNU83UJ68`, and `spctl --assess -vv /Applications/Skwod.app` must say "Notarized Developer
  ID". Gatekeeper alone accepts any Developer ID, so the Team ID is the check that matters.
- Post-quantum, for releases that carry it: download that release's `manifest.json` too, and with
  this repository's source run `tools/release/verify-manifest.sh --pub <Ed25519 publisher key>
  --pq-pub "$(grep -v '^#' deploy/release-pq.pub)" manifest.json --check-file Skwod-<n>.dmg`
  (or the apk). It checks both signatures and that the file's SHA-256 is the one the statement
  signs. The Ed25519 publisher key is `4Sh3oT9eIwxDNLwUYUnZbaGm2lt0jEnBT2EYzGx5pY8=`. Needs
  OpenSSL 3.5 or newer.

**What an update check reveals.** A check is one anonymous download of a public file. It sends no
account, device identifier, Skwod address or anything about what the app is used for — but, like
any request, it shows GitHub (and whoever watches the network path) **the device's IP address and
that it runs Skwod**, with the app's user agent, which on macOS includes the installed version.
With automatic checks on this happens **once a day** (on the Mac, two such downloads: the feed
and the signed statement). On Android, with the self-updater in the
build, opening the app also checks when an hour has passed since the last check, and whenever a
newer build is already known. On iPhone and iPad a check runs when the app starts and when it comes back
to the front after an hour. A copy from the App Store that learns of a newer release also asks Apple
(`itunes.apple.com/lookup`, with Skwod's own app id and nothing else) whether that version is live there,
and says nothing until it is. Downloading an update is a second request of the same kind.

**The update window.** The app shows what changed in a window with an Update button, once per version.
The text comes from the signed statement (`changelog`), so neither GitHub nor a server's host can write
in it, and nobody's server is asked or told anything.

**Turning it off.** "Check for updates automatically" (Profile on macOS, Settings on Android) is
on by default; switching it off stops all background contact with GitHub. Nothing is then fetched
until the user chooses "Check for updates". Someone who does not want GitHub to see their address
at all should switch it off and fetch releases over Tor; a build that is never updated
does not get security fixes, so this is a trade to make deliberately.

## Non-negotiable invariants

1. No code path sends plaintext content or private key material to the server. One stated
   exception: an abuse report's optional **note** (text the reporter writes for the person who
   runs the skwod) is sealed to the instance owner's devices when this device has a verified
   owner, and otherwise stored by the server as typed (`skwod-sync/src/engine/content.rs`,
   `report`). A reported message's text is never sent that way: without a verified owner it is
   left out, and the app says so.
2. Voice/video fails closed.
3. No session without a post-quantum KEM.
4. Notifications never carry plaintext.
5. Search and link previews run on-device.
6. A device is never trusted as "mine" because the server says so.
7. An identity key on record is never replaced by anything a message, a certificate or a bundle
   carries. Only an explicit decision on this device changes it.
8. Nothing is encrypted to a key this device did not pin, and nothing the server alone says
   deletes what this device holds or changes whom it trusts.

## What the server cannot do to local state (build 45)

Next version (shipping audit, 2026-12-03):

- **Backdate a direct message.** A reply (like a plain direct message) is filed by when it
  arrived on this device; the time its sender claims is kept beside it and shown, but cannot move
  it up the history (audit L7).
- **Fill the screen with its own text.** When a send fails, the host's own sentence is shown as
  one line of at most 160 characters, with no control or direction-changing characters
  (audit L8).
- **Point a member at a local service through a moved address.** A signed address record must
  name a public origin: an IP literal must be global unicast, however it is written, and a name
  must not be single-label or under a local suffix (audit L10).

Each of these was possible in build 44 (the audit's High and Medium findings):

- **Make a non-member speak in a channel.** A sender key is bound, and a row shown, only for an
  author on the roster THIS device keeps for the channel's server — the same roster that decides
  who is handed keys. A ghost account, or a member who was removed, cannot be given a voice.
  One limit: WHICH server's roster applies follows where the channel is placed, and for a channel
  the user has not confirmed (see "Move a channel" below) that placement is the first listing
  the device saw. A host can therefore still present a not-yet-confirmed channel under another
  space the user is in, and that space's accepted members — never an account on no roster —
  would be the ones allowed to speak in it and handed keys for it.
- **Replace a trusted owner or a space key by answering a join.** The first join pins the host it
  names. A later invite-accept response naming someone else for a space that is already pinned is
  refused (`owner_change_refused` notice) and a held space key is never overwritten. Only the
  user's explicit `forget_space` clears a space's trust state.
- **Bring back a removed device.** A removal is enforced when it arrives: the device stops being a
  sibling (or a contact's live device) at once, and its identity is not re-admitted by a re-listed
  row, a replayed link signature, a sibling's old set or a link bundle. Removals are re-sent to
  every sibling until acknowledged — and the acknowledgement covers ALL of it (audit M1, next
  version): the sibling set, the removals and the account key at its epoch travel in ONE
  envelope (`SiblingSync`), answered by `SiblingSyncAck` carrying a digest of exactly that
  content. Only an acknowledgement matching what the device would send now ends the re-sends; a
  stale one (from before a further removal or key change) ends nothing, and the old
  `SiblingsAck` (which a host could let through while dropping the rest of the burst) ends
  nothing at all. There is no attempt cap: re-sends back off from 2 minutes to every 6 hours
  and stop only on that acknowledgement or when the sibling leaves the account. (A sibling still
  on 0.54 cannot read `SiblingSync`; it is sent the old messages too, and is re-sent every few
  hours until it updates.) A restored device that removes a sibling it has not confirmed yet
  replaces the account key as for any other departure (audit L5). (To a contact they are sent once; a host that drops that
  deposit leaves the contact relying on the directory rules — the device is held as unvouched
  once its row has been seen missing.)
- **Erase channel history.** A channel clear, and the deletion of a message a device already
  holds, count only as sealed messages from someone entitled: the pinned owner of the server, the
  message's author, or one of the user's own devices. The server's `cleared_at` and its tombstone
  rows delete nothing (a tombstone is shown only for a message the device never had), and a
  clear never removes the membership and security rows the core wrote. Cost: a clear, or the
  deletion of someone else's message, made by a moderator who is not the owner takes effect on
  the server and the moderator's devices, not in the other members' caches; and a device that
  never receives the sealed message keeps its copy.
- **Move a channel to get a clear accepted.** Which server a channel belongs to decides whose
  owner may clear it. A clear or deletion names its server inside the ciphertext and is accepted
  only against a placement this device CONFIRMED through something the user did (created the
  channel in that server, joined through an invite to it, opened it from that server's list;
  writing in a channel confirms nothing). What a server listing says is kept in
  memory only, bounded per server, never moves a confirmed channel and authorises nothing — so
  listing a channel under a space the host controls, or flooding listings, gains nothing. Cost:
  a channel the user never touched keeps its cached history when the owner clears it.
- **Invent or re-attribute a reaction.** A reaction is shown only if it opens under the space key
  for that message and that user. Reactions written by build 44 (bound to the message only) are
  no longer shown. The server still sees who reacted to what, and can still hide reactions.
- **Unblock someone.** The server's block list can add to the local one (a block made on another
  device) and can never shrink it. Cost: an unblock made on one device does not reach the others
  — each shows the person as still blocked and can unblock them itself. The server can also still
  *add* an entry, which silences that contact on this device; the entry is visible in the list.
- **File a message in someone else's conversation.** A direct conversation is bound to the people
  it was first used with; the participant list is not asked again.
- **Present a group message as a 1:1 message, or the reverse.** Whether a direct-message payload
  belongs to a group, and who is in that group, is sealed by the sender inside the ciphertext.
- **Choose an unsafe instance id.** The id a server reports for itself is used only when it is
  1–64 characters of `[A-Za-z0-9-]`; anything else is replaced by a hash of it.

## Channel rename, channel delete and pins (0.58)

Designs: `CHANNEL-RENAME-DELETE.md`, `THREADS-PINS-REPLIES.md` ("Pinned messages"),
`RETENTION.md` ("Owner statements"). Code: `server/src/channel_ops.rs`, `server/src/pins.rs`,
`core/skwod-sync/src/engine/chanops.rs`, `core/skwod-core/src/channels.rs`,
`core/skwod-crypto/src/link.rs` (`OwnerStatement`).

**Rename (bound names).** Anyone the host lets through Manage Channels (the existing, server-wide
gate) renames. The core seals `{v, name, topic, by, at}` under the space key with AAD
`skwod/channel-name-v2|<server_id>|<channel_id>` and also writes the legacy (shared-AAD) form for
older apps. Readers take a bound name only if it opens for exactly that server and channel, its
`at` is not older than the newest accepted for the channel (persisted, state section `0xA9`) nor
more than 10 minutes ahead, and it passes the name rules; once a bound name was seen for a
channel, its legacy name is never shown again (the app shows a placeholder). New channels are
bound right after creation (create-then-seal). Older apps read the legacy column and see renames
as before.

**Delete (owner statements).** Only the skwod's **owner** deletes a channel (the owner's decision
for 0.58: not Administrator, not Manage Channels). The owner's device signs an owner statement
(`"skwod-owner-statement-v1"` over `v, kind="channel-delete", server_id, object=<channel id>,
body={"deleted_at":ms}, seq, at, device_id`, each length-prefixed) and a `delete-channel` device
proof whose payload is exactly those signed bytes. The host refuses unless: the caller owns the
skwod; the statement names this server and channel, is well formed, canonical and not dated
ahead; the proof is fresh, single-use, from the session bound to the signing device; the device
that proved is the device the statement names; the statement verifies under that device's
registered identity key; and the channel is neither the feed channel nor the last text channel.
It then deletes the channel (messages, reactions, attachment links, link previews, pins,
overrides, read states, canvas and chess state cascade), removes blob files only that channel
referred to, stores the statement (newest `seq` per server, kind and object), and announces
`channels_changed` and `channel_deleted` to the skwod's members. A bare `DELETE` from an older
app is refused (426), by the owner too.

A device acts on the STATEMENT, never on the host's word: it fetches `GET
/api/servers/:id/statements` (on `channel_deleted`, at launch, and at most every 30 seconds with
the channel list) and accepts a statement only if it is signed by a device it trusts as the
**pinned** owner's (the member-approval rule, ADR-012: itself, a verified sibling, or a
chain-verified live device of the owner contact), has a `seq` above any accepted for it, and is not
dated more than 10 minutes ahead. It then wipes the channel only if it has the channel
**confirmed** in that very server (opened from the server's list, created or joined through it:
the rule owner clears already use). The wipe removes the chat and aux scopes, queued sends, what
this device sent there (kept for resends), the channel row, its reactions, sync cursors, clear marker and remembered name (exact keys only, in
one transaction), its sender keys (ours and received ones), placeholders and its placement. Only a
canonical channel id (a lowercase, hyphenated UUID, what the server mints) is ever acted on: a
host-chosen id like `:` cannot select other rows. The wipe is queued in the persisted state and
applied to the cache before the state that no longer lists it is stored; one that fails (no cache
attached, a database error) stays queued, so a crash or an error repeats it rather than losing
it. The app is then told the ids (`take_wiped_channels`) to drop what it keeps itself (drafts,
search entries, decrypted files). Accepted statements and wiped channels persist (section `0xA8`): a channel never
lists or pages again on that device.

A channel the host stops listing **without** a statement this device accepts (an older host, a
host that dropped it, a channel only listed and never confirmed here) leaves the channel list but
keeps its history, offered under `removed_channels` with "Delete my copy". Invariant 8 holds: the
host alone deletes nothing on a device.

**Pins.** The host stores `(channel_id, message_id, pinned_by, pinned_at)`, at most 50 per
channel. Every pin route needs Read Messages in that channel (the channel-permissions review
found moderation routes without it), changing pins also needs Manage Messages there; a message is
pinned only in its own channel and only while live; deleting a message unpins it; `pins_changed`
goes to the channel's topic, which only its readers receive. The list carries ids and the host's
claims, never content: an app shows a pinned message only from what it opened itself in that
channel, or "Pinned message you can't read".

**What the host learns (new).** Which message ids are pinned in each channel, by whom and when;
the owner statement of each deleted channel (the channel id, when, which owner device signed);
when a channel was renamed and by whom (it already saw `PATCH` requests). Not: any name, topic or
message content. A private channel's id was already in every member's channel list, so its
statement and `channel_deleted` reveal no more to non-readers.

**What the host can still do.** Withhold a statement (devices keep their copy: delay, not
deletion); delete a channel on its side, or stop listing it (devices keep their copy); add,
remove or misattribute pins (integrity of the list, not of content); serve an older bound name to
a device that never saw the newer one; drop the bound name (the device then shows no name rather
than the legacy one). It cannot make a device delete history, replay one channel's statement for
another, or show a name on a channel it was not sealed for.

**Older apps.** They read renames in the legacy column; they cannot read statements, so a deleted
channel vanishes from their list (the host stops listing it) and they keep their copy until they
update; they never see pins.

**Limits.** Channels never renamed or created by 0.58 keep swappable legacy names. A device that
only listed a channel keeps its copy after the owner deletes it (by design). `by` in a bound name
is not checked against roles. The legacy `PUT /api/messages/:id/pin` route (a separate
`is_pinned` flag no app reads) is untouched in this change; it gains a Read check on the
channel-access branch and should be retired or routed through the new pins after that merge.

## Bots (0.57)

Design and protocol: `BOTS.md`. A bot is an account of one skwod whose single libsignal device
runs on its maker's machine (`skwod-bot`); it is an ordinary end-to-end member of the channels it
is keyed for, and nothing more.

**What the host learns.** That a bot exists, who made it, its name (always ending in `_bot`), the
channels and permissions its maker granted (the signed approval is stored in the clear so every
member can check it), when it last connected and from which address (the maker's machine, unless
relayed), and when it posts, like any member (gap 1 below). Never what it reads or writes, never
its commands or answers, and never the setup code (only a hash of it).

**What the host cannot do.** Add a bot to a skwod whose owner did not sign a `bots` statement (every
member's app checks it against the pinned owner); swap the bot's key (the creator's app checks a
MAC under the setup code, which the host never sees, and that the directory's key for the bot's
device is that key); widen its channels or replay an older approval (the creator's signature over
the sorted channel list, and the highest-`seq` rule, kept even after the bot is gone); keep it
keyed after the owner turned bots off or its maker lost a channel, left or was removed (members'
apps re-check every gate before each send and rotate); pose as the bot's creator to the bot (a
second MAC under the code over the creator's device key). The host's own flag that an account is a
bot is only a hint: it never takes a member off anyone's roster.

**What a bot (and so its maker) learns.** In its channels: every message, edit, deletion and
reaction from the moment each member's app keys it (no earlier history). Outside them, from the
skwod's space key and the member listing, as any member: every channel's and role's name and topic
(private ones too), the skwod's name and picture, which channels are private, the member list,
reaction emoji the host serves for its channels. Not: any message outside its channels, clear or
deletion notices for channels it cannot read (members' apps skip it), presence or typing (the host
never sends them to a bot), direct messages (refused both ways), voice, the feed or stories. The
"Add a bot" screen says this before a bot is made, and every channel shows "<maker> added the bot
<name>" before the bot's first key there.

**What the host enforces on a bot.** One permission function: its approval's permissions in its
approval's channels ∩ its maker's permissions there now ∩ Read, Send, Attach Files, Add
Reactions; roles never count. A deny-by-default list of routes, checked for every authenticated
request and the socket. Rate limits. Removal (by its maker, the owner, a kick or ban, its maker
leaving or being removed, account or skwod deletion) deletes the account and its sessions.

**On the maker's machine.** The bot's store and session token are encrypted under a key from a
passphrase (Argon2id) or, opt-in, the OS keychain; files are owner-only. The bot's own program is a
child process on pipes: no port is opened, and it never receives a key, token or passphrase.
`skwod-bot` checks every request (scope, permissions, its own messages only, sizes, rate limits)
before anything reaches the network. **Accepted for v1:** the program runs as the same OS user, so a
program that goes looking can read the store, a passphrase file or the keychain item; run an
untrusted one as another user or in a sandbox (a built-in sandbox mode is planned). A bot whose
session ran out signs back in by answering a single-use host challenge with its device key (op
`bot-login`), only while its approval names that key and both switches are on; a person's
account can never use this. The skwod owner's removal of someone else's bot is an owner-signed
`bot-removed` statement every member's device keeps, so a host cannot bring the bot back.

**Residuals.** A malicious or careless maker sees what the bot sees. A stolen maker machine (with
its passphrase or an unlocked keychain) is the bot. A dishonest host can withhold a newer, narrower
approval or a "bots off" statement from a member's device for a while (that device keeps keying the
bot under the newest valid records it holds), and can list a bot in a brand-new older-app member's
first-look baseline. Members on apps from before 0.57 never key a bot or see its posts.

## Threads and message retention (0.58)

Designs: `THREADS-PINS-REPLIES.md` ("Threads"), `RETENTION.md`. Code:
`server/src/retention_policy.rs`, `core/skwod-sync/src/engine/retention.rs`,
`core/skwod-core/src/retention.rs`, `core/skwod-core/src/threads.rs`,
`core/skwod-core/src/trailer.rs` (key `t`), `core/skwod-crypto/src/link.rs` (`retention_body`).

**Threads.** A thread reply is an ordinary channel message whose trailer (inside the sender-key
ciphertext) carries `t: <root id>`; no `ChannelBody`, `Content`, wire-version or server change.
`t` counts only if the root is a message this device holds in the **same channel** and is not
itself a thread reply (one level); otherwise the message is an ordinary reply, as in older apps.
A member can attach a bogus `t`: it is checked against what this device holds and otherwise
ignored. An edit keeps its `t`. Who is notified is decided on the device: the threads this
account started, wrote in or chose to follow, minus the ones it unfollowed (`followed_threads`);
follow flags and thread read markers are local, never sent, and are wiped with the channel.

**Retention (owner statements).** Only the skwod's **owner** sets it (not Administrator, not
Manage Server). The owner's device signs an owner statement (`kind="retention"`, `object=""`,
`body={"max_age_ms":N}` in canonical form, N one of 0 (Off), 1, 7, 30, 90 or 365 days) and a
`retention-policy` device proof over exactly those signed bytes. The host refuses unless the
caller owns the skwod; the statement is for this skwod, well formed, canonical, one of the allowed
periods and not dated more than 10 minutes ahead; the proof is fresh, single-use and from the
session bound to the device the statement names; the statement verifies under that device's
registered identity key; and its `seq` is above the stored one (409). It then stores it,
deletes the skwod's channel messages (the feed channel included) older than the period at once
(one bounded pass), keeps doing so on every 5-minute sweep in batches of 500 (at most 2,000
per skwod per pass), removes blob files nothing else refers to (no other message in any skwod,
direct message, story, feed post or download token), and announces `retention_changed` to the
skwod's members. Direct messages are not covered.

A device acts on the STATEMENT, never on the host's word. It fetches `GET
/api/servers/:id/retention` (on `retention_changed`, when the skwod's settings open, at launch
through `apply_retention`, and at most every 30 seconds with the channel list) and accepts it
only if it is signed by a device it trusts as the **pinned** owner's (the member-approval rule),
names this skwod with an empty object and a canonical allowed body, has a `seq` above the one
accepted (persisted in section `0xA8`), and is not dated more than 10 minutes ahead. The host can
withhold a newer policy (devices keep the older one) or stop serving it (devices keep obeying the
newest they accepted); it cannot roll back a device past what that device accepted. Two
consequences the owner should know (review 2026-12-08, open): withholding works in both
directions, so after the owner turns a short period off or lengthens it, a host that withholds
the new statement keeps devices that accepted the short one deleting by it; and the accepted
statements are not yet carried in the key backup or the device-link bundle, so a newly linked or
restored device has no floor and could be served an older statement the owner signed. Either way
the period applied is one the owner did sign for that skwod, counted on the device's own clock.

What a device deletes is decided by **its own** clock: each cached row records when this device
first stored it (`first_seen_at`, a cache column; rows already present take the time the column
was added), and a row goes once first-seen plus the period has passed, with its reactions and
what this device sent there and kept for resends (the core's own membership and security notices
stay). Only channels this device has **confirmed** in that skwod are purged or floored (opened
from the skwod's list, written in, created or joined through it), never on the host's listing,
so a host cannot file another skwod's channel under a shorter policy; a direct conversation never
is. Known gap (review 2026-12-08): a channel a member only reads and never confirms, such as the
feed for a member who never posts, is not purged on that device until it is confirmed; closing it
needs an owner-signed placement of the skwod's channels. The host's
`created_at` is used only to refuse **storing** a row that arrives already past the period
(history paging, a late catch-up): no more than the host withholding it. Invariant 8 holds: a
host that backdates rows cannot make a device delete what it holds. When a newly accepted policy
changes the period, the core writes one system row (`retention_changed`, text from the device)
into each confirmed channel of the skwod. Decrypted attachment files in the apps' caches already
expire within 24 hours, so a 1-day policy covers them.

Not defended: members who copy or screenshot before deletion; apps from before 0.58 (they keep
their copies until they update, and the setting says so); a device can keep a copy up to one
period longer than the host; a host keeping its own copy of the ciphertext, its snapshots and
backups until they roll over; notifications already shown. A host can also serve a message it
deleted again with a fresh `created_at`; the device then stores it once more for one more period
(it is still only what that member could already read).

**What the host learns (new).** The skwod's retention period, when the owner changed it and which
owner device signed (it must, to enforce it). Threads: nothing new (it already sees each
message's `reply_to_id`; it does not see `t`). Not: any message content.

## Post-quantum device identity (next version)

Every device gets a second, post-quantum identity next to its libsignal identity key: an
ML-DSA-65 signing key (FIPS 204) and an ML-KEM-1024 key (FIPS 203), both derived from one
32-byte seed that never leaves the device except inside its own encrypted state and key backup
(`skwod_crypto::pq`, engine `pq.rs`). The primitives are `libcrux-ml-dsa` and `libcrux-ml-kem`,
always through their portable implementations.

- **Binding.** The device signs `"skwod-pq-bind-v1" ‖ account ‖ identity key ‖ PQ key` with BOTH
  keys. A binding alone is not trust: it only says the holder of that identity key claims that
  PQ key.
- **Co-signatures.** Link signatures, member approvals, owner statements, bot approvals, the
  signed prekey, the last-resort Kyber prekey and each batch of one-time Kyber prekeys (a Merkle
  root, so a served one-time key carries a short path) get an ML-DSA twin over the same message
  plus both public keys (`skwod-cosign-v1`). EC signatures are unchanged, so older apps verify
  exactly what they did before.
- **Anchors.** A peer's PQ key is trusted only through an anchor, never through an EC signature:
  a v3 safety-number comparison (`Verified`), a link code that covered the key's id (`Code`), an
  announcement inside a session that already existed when this device got its own PQ key, or
  that this device started on a PQ-verified prekey bundle (`Session`), or first use from the
  host (`Directory`), taken only once the bundle's co-signatures verify under it. A key first
  seen in a host response never counts as more than `Directory`. A stronger source upgrades an
  anchor and may replace a `Directory` one; otherwise a different key offered with a valid
  binding for an anchored device is a mismatch (a bare id in a listing never is), and that
  device is not used for new sessions until the user decides. A `Verified` key is replaced only
  by comparing the v3 number again (it then covers the new key), or by a new key that arrived
  over an existing session or a link code.
- **No downgrade.** Once a device's key is anchored at `Session` strength or better (or it is
  this device's own key), a record from it counts only when BOTH signatures verify. The one
  exception is a record this device accepted on its EC signature while the signer had only a
  first-use anchor: its hash is remembered per signer (bounded per signer; a strongly anchored
  signer's entries are never evicted, and nothing is remembered for a signer with no anchor),
  so state taken before enrollment is not dropped.
  Nothing a signer says about itself relaxes this. A prekey bundle for a device that announced
  post-quantum prekeys must carry valid PQ co-signatures on the signed prekey and on the Kyber
  prekey served, and these flags only ever grow. A first-use anchor enforces co-signatures
  whenever one is present. Persisted PQ state carries a magic value and a version. A section
  that does not decode is kept byte for byte and fails closed: no record counts from a device
  that may have been anchored (its key appears in the unreadable bytes, or it is a sibling, a
  contact's device or a session peer), no new PQ identity is made, and new devices, identity
  changes and key changes are refused with a clear error (`pq_status().unreadable`), until the
  user repairs it (`pq_reset_unreadable`). It never costs the rest of the device state, and is
  never replaced by an empty one. A backup whose PQ sections do not decode is refused before
  anything is replaced. A link
  approval that carries PQ fields must verify: its co-signature under the key it sends always,
  and the code binding when present (only then is the linker anchored as `Code`; a QR pairing,
  where the new device offered no key, anchors nothing from it).
- **Rollout.** Additive: older apps and older hosts keep working; the apps show classical
  devices as needing an update. An older host does not relay link co-signatures, so while this
  device's own host has never taken its PQ key (it answered that it has no such route), an
  EC-only link signature in a device listing still counts, but only from a linker with at most
  a first-use anchor: a linker anchored at `Session` or stronger, and this device itself,
  always need both halves. A host that took the key once stays a PQ host for that device, and
  a host that refuses the key (409) is an error, never taken for an older host. Anchors are
  one slot per device (the top of `engine/pq.rs`), and a conflicting offer lives in that slot.
  A slot is made only for a device of this account or of a contact that is listed (or being
  linked here), at most 16 per account, so the store is bounded by the people this device knows;
  nothing is evicted across accounts. A device past its account's limit is not anchored and
  messaging it fails closed. A device no longer being listed never removes trust it proved:
  maintenance shrinks a first-use slot of such a device to a tombstone (that it had a PQ key,
  and its flags) when the device proved something a host cannot fake (vouched for by its
  account, or anchored from a session, a link code or a compared number; flags alone prove
  nothing),
  so listing it again never makes it classical. Those tombstones are never evicted; they are
  bounded by what the account's owner signed. A host-only entry (a held device nobody vouched
  for, never confirmed) gets no tombstone, and the oldest host-only entries of the same account
  make room for its new devices; dropping them weakens nothing the owner signed. A slot or
  tombstone is otherwise deleted only for a device its owner removed with a signed removal, or
  by the user's reset (of unreadable state, or of one contact's keys; that reset keeps the
  session, code and verified keys of devices the contact still vouches for and lists). Making
  room is planned as a dry run and carried out only after every other check, the classical
  verification included, has passed: a refusal never leaves a contact verified or drops a key.
  **Accepted tradeoff:** an account whose proved slots and tombstones reach 64 gets its new
  devices refused with a clear error. Only that account's own devices and owner can bring it
  there, it fails closed for that contact alone, and the apps then offer "Reset this contact's
  security keys" (`pq_reset_contact`, after a confirmation), after which that contact's devices
  are first-use again and the safety number should be compared again. A downgrade is never the
  answer to a full budget. Nothing the host says removes or weakens a requirement a device or
  its owner proved: a session, code or verified slot is never pruned or shrunk, so its
  device, listed again, still needs both halves. The anchors section moved to layout 2 (the
  conflict inside the slot); layout 1 is migrated on load. A later build turns on the cutover (`PQ_REQUIRED`) and hosts
  get `SKWOD_PQ_REQUIRED`, off by default.
- **Safety numbers v3** cover each device's identity key AND PQ key (`skwod-safety:3:`); they are
  offered once every device on both sides has a PQ key. Only a v3 comparison makes a key
  `Verified`. While this device holds a PQ key, anchor or conflict for one of a contact's current
  devices, the classical number never verifies them (`verify_contact` refuses), and a scanned code that matches only
  the classical number is reported as "their app shows the older number", never as a match.
- **Residual.** A key announced in a session that was not end-to-end with the real device when
  this device got its PQ key still gets `Session` strength, and `Directory` anchors are trust on
  first use.
  Comparing the v3 safety number is the check that holds in both cases.
- **Not yet in this version:** the KEM-based proof for sessions started by the other side, the
  per-author hash chain and checkpoints for channel messages, and co-signatures on device
  operations and sibling read markers. Their primitives are in `skwod_crypto::pq`.

## Post-quantum server identity (next version)

Each server holds an ML-DSA-65 instance key next to its Ed25519 instance key: a
`skwod_crypto::pq::PqSecret` generated on first start and kept with the server's other secrets
(`instance_secrets`, a versioned record; one that does not decode stops the server instead of
being replaced). Its id (`SHA-256` of the tagged key, base32 in links) is what apps pin.

- **Co-signatures.** The sealed-sender root binding, the signed address record, owner
  attestations, the instance-owner record and origin-bound proofs carry a `pq_signature` next to
  the Ed25519 `signature` (`skwod-cosign-v1` over the same message and the Ed25519 key). Older
  apps ignore the field.
- **Host proof on every p2p connection.** Before a connection carries any request, the app sends
  a fresh nonce; the host signs `"skwod-pq-host-v1" ‖ "tls-exporter" ‖ nonce ‖ exporter ‖ node
  id` with its ML-DSA key, where `exporter` is the TLS exporter of that QUIC connection (label
  `EXPORTER-skwod-pq-host-v1`, the nonce as context). Both ends compute it from their own TLS
  session, so the proof verifies only on the connection it was made on. With a key pinned for
  the host, a connection without a valid proof by that key is closed before anything (a
  session token included) is sent on it, re-dials and the anonymous connections alike. Without
  a pin, a host that offers no proof (an older server) is allowed and shown as "server not
  post-quantum"; a proof that does not verify is refused either way.
- **https.** The apps check the post-quantum half wherever they prove an https address (a
  host's fallback address, a moved address, address records) with the host's stored pin. A
  classic https skwod has no post-quantum pin (none is made from an https proof alone), so its
  check stays the Ed25519 one. Over https the post-quantum half of `/api/instance/prove` is
  bound to the origin only (`"origin"` in the signed message), not to the TLS session: TLS ends at whatever fronts
  the server. It proves the pinned key holder vouches for that address (a moved address, an
  address record), not that the connection reaches it. Channel binding for https needs the
  server to terminate TLS itself; it does not yet.
- **Pins.** Sources, strongest first: an invite's `q=` or a v2 pairing code
  (`skwod-pair:2:`), the skwod owner's endorsement, the first proof seen (trust on first use).
  A pin is stored only for a key the host has proven on a connection: a key from an invite or
  pairing code is proven on a private session that no other dial shares, joins or adopts, and
  kept nowhere else, so a bad link cannot block a host for good. Every session the app uses for
  a host with a stored pin must have proven that pin. A weaker source never changes a pin, and an invite or a first proof never
  replaces a pinned key with a different one: the app blocks the host and tells the person. The
  ways out are a confirmed "forget this host's key", or pairing again from another device, which
  replaces the key only once the host has proven it on that pairing's connection and the pairing
  fully succeeded (join confirmed, emoji matched, approved). A stored pin that
  does not read blocks too. Within a session the pin latches: the first key the host proves is
  required on every later connection of that session (re-dials included), and a different key
  or no proof is refused. With a pin set on a workspace, the engine also requires the post-quantum
  co-signature on the root binding, owner attestations and the instance-owner record.
- **Cross-checks over sessions.** Each device tells the devices it holds sessions with (its
  own and its contacts') which PQ key it pinned for the server (`HostPqKey`, sent from key
  maintenance). A device that owns a space adds its ML-DSA co-signature of
  `"skwod-pq-instance-endorse-v1" ‖ Ed25519 instance key ‖ key id ‖ account` (framed). A report counts only from a
  device whose own PQ key is anchored here from a session or better, and only for this server.
  Nothing is ever pinned from a report. The same key, endorsed by a space owner this device
  pinned itself (not one only the server named) with a valid signature, raises the pin's
  source to "owner". A different key blocks only when it comes from one of the account's own
  verified devices, or with a valid endorsement of that key by such an owner: the engine accepts
  nothing under the pin, and the app closes the host's connections and shows the changed-key
  screen. From any other member it is a warning, shown once, and nothing is blocked. Either way
  the person can keep the pinned key, so a report never forces a new first use: the pin and
  everything accepted under it stay. A warning is dismissed for exactly the report shown (that
  member, that other key), which is then not shown again; a dismissed warning never hides a
  blocking report. A blocking report is resolved only from the confirmed block screen, for
  exactly the report shown there, and is never suppressed: sent again, it blocks again.
  Forgetting the key or pairing again also clears it. Reports and dismissals, like the pin, are kept with the engine state in
  versioned sections. As with the PQ identity and anchors, a section that does not read is kept
  byte for byte without costing the rest of the device state: the host's post-quantum checks
  then fail closed (`pq_status().unreadable`) until the user repairs it (`pq_reset_unreadable`),
  after which a pin stays required until the app sets its stored pin again.
- **Address beacon.** Next to the `skwod-addr` note (unchanged, for older readers), a host can
  publish a `skwod-addr-pq` note whose sealed content is the address and the PQ key id. Its tag
  is in the signed event id and its content has its own AEAD label, so neither note passes for
  the other. A reader follows the newest note, refuses a `skwod-addr-pq` note naming another key
  than its pin, and then makes the address prove the pinned keys (both, with a PQ pin). The key
  id in a note is never pinned.
- **Recovery verifier.** A second recovery proof key, ML-DSA-65, is derived from the backup key
  (`HKDF(backup_key, "skwod-recovery-auth-v2")` as the seed). Its public half is uploaded with
  the backup, outside the device proof (older servers recompute that payload without it), and
  signed by both recovery proof keys, so only the holder of the backup key can attach it. The
  server keeps it on the same key row as the classical verifier. A restore sends both halves
  over the same nonce. A PQ half that does not hold is refused. Without one, the classical
  proof still counts unless the host sets `SKWOD_PQ_REQUIRED`, which also refuses backups
  without the PQ verifier. An existing backup gets its PQ verifier at its next upload.
- **Rollout.** Additive. Older apps never ask for the proof and keep working; new apps keep
  working against older servers and show "server not post-quantum". The pairing code stays v1
  until the cutover, because older apps refuse v2.
- **Residual.** A member that pins on first use trusts whatever answered that first connection.
  The invite's `q=` and the v2 pairing code remove that window for new members.
- **Not yet in this version:** channel binding for https.

## Post-quantum mailbox layer (next version)

Sealed Sender v1 hides who sent an envelope behind an X25519 key agreement only, and the
link bundle a new device receives is encrypted to its identity key with X25519 only. Both get a
post-quantum layer (`skwod_crypto::mailbox`, engine `mailbox.rs`; `link.rs` for the bundle).

- **Mailbox keys.** Every device publishes, next to its delivery key, a fresh ML-KEM-1024 key
  (FIPS 203), generated at random (never derived from another key). The record (version, key
  id, creation time, public key) is signed by the device's identity key and co-signed by its
  ML-DSA identity key (`skwod-mailbox-key-v1`, the co-signature as in "Post-quantum device
  identity"). The host takes one only from the device itself (device proof), only when it
  already holds that device's post-quantum key, and only when both signatures verify. The
  private half is saved before the key is published.
- **Rotation and deletion.** A new key is published weekly. A replaced key's private half is
  kept 31 days and then deleted from the device. The host takes a wrapped deposit only under the
  device's current key (a wrap to a replaced one is answered "gone" and the sender looks the key
  up again) and keeps undelivered mail for 30 days, so nothing wrapped to a replaced key is
  still waiting once it is deleted. A device
  that does not rotate (offline, or on a host without mailbox keys) keeps its current key.
- **Key backup and restore.** The key backup carries the device's unexpired mailbox keys and
  the marks below, and is uploaded again after each new key. It is sealed under the recovery
  key with ChaCha20-Poly1305 (symmetric only, no EC). A restore takes the keys back as replaced
  keys, so it still opens mail wrapped to them, and publishes a fresh key at once (the host
  drops the device's key when the device moves). The trade: until the backup is next uploaded,
  the stored backup still holds keys the device has deleted, so whoever has a copy of that
  backup and the recovery key can unwrap envelopes recorded under them (the sender; the
  content stays under its session). Without this, mail waiting for a lost device would be
  dropped on the restored one with no way to tell its sender.
- **The wrap (`skwod-pq-seal-v1`).** `magic ‖ version ‖ key id ‖ ML-KEM ciphertext ‖
  ChaCha20-Poly1305(key = HKDF(shared secret, header, recipient, ciphertext), aad = header ‖
  recipient device ‖ its identity key, the v1 envelope)`. It adds 1,604 bytes per envelope.
  The recipient unwraps, then opens the v1 envelope exactly as before: ML-KEM outside, X25519
  inside. A blob that starts with the wrap's magic is unwrapped or dropped; it is never opened
  as an unwrapped envelope. Mail wrapped to a key the device no longer has is dropped without a
  sender to ask again (there is none to see).
- **When a sender wraps.** Whenever the recipient device has shown a mailbox key whose two
  signatures verify, the EC one under the identity key this device pinned for it and the ML-DSA
  one under the post-quantum key this device anchored for it (never under a key served with the
  record). A device with no anchor yet (it started the session, so this device never fetched its
  bundle) has its post-quantum key anchored from the host's directory when a record for it
  arrives, checked against its EC binding. That anchor protects against recording now and
  decrypting later; against a host that can forge EC signatures in real time it is only as good
  as EC, until a stronger anchor (link code, verification) replaces it. From then on that device is marked, by identity key, in this device's encrypted state:
  every envelope to it is wrapped. A host that stops listing the key, serves an older one, one
  co-signed by another key or an EC-only one changes nothing (the recorded key is used). If the
  recorded key stops verifying (its device's post-quantum anchor changed), or the lookup fails
  (an error rather than an answer) while no key is recorded, the send fails; it never falls back
  to an unwrapped envelope. "No such route" and "not served to you" count as "none".
  This failure is never silent. When a message skips a device because its recorded key can't
  be confirmed, or because the host refuses that key and has no newer one (for example, the
  device was restored onto an older app), the sender sees it in the conversation, with the
  device named: "This device of Name's needs the latest Skwod. Your message was not sent to it."
  A message that reached no device fails at once, without silent retries. A message that reached
  other devices stays owed to this one, like any undelivered device: it arrives if the device
  shows a key that verifies again. Those retries add no further rows. When this device's own
  stored section is unreadable, the send fails with a different reason (this device needs its
  repair) and no other device is blamed.
  A device that never showed a valid key (an older app, a device whose post-quantum key this
  device has not anchored, or an older host) gets unwrapped envelopes, as before. Marks are never
  evicted while their device is one this device sends to; the state section is versioned, and a
  section that does not decode is kept aside byte for byte (as the post-quantum sections are):
  until the user's repair, no device that may be marked is sent to and no new key is published.
- **Host side.** Deposits stay credential-free and the mailbox stores the wrapped blob as it
  stores any envelope. During the rollout wrapped and unwrapped deposits are both accepted.
  `SKWOD_PQ_SEAL_REQUIRED=1` (off by default) refuses, with 426, an unwrapped deposit for a device
  that has published a mailbox key; devices without one still receive unwrapped mail. A device
  that moves to a new install (restore, re-key) starts without a mailbox key.
- **Link bundle v3.** The new device's request already binds its post-quantum key (which holds
  an ML-KEM-1024 key) to the link code. A linker that verified that binding encapsulates to it,
  and the bundle key is `HKDF(salt = MAC under the code over the account, both identity keys,
  both post-quantum key ids, the ephemeral key and the ciphertext, X25519 secret ‖ ML-KEM
  secret)`. The new device accepts only a v3 bundle from a linker whose approval verified as
  post-quantum, and never reads a v3 bundle as v2. A new device that offers no post-quantum key
  (an older app), and QR pairing in this version (its request carries no post-quantum key yet),
  still get the classical v2 bundle. Like the
  older-app case, this is decided by what the two devices see: a host that strips every
  post-quantum field from both the link request and the approval makes the link look like one
  between older apps, and the bundle is v2. Its key still needs the link code, which the host
  never sees; recording it to break X25519 later also means guessing the code. Requiring v3
  would lock older apps out of linking and comes with the later cutover.
- **What this does not change.**
  - **Network address and timing.** The host still sees where a deposit came from and when,
    and can correlate it with the depositor's signed-in requests ("Metadata" above, gap 3
    below). Fetching a device's mailbox key is one more signed-in request before a deposit; it
    happens at most every 12 hours per device, and it counts like the device lookups already
    there (it ends the anonymous window).
  - **Channel posts** are not sealed-sender (gap 1); this layer covers pairwise mail only.
  - **The social graph** the host keeps (gap 2) is unchanged.
  - **Tor.** Tor's circuit handshake is classical; lookups made over Tor are protected
    against a network observer only classically.
  - **Envelopes already stored** (up to 30 days of mail deposited before both sides
    updated) keep only their X25519 layer.

## Post-quantum session proof (next version)

A libsignal session is set up with X3DH/PQXDH and is authenticated by the identity keys alone:
with EC taken as broken, anyone can open a PreKey session as any device whose identity key they
know, and the Kyber prekey in it only protects confidentiality. Each session with a device whose
post-quantum key this device has anchored ("Post-quantum device identity") is therefore bound to
that key before anything on it counts (`skwod_crypto::pq::SessionChallenge`, engine
`session_pq.rs`, engine-state section `0xB3`).

- **The challenge.** The side that has not confirmed the peer on a session sends `PqChallenge`
  on it: an ML-KEM-1024 encapsulation to the peer's anchored key, naming the session by the
  SHA-256 of its base key. The peer answers `PqProof` only for a session it recorded, only when
  the challenge arrived on that very session, and on that session: an HMAC-SHA-256, under a key
  derived from the encapsulated secret, over a transcript of the base key, who started the
  session and who took it (addresses and identity keys), both post-quantum key ids, the
  ciphertext and the responder's Kyber prekey. The challenger acts on a proof only when it
  arrives on the session it names; a wrong one fails that session and no other. Either side
  could have computed the MAC, so it proves nothing to a third party.
- **Which session.** A peer can have several sessions here at once (both sides started one, or one
  was retired by a send), and libsignal opens a message on whichever it belongs to. The device
  works out which one that was from the stored record, before and after (`session_slots.rs`), and
  a challenge or proof travels on the session it is about, current or not; if there is any doubt,
  the message counts as arriving on no known session. (Until build 79 every message was taken to
  be on the current one: a proof on another was ignored and what it would have released was lost,
  and content on an unproven session could pass as the proven one's.) What is on file about a
  session ends with it: a new session under a base key used before starts unproven.
- **Who confirms whom.** The responder of a new session always confirms the initiator. The
  initiator is confirmed by the bundle itself: a bundle for an anchored device must be
  co-signed under the anchored key, or no session is set up (the send fails and says so). A
  session set up while the peer had no anchored key ("classical", an older app) is used as
  before; once the peer's key is anchored it is challenged, nothing is held, and nothing new is
  sent on it: the next send sets up a fresh session from the co-signed bundle.
- **Until a proof.** What arrives on an unconfirmed session is held: kept in the encrypted state,
  not shown, not acted on (key hand-offs included). The conversation says "Waiting to confirm
  Name's device…" (`session_confirming`). Nothing but a challenge or a proof is sent on it. A
  proof releases what was held, in order. No proof after a day: the user is told
  (`session_unconfirmed`); none within three days, or a wrong one: what was held is dropped, the
  session is retired and the user is told.
  Latency: the first message on a session the sender started waits for the sender's device to
  see the challenge and answer it, one sync each way (the app, or the notification extension,
  which answers challenges but makes no keys). If the sender's device goes offline right after
  sending, the message stays held until that device next syncs (at most three days, then it is
  dropped as above). Older apps (build 76 and before) have no post-quantum key, so their
  sessions are classical and never wait; every build that publishes a post-quantum key also
  answers challenges.
- **Budget.** Each peer account has its own share of what may be held (64 messages, 256 KiB),
  and each session its own part of that share (16 messages, 64 KiB), so one unproven session
  cannot use up its account's share; in all at most 4,096 messages and 16 MiB. Past a session's
  part or its account's share a new message is refused and the user told once
  (`session_hold_full`); nothing held is evicted, no session is failed for it (its proof may
  still come and release what it holds), and other peers are not affected. A proven session
  holds nothing, so a proof never needs room taken from other sessions.
  Tradeoff: someone who can open sessions as a contact's device (with EC taken as broken, the
  host or a member could try) can fill that account's share with content that never proves,
  and the genuine device's newest messages are then refused until the impostor sessions fail
  (three days) or the genuine one proves. That is a delay, with a notice, never a silent
  downgrade: nothing unproven is ever shown. Refusing the new message instead of evicting is
  deliberate, so a flood cannot push out what arrived first.
- **Sessions from before this version.** A session that existed when this version first ran is
  "grandfathered": challenged when the peer's key is anchored, with nothing held, for 30 days or
  until the app is updated again; from then on it is treated like any unproven session. Two
  sides that hold such a session differently (one recorded it, the other did not) confirm it in
  a legacy form of the transcript, with the addresses in a fixed order and no prekey. That form
  is accepted only where it cannot be used to relay a proof: never for a session the peer
  started while its key was anchored here (with roles and prekey left out, a challenge for one
  session could otherwise be answered on another the impostor started with the same base key).
- **Fail closed.** The section is versioned; one that does not decode is kept aside byte for byte,
  reported as unreadable (`pq_status`) and never replaced by defaults: until the user's repair no
  session with a peer that may be anchored is treated as proven and no challenge is answered. An
  older app neither sends nor answers challenges: a session with it stays classical and its
  messages are not held (it has no anchored key).
- **What it does not do.** It does not make the session's ratchet post-quantum beyond what
  PQXDH/SPQR already give, and it does not hide anything from the host. A peer whose key is
  anchored only from the host's directory (first use) is confirmed against that key: as strong
  as the anchor.

## Post-quantum device-operation co-signatures (next version)

Every request a device authorizes with its identity key (the `x-skwod-device-proof` header:
removing a device, renaming, binding a session, rotating and replenishing prekeys, publishing a
mailbox key, a re-key, owner statements, and the rest) also carries an ML-DSA-65 co-signature of
the same device-operation message (`x-skwod-device-pq-proof`), and a pair claim carries one in
its body. The host requires it, and checks it under the post-quantum key it holds for the signing
device, whenever it holds one; for a device with none (an older app) it is not looked at. A
device's post-quantum key, once held, is never cleared or replaced by anything an EC signature
alone authorizes: a re-key without a post-quantum key is refused (409 `pq_identity_required`),
and replacing the key takes a device proof co-signed under the key on record. The cost: a device
that has lost its post-quantum seed can no longer authorize device operations; it is removed and
linked again. Bot sign-in keeps its own EC proof (a bot has no post-quantum identity yet).

Records signed before their device had a post-quantum key (member approvals, owner statements,
bot approvals stored with no `pq_signature`) are co-signed after the fact by the SAME device,
once it has one. With EC taken as broken, a record that verifies under the device's EC key
proves nothing about who made it, so the core co-signs only what its own state says it did,
dated before its PQ key existed: an approval of someone this device holds as let in by this
account; the bot approval it verified and holds for that bot; the `bots` owner statement it
holds as the newest. Other owner-statement kinds are not kept in a form to compare with; they
are co-signed when next made. It sends `POST /api/pq/cosign-record`. The host
adds the co-signature only to a record that has none, only from a session bound to the signing
device, and only after checking the stored EC signature over the rebuilt message under that
device's identity key and the co-signature under its stored PQ key. Nothing else in the record
changes, so this cannot alter what it says. A record whose signing device is gone (replaced,
removed) stays EC-only; readers treat it as before (accepted only where the signer is not yet
strongly anchored). Bot login keeps its EC proof: the bot device has no PQ identity yet.

## Channel authorship integrity (next version)

A channel message is sealed under its author device's sender key and signed with an EC key.
Every member holds every sender key of the channel, so with EC taken as broken a member could
make a message that opens as another author's; and the host decides which rows a reader is served
and in what order. Channel authorship integrity binds what a reader sees to what the author device
says it wrote, under its ML-DSA key (`core/skwod-sync/src/engine/chanchain.rs`).

- **Ledger.** Each author device keeps, per channel, a ledger of every body it seals: the
  message id, SHA-256 of exactly the sealed body (which carries the id, reply target and edit
  flag), and the sender-key distribution and iteration it was sealed at. An entry is made as the
  body is sealed (an *attempt*: a retry whose first try was stored, or a crash before the
  answer, is still listed) and marked a *post* or an *edit* once the server took it. The entries
  are chained (`skwod_crypto::pq::chain_next`, keyed to the channel, the author device and the
  ledger's incarnation, a counter that only grows and is signed in every checkpoint). A ledger
  that starts over after a repair or a restore is a new incarnation: readers take it when it
  starts from the start (sequence 1, the chain's start value) and otherwise count it as a break;
  a checkpoint of an older incarnation than one already seen is never taken.
- **Checkpoints.** After 16 entries, or 10 minutes after the oldest unlisted one (checked at the
  next send and at every sync), the device posts a checkpoint: the entries since the last one,
  the previous head, and an ML-DSA-65 signature over channel, account, device, EC identity key,
  last sequence number and the new head. It travels as an ordinary channel message with the body
  `\u{2}skwod/game|pqc1:<base64>`: a kind every build since 0.56 files apart from the
  conversation, never notifies about, and whose game decoders skip non-JSON. This build reads it
  and never passes it on.
- **Reading.** A message is recorded under the row it was served as, and the author device,
  only once its sealed body names that row; another device's read never replaces it.
  Messages found not as written are kept in sets of their own, never evicted with the reads
  (which go oldest first): one for content (altered, inserted) and one for place (removed,
  reordered), 32 per channel each, so one kind cannot push the other out. A flag is never
  dropped to make room: past the bound the author device's whole view in that channel is marked,
  and every message read from it there reads `mismatch`. The user's reset of a channel's checks
  (`reset_channel_integrity`, behind a confirmation in the app) keeps every mark already raised. The reset forgets each author device's place in its chain in that channel and what its checkpoints listed,
  and makes the view unsure: its next checkpoint is taken afresh, as on joining, and nothing from that device there
  confirms until a full verified one is taken. That is the way out of a break or an unsure view. Tradeoff: a host
  that withheld checkpoints can have the reader trust the chain again from the one it serves next, but only after
  the user has seen the warning and chosen to reset, and without clearing anything already marked. A checkpoint counts only if it verifies under the PQ key the reader
  anchored for that author device. It must continue the last one taken (sequence and previous head): a gap
  means one was withheld. Then:
  - a message read at a listed sender-key position with another id or hash is **altered**;
  - a message at a sender-key position the checkpoints cover but not listed there is
    **inserted** (positions below what the reader still keeps are not judged);
  - a listed post served only as a row another author device wrote is **altered** too;
  - a listed post the host left out between two it served, in a page of rows as written (a
    tombstone is served, so a visible deletion is not a removal; a catch-up page of changed rows
    is not judged) is **removed**;
  - listed posts served out of their written order are **reordered**.

  In a page the host's author fields decide nothing. A row's author is the device decryption
  confirmed, on this page or when this device first read that id; every other row (another
  author's, a tombstone, one without author fields) still counts as a position.

  Any of these raises `channel_unconfirmed` once per author device and channel (a row in the
  channel) and marks the messages concerned `mismatch` (`channel_message_integrity`). A message no
  checkpoint covers yet reads `unconfirmed`; one whose author device has no anchored PQ key reads
  `classical` (as before).
- **Sending.** A checkpoint that fails to go out is tried again with a growing delay (10 minutes,
  doubling, at most a day); after eight failures in a row the ledger for that channel is
  dropped (this device can no longer post there).
- **State.** The chain data are rows of their own in the encrypted cache (table `chain_rows`,
  cache schema v3; additive, so a build on v2 opens the file and ignores it): one per own
  ledger, author view, read, and channel's flags. Keys are length-prefixed parts, and an id
  holding the in-memory separator is never recorded. Bounded: 64 channels, 256 messages read
  per channel, 256 author devices, 128 listed entries per author device. Rows are written only
  when they change, in the same transaction as the engine state; a save writes engine-state
  section `0xB4` (magic `SKCC`, version 1; 11 bytes in ordinary use) and the rows that changed
  (a read about 0.3 KB, a checkpoint taken about 14 KB, a post at most about 11 KB). With every
  row carried in the state instead, 10 busy channels with 5 authors each would cost about
  1.5 MB per save (8.5 MB at the bounds), measured. On the iOS simulator (debug build, through
  the encrypted cache, those 10 channels' rows stored) a save with nothing new in the chain
  took a median 0.2 ms, after a read 1.3–1.6 ms, after a checkpoint taken 1.1–1.3 ms; the same
  rows carried in the state cost 25–165 ms per save. The section records how many rows the
  store holds: a different count when they are loaded (rows went missing) or a row that does
  not decode makes them unreadable. Rows are then kept byte for byte, reported through
  `pq_status().unreadable`, confirm nothing and record nothing until the user's repair
  (`pq_reset_unreadable`). A section that does not decode is treated the same way. If an
  older build rewrote the state without the section, the rows are taken as they are.
- **Notification extension.** It never loads or writes the rows. It verifies each checkpoint
  it opens under the author device's anchored PQ key; one that does not verify takes no room.
  For each verified one it keeps its summary (incarnation, first and last sequence number,
  previous head, head; about 90 bytes; contiguous summaries are merged, 8 apart per device),
  and its text while that author device's own share has room (4 texts, 16 KB; 16 devices with
  texts). No device's checkpoints or reads count against another's share. Reads it opened
  have a budget of their own (32 per channel, 12 channels); a read not kept is never judged
  (`unconfirmed`). The section's largest is about 540 KB. The app takes in what was kept when
  it next loads the rows: checkpoints in order per device, then reads. A full checkpoint is
  taken as usual. A summary moves the view to its end under the same continuity rule (same
  incarnation, sequence number and previous head must follow exactly; older incarnations are
  ignored; a new one must start from the start). It lists nothing, so the view is unsure and
  the user is told (`channel_unsure`, a row in the channel). Until the next full checkpoint,
  nothing read from that device there confirms. Any gap is still a break.

Limits (tradeoffs, not bugs):
- Messages since an author's last checkpoint are `unconfirmed`, not checked. A host can delay a
  checkpoint; it cannot make a forged message read `confirmed`. An author who stops posting
  leaves their last messages unconfirmed until their next sync posts the checkpoint.
- Removal and reordering are judged within one page as served. A host that serves a short page
  is not caught by that page alone; the next checkpoint still lists what was left out.
- A reader that joins mid-chain accepts the first checkpoint it sees as the start; the chain is
  checked from there on.
- Channel-owner checkpoints (one signature over the whole channel order) are not part of this
  change: ordering across authors is not covered, only each author's own order.
- Checkpoints take ordinary channel rows on the server (about one per 16 messages per author).

## Remaining gaps versus Signal

Stated plainly; none of these is hidden by the design above.

1. **Channel messages are not sealed-sender.** They are posted with the author's account and
   device id so the server can enforce permissions, edits, deletes, bans and moderation. The server
   therefore knows who posted in which channel and when (never what). Signal's groups hide this.
2. **The server knows the social graph.** Server membership, channel structure, DM conversation
   records, reactions (by user), read states and presence are server-visible by design here.
   Signal's server knows almost none of this (private groups, sealed sender, no contact graph).
3. **IP addresses.** Sealed deposits hide the account, not the network address; a server can
   correlate a deposit with an authenticated request from the same IP. Signal has the same
   limitation without a proxy; Skwod does not yet route deposits over Tor.
4. **No enclave-backed anything.** No SVR (hence passphrase-only backup), no private contact
   discovery (not needed: there is no phone-number discovery), no key transparency log that
   clients audit — a malicious server can serve a wrong identity key for a *new* contact or a
   contact's *new* device, and the defence is the safety number and the "new device" notice.
5. **Per-device identities.** Signal has one identity key per account shared by linked devices;
   Skwod has one per device, so a safety number verifies a device pair and a contact adding a
   device shows as "new device" rather than being covered by an existing verification. Contacts
   DO verify link signatures (`skwod-sync/src/engine/trust.rs`): a new device of a known contact
   is accepted only when a device they already trust **and that the same directory listing
   still names** signed it. A device that is absent from the listing is treated exactly like a
   removed one, in the very listing where it first goes missing: otherwise a host working with
   whoever holds a discarded device's key could drop the old row and list a new device "linked
   by" it in one answer. Such a device is held and flagged (`unverified_contact_device`). The
   cost: a contact who first looks after an honest "link the new phone, remove the old one" sees
   the new phone as unvouched until another live device links it or the contact is verified
   again. First sight of a contact is still trust-on-first-use. This is never silent: a send
   that would reach no device of the recipient fails with a reason (`IdentityChanged`), for
   contacts the user never verified too — the engine has no pairwise send that returns
   success having reached nobody. (Carrying the vanished device's signature forward was
   considered and not done: the signature is genuine in both the honest and the stolen-key
   case and carries no time, so a contact who had not yet seen the removal cannot tell them
   apart; blocking with a visible reason asks the user instead of guessing.)
6. **No history sync to a newly linked device**, no disappearing messages, no message
   retry/resend receipts (a failed session is reset, the lost message is not re-requested).
7. **Sealed Sender v1 only** (one envelope per recipient device). Fine at this group size; it
   means delivery cost grows with devices. (Next version: each envelope can be wrapped under the recipient's
   post-quantum mailbox key, "Post-quantum mailbox layer", which adds 1,604 bytes to it.)
8. **Decrypted attachments are cached as files** while they are being viewed, not re-encrypted at
   rest like Signal's attachment store. On Apple platforms the copies live in a backup-excluded
   cache folder, under `NSFileProtectionComplete` on iOS (owner-only permissions on macOS, where
   at-rest protection is FileVault's), are removed at every launch, on sign-out, and after a day.
9. **macOS data-protection keychain needs a properly signed build.** The Mac app keeps its secrets
   in the data-protection keychain (`kSecUseDataProtectionKeychain`) when the build carries the
   `keychain-access-groups` entitlement; a locally built, unsigned copy cannot, falls back to the
   login keychain, and says so under Profile → Encryption.
10. **Voice key rotation is polled** (2 s): a participant who leaves can decrypt for up to that
    long afterwards, and the SFU (LiveKit) sees who is in a call and when.
11. **Not audited as integrated**, and no reproducible builds.
12. **The last-resort key's replay memory is bounded per sender.** One sender may start at most
    64 sessions on one last-resort key pair; past that it is refused on its own (its one-time-key
    sessions still work) and nobody else is affected. When many senders have used a pair the
    device rotates it early, at most once an hour.
13. **Channel sender-key distribution ids are bound first come, first served.** A member who gets
    another member's distribution id onto a device first (with the host delaying the real one)
    keeps that member's key from binding until they rotate. It costs readability, not
    confidentiality.
14. **One-time prekeys can be drained by a contact.** Anyone allowed to contact a device may
    fetch 60 bundles an hour for it, so an offline device's 100 one-time keys can be used up in
    two hours. Sessions started after that use the signed prekey and the last-resort Kyber key
    — still PQXDH, without the one-time-key contribution. This is the same class of weakness
    Signal has, and since build 45 only accounts that share a server with the device's owner
    (never an account in the waiting room) can do it.
15. **Who may read a private channel is the host's word** (next version). Channel keys go only to
    the readers the host lists, intersected with the members this device admitted; the host can
    still list an admitted member who should not read a channel, or leave out one who should. See
    "Who holds a channel's key" and its proposed follow-up.

## Who holds a channel's key (next version)

**The problem this fixes.** Up to this version a sender handed its key for a channel to every
device of every member of the skwod (`member-devices?server_id=…`). The core never asked whether
the channel was private, so every member held every private channel's key, and a private channel
was kept private only by the host refusing to serve its ciphertext to non-readers. A host that
served it anyway, a leaked backup of the host, or a member who once had access and kept a copy of
the database could read it.

**What happens now.** A sender asks the host for the devices of the channel's **readers**
(`member-devices?server_id=…&channel_id=…&need=read`, `Engine::fetch_channel_devices`). The host
answers with the members who hold Read Messages in that channel by exactly the rule its message
route applies (`structure::channel_audience` → `effective_permissions`: owner, ADMINISTRATOR,
roles, role and user overrides), and only to a caller who is a reader itself — a member who
cannot read a private channel learns nothing about who can. That list then goes through the same
client-side gates as before (`Engine::admit`: the roster of signed approvals, chain-verified
devices, the "joined" row before the first key), so the key reaches **readers ∩ admitted
members**. The pieces:

- **Losing access rotates.** Each send re-reads the readers. A device that holds the current key
  and is no longer listed — kicked, banned, its role changed, an override added, a block — makes
  the next send mint a fresh key that it does not get (`membership_rotation_needed`). A member who
  only lost the channel stays on the roster and keeps every other channel. If the member list
  cannot be read at that moment, the send fails and is retried; nobody is struck off on a failed
  request.
- **Regaining access** hands over the key current at that moment. libsignal cannot derive
  earlier chain keys from it, so nothing sent while they could not read opens; and a retry
  request (`on_retry_request`) is answered only from the moment they were keyed again (the old
  key time is forgotten on rotation), never with messages from their time out. Being newly given
  access to a channel they never had shows "X joined" in that channel before the key goes out, as
  for a new member; getting back a channel this device already keyed them in is silent (and so is
  a channel this device keyed them in before this version, when every member was keyed).
- **History for a newly granted reader** is what any new reader gets: messages from the moment
  each sender keys them. There is no channel history transfer (`docs/HISTORY-TRANSFER.md` is for
  one's own new devices only).
- **Voice.** Per-call voice keys go to who may join the channel's call (`need=voice`: Connect in
  that channel, the same gate as the voice token), intersected with the call's participants and
  the roster. Not Read: someone the host lets into the call must be able to hear it. `need=voice`
  is refused (400) on any channel that is not a voice channel, the same as the voice token.
- **Who may ask for the readers.** A reader, and a member the channel itself **explicitly**
  allows to send without reading (an override on that channel allowing Send: a deliberate
  send-only "drop box"). Posting means encrypting to the readers, so such a sender has to know
  their devices; it never gets the channel's key and sees nothing sent there. Send inherited from
  the server's roles does not count, so a channel made private by denying Read alone does not
  show its readers to the members it hides from.
- **Own devices** are the same account, so they are readers exactly when the user is; only
  verified siblings count, as before. **DMs and group DMs** never used this path and are
  unchanged. There are no threads: a reply is a message of the channel.
- **Receiving.** A sender key for channel C is accepted from any member this device accepts
  (`accepted_speaker`), whether or not the host says they may read C. Deciding that on the host's
  word would hand the host a lever to make an honest sender unreadable, and protect nothing:
  holding someone else's key discloses nothing of ours, and who may post is enforced where the
  post is stored.
- **Bots, later.** The host-side filter (`ChannelAudience`, a fixed set the host chooses, never a
  bitmask from the client) is the one place a narrower grant plugs in.

**What is now enforced cryptographically.** A sender that runs this version never encrypts a
channel key to a device the host does not list as a reader, nor to a device its roster and trust
gates refuse. A member who can't read a private channel holds no key for it from such a sender,
so the message ciphertext is useless to them even if the host serves it (and so are the
channel's attachments, whose keys travel inside those messages). Removal from a channel is
backed by a key rotation, not only by the host refusing to serve.

**What the scoping does not cover.** Channel **names and topics** and **reaction emoji** are
sealed under the skwod's space key, which every member holds; the host lists a private channel
(name and topic ciphertext included) to members who cannot read it, so those stay readable to
every member. "I deleted this message" and "I cleared this channel" announcements still go to
every member's devices, so a non-reader learns those message ids and the clear time.

**What still rests on the host's word.**

- **Who the readers are.** The readers list is a host claim, like the member list is in ADR-012's
  interim. A malicious host can list an *already admitted* member (an insider) as a reader of a
  private channel and they get its key. It **cannot** add a ghost account or an unvouched device:
  `admit` still applies. Before this version that insider already held the key, so this is never
  worse than before. Partial mitigation today: a member a device has never keyed in that channel
  shows "X joined" there before the key goes out — but only once that device has keyed the
  channel at all (its first sync takes the readers listed then as a silent baseline), and not
  for members it keyed there before this version.
- **Availability.** A host can leave a legitimate reader out (they get no key and see
  undecryptable rows), or churn the list to force rotations. That is denial of service, which a
  host can do anyway by not relaying messages, but it is new in shape: say so if readers report
  missing keys.
- **Who asked.** Readers learn each other's devices (they must, to encrypt for them). Non-readers
  do not.

**Compatibility and what it does not fix.**

- **Forward only.** Keys handed out before this version stay where they went. A member who held
  a private channel's key before it was scoped can still open the history sent under it (if the
  host serves it, or they kept it). The first send after the update rotates every private
  channel whose current key reached a non-reader, so nothing *new* is exposed.
- **A channel is only as scoped as its least-updated sender.** An older app still hands its key
  to every member; what that sender writes is readable by every member, as before. Updated
  receivers take keys from old senders and old receivers take keys from updated senders: nothing
  in the key message changed.
- **Older hosts** ignore `channel_id` and list every member, which is the old audience: nothing
  gets worse, and nothing gets better until the host is updated. The answer echoes `channel_id`
  and `need`, and an answer naming another channel is refused.
- **Older apps** call `member-devices?server_id=…` without a channel. That call is unchanged.
- No UniFFI record or function changed; the Apple and Android apps get this by building with the
  new core.

**Follow-up (proposed, not built): owner-signed channel access.** Extend ADR-012's target
membership log with `set-channel-access(channel, role|member, allow/deny, by)` entries, signed by
someone the log says holds Manage Roles. Clients would compute a channel's readers from the log
themselves, and use the host's list only as a hint they intersect with it. That closes the
insider case above; until roles are client-verifiable (the log), there is nothing for a client to
check the host's list against.

## Who can access a channel (the switch for "Who holds a channel's key")

The apps offer one setting per channel: **Everyone** (the default) or **Only selected roles and
people**. It is the core's `set_channel_access` (`skwod-sync/src/engine/access.rs`), which writes
the channel's permission overrides on the host; the host's readers list follows from them, and
channel keys follow the readers list as described above.

- **Selected** denies Read Messages to @everyone (a voice channel: Connect too) and allows Read,
  Send, Add Reactions and Attach Files (and Connect) to each chosen role and member. It never
  writes an explicit Send allow on @everyone, and strips it from anyone not chosen: such an allow
  is the "drop box" that lets a non-reader ask for the readers' devices. The raw
  `set_channel_override` refuses a Send allow on the default role as well. A role or member that
  is not chosen and whose override denies Read (say, a member kept out although a chosen role of
  theirs lets in) is denied Send too: otherwise the chosen role's Send allow would make them a
  drop-box sender. Overrides that say anything else read as "custom" and are never rewritten
  without the person choosing. The core plans from the channel's whole override list or not at
  all: a list over the host's limit (1000 per channel, enforced by the host) or with an entry it
  can't read is an error.
- **Who may change or read it.** Only the owner and administrators decide who reads, posts in or
  joins a channel: below administrator the host refuses any override that touches Read, Send or
  Connect, on anyone, and `GET /api/channels/:id/overrides` answers the owner and administrators
  only. Nobody — administrators included — may allow Send to @everyone by an override. A Manage
  Roles holder may still set other bits, with the host's rank and ceiling rules: never on
  themselves, on @everyone, on a role they hold, or on a role or member at or above their rank.
  Below administrator nobody changes their own roles either: no assigning a role to themselves,
  no dropping one, no editing or deleting a role of theirs that carries a channel override. Nor
  does anyone below administrator move access indirectly: clearing or rewriting an override that
  holds a Read, Send or Connect bit (the write replaces the row), or assigning, removing, deleting
  or reordering a role that carries such an override.
  @everyone's base permissions can't lift a channel's override. The apps offer the setting to the
  owner and administrators only.
- **Grants leave with the member, denials stay.** Kick, leave and ban drop what the member's own
  overrides on the skwod's channels allow, and keep what they deny — including any Read, Send or
  Connect their roles actually took away on a channel (not a denial a higher role allowed back),
  which becomes an override on them as they leave:
  rejoining never brings back access someone had, and a member kept out (by an override or a
  role) stays kept out after a kick and a re-invite. Known limit: if a channel is already at the
  1000-override limit, removing a member whose denial needs a new row there is refused until an
  administrator frees one (the denial is never dropped, and the limit never passed).
- **One voice room.** The host refuses a new voice channel to anyone who can't join an existing
  one (and the core never makes one beside a room it can't see), so a manager shut out of a
  private voice room can't open another.
- **Writing needs reading.** Posting, editing, attaching and reacting in a channel need Read
  there too — or Send allowed by an override on that channel (the drop box). A member a private
  channel keeps out, who still holds the skwod's Send, can't store anything in it. Moderating
  (deleting others' messages, pinning, clearing the channel) needs Read there as well.
- **A drop-box sender sees who reads.** Posting means encrypting to the readers, so a member
  allowed to send without reading is handed the readers' devices every time they post — a
  continuous view of who reads that channel, though never its content. Only set one on purpose.
- **Owner and administrators** are never subject to overrides: they read every channel.
- **What it does not hide.** Channel names and topics stay readable to every member (they are
  under the skwod's space key); the listing also says which channels are restricted
  (`restricted`), never who may read them.
- **Earlier messages stay readable to whoever could read them.** Changing access is forward
  only: anyone who could read the channel before — including someone you remove — can still read
  what was sent then (they hold its keys; a host that keeps serving the ciphertext, or a copy they
  kept, is enough). New messages are encrypted only to the people with access: each sender's next
  send rotates its key away from whoever lost it, and someone added later gets messages from the
  moment each sender keys them, nothing from before. A member whose app predates scoped keys
  still hands its key to every member until it is updated.
- Still on the host's word, as above: the readers list. A malicious host can ignore the overrides
  (and an insider it names gets the key). The follow-up there (owner-signed channel access) is
  what would close that.

## Who may reach whom (build 45)

- **The waiting room.** An account that no server has admitted — it signed up with an invite
  and the host has not approved it, or it was removed from everywhere — reaches only its own
  account and devices, its own mailbox, invite redemption and the instance's public identity
  (`server/src/admission.rs`, deny by default). No lookup, no conversations, no key directory,
  no sender certificate, no push registration, no storage. To draw an empty home screen it may
  also read (GET only) its server, conversation, block and ring lists, the instance limits and
  update notes, all of which are empty or public for it. It keeps a WebSocket, because that is
  where `join_approved` arrives, but may subscribe only to its own `user:` topic, and a frame
  from it may be at most 4 KiB (64 KiB for a member; anything larger closes the socket, judged
  from the frame header before the payload is read). Until the next version the WebSocket took
  axum's defaults, 64 MiB a message, from any signed-in account (audit 2026-12-03, M4).
- **Invites are used up by signups.** One account per use; and at most
  `SKWOD_INVITE_PENDING_SIGNUPS` (10) accounts created with one invite may be unadmitted at once.
- **The first account is the owner's.** A fresh volume always gets the one-time owner setup
  code, and until it has been used no other signup is accepted. `SKWOD_OPEN_SIGNUP` (off by
  default) drops the invite requirement only after that, and the accounts it lets in start in
  the waiting room like any other. Until build 72 that setting made a fresh server skip the
  setup code, so it never had an owner and the first stranger to find it got an account.
- **Lookup, conversations and keys need a relationship**: a shared server, or a conversation in
  which both sides have written. A conversation row alone proves nothing. The one exception is
  whoever decides on a pending join request, who may look up and fetch the keys of the
  requester — not the reverse. Consequence: two people who no longer share any server can no
  longer start new sessions with each other on that host.
- **What the apps do with a stranger's direct message** (reviewed, not changed in build 45): a
  group conversation from non-contacts is held as an invitation; a 1:1 message from any account
  the host delivers is listed (name marked unverified) and notified. On an honest host the
  rules above mean such a message can only come from someone who shares a server with you.
- **A removed author keeps no hold on what they posted (next version).** Editing, attaching to
  and deleting one's own channel message all need current membership: a kicked or banned author
  can no longer tombstone the messages a moderator acted on (until this version, delete checked
  authorship only).
- **Blocks hold on every legacy DM write (next version).** On the conversation REST routes a
  block between the two sides of a 1:1 refuses edits and reactions as it refused sends, and an
  edit needs the author to still be in the conversation. A group conversation can be left
  (`POST /api/dms/:id/leave`); afterwards nothing in it is listed for, delivered to or taken
  from the one who left (audit 2026-12-03, L14). The shipped apps carry DM content in the
  sealed mailbox, so this governs stored rows and other clients.

## Who a newcomer takes the skwod's key from (build 84)

A skwod's space key decides which channel and skwod **names** a member sees; messages are under
each member's own sender keys and do not depend on it. Until build 83 a newcomer accepted that key
only from the skwod's pinned owner (or from one of their own verified devices), and asked only the
owner for it. Someone let in by another member therefore waited, at "Still waiting for the skwod's
keys", until one of the owner's devices came online.

From build 84 a newcomer also asks the members who let them in, and accepts the space key from one
of them:

- **What is checked.** The server's list of member approvals must hold one that names this
  account, signed by the sender's account, and the signature must verify under the identity key
  this device already holds for the signing device (the same check, and the same post-quantum
  co-signature rule, as for any member approval). The approver must be in this device's own roster
  for the skwod. It is checked when the key arrives, not only when it is asked for.
- **Provisional.** A key taken this way is remembered as taken from a member. When the pinned
  owner's key arrives it replaces it; nobody else's does. A key taken from the owner is never
  replaced, as before.
- **Answering.** A device asked for keys by someone who was let in on another device of the same
  account, or by another member, reads the signed approvals before deciding, instead of raising a
  join request for someone already let in. A device that handed someone the keys answers them
  again after a minute, per device, instead of never again in that app session.

**Build 86: who may let someone in, and asking the owner again.** The host refuses a member
approval from an account that may not let people in: the owner, or a member with Manage Invites,
the same rule as approving a join request. The apps offer "Let in" only to those. And a device
holding a member's key now asks the skwod's pinned owner for the real one, at most every ten
minutes, until it arrives; before, nothing asked again once names showed, so the stand-in could
stay for good.

**What this trusts, and the residual.** That the approver is a member, and that they hold the
invite permission, is the server's word: a newcomer has no roster of their own yet. An honest
host therefore limits the hand-over to the people the owner allowed. A dishonest host, or a
member the owner gave the invite permission to, can still give a newcomer a space key of its
choosing, and the newcomer sees wrong or unreadable channel and skwod names until the owner's key
arrives. It gives no access to messages and cannot change who the newcomer's device takes as the
owner. Closing it against the host needs the owner to sign who may hand out the key, which is
planned. Approvals filed before build 86 by members without the permission stay on a host that is
updated.

## Posting to several skwods, and viewing one or all (0.57)

Every skwod has exactly one feed channel (`purpose = feed`, one per skwod by a unique index on the
host, never private), keyed like any channel to that skwod's members. The feed of a server the
user is signed in to shows every skwod's feed channel together, or one skwod's (a filter on the
device, nothing sent).

**A post or story for several skwods is several independent messages.** The app queues one copy
per chosen skwod, each sealed under that skwod's feed channel sender key, so only devices keyed in
that skwod's feed can open it. A photo is stripped, encrypted under a fresh attachment key and
uploaded separately for each copy, so the copies share no blob id, no ciphertext and no key. The
live test `a_post_to_two_skwods_is_two_independent_copies_each_only_for_its_own_members` checks
that the host holds two unrelated ciphertexts, and that a member of one skwod gets one copy and no
access to the other.

**The cross-post id, inside the encryption.** Every post, story and comment the 0.57 apps write
carries a random 128-bit id (`xp`, 32 hex digits, fresh each time), even one sent to a single
skwod, so whether a payload has the field says nothing about cross-posting. All copies of one
post, story or comment carry the same id, so a member of several of those skwods is shown it
once. The id is inside each copy's ciphertext and the host never sees it. For a member of only
one of the skwods it is a random number that says nothing about where else the post went. A
member of several sees that the copies are one post, which they could already tell from the
identical content. Copies are merged only when **the same account** is the author of every copy:
a message opens only under a sender key that its author's device handed out for that channel,
and the key signs every message. An id
copied onto someone else's post therefore never joins, replaces or hides the real author's post.
A group holds at most one copy per feed channel; an author's own second message with the same id
in the same feed is left out. Apps without this (older builds, and Android until it adds it)
ignore the field and show each copy on its own.

**Likes and comments stay per skwod.** Each copy has its own likes and comments, in its own feed
channel. A reader sees the likes and comments of the copies in skwods they belong to, which is
what they could already read. A like from a reader in several of those skwods is a reaction on
each copy they can see; the count shown is distinct people across those copies. A comment from
such a reader is one comment message per copy, each in that copy's feed channel and sharing a
fresh cross-post id, so each skwod's members read it in their own copy and a reader of several
sees it once. A comment is only ever shown under a post in the same feed channel.

**Delete.** The author's delete removes every copy, each with an ordinary author delete in its
own feed channel. The author's app finds the copies by the cross-post id among the feeds it can
read, which covers copies posted from another of the author's devices. It also keeps a record of
the (skwod, channel, message id) of copies it posted together, in its own encrypted cache only
(never synced or sent, at most 300 batches).

**What the host can still infer, and the staggering.** The host cannot read or link the copies by
content. It does see the same account write to several feed channels of one server, with
ciphertexts (and, with a photo, uploads) in the same padded size bucket. If those arrive together,
"these are probably one post" is a good guess for the host (never for another member). To blunt
that, the first copy goes at once and each other copy is held back in the outbox by its own random
5 to 60 seconds, in a random skwod order. A later copy's photo is encrypted at once but uploaded
only when that copy goes. Every other per-copy action is staggered the same way: a comment sent
to several copies, a like or unlike on several copies, and the author's delete of every copy (the
copies disappear from the author's own view at once; the remote deletes are spaced out). The hold
is the queued entry's `not_before`, written in the same write as the entry (`queue_*_after`). If
it can't be stored, the action is not queued at all rather than sent early. Edits, retries,
released key holds and restarts never shorten it. A held copy's photo is not uploaded early by the
reconnect or launch that resumes unfinished uploads; it is uploaded only when its copy goes. A
like taken back while it is still held cancels both entries, so nothing at all reaches the host.

After the device was asleep or offline, several holds can run out at once. A flush then sends at
most **one** deliberately held entry per pass (in any conversation), and gives each of the others
a fresh random 5 to 60 seconds, stored like the first. A hold further ahead than the longest one
ever set (120 s) means the clock went back; it counts as due, so a wrong clock can't stall a copy
forever.

**Limits, stated plainly.** Staggering makes the host's guess weaker, not impossible:
- an account that posts rarely, or a host watching many posts over time, can still correlate the
  copies;
- the copies are all written within about a minute, and all in the same padded size bucket;
- the timing the host sees includes when the app is open at all: copies queued on a phone that
  goes to sleep go out when it wakes, one per pass;
- every reader who is in several of those skwods adds linkage samples of their own: their like,
  unlike or comment on a post goes to each copy they can see (staggered the same way), and each
  such fan-out is another set of near-simultaneous writes by one account across those feeds.

Cover traffic would be needed to go further, and is not built.

**Blocks, mutes and access.** The core leaves a blocked author's posts, stories, comments and
likes out of every feed channel, as before. Mutes control notifications only and do not hide
feed content. A copy is sent only to skwods the author is in, and read only by that skwod's
keyed members. If one skwod's feed read fails, the app keeps only that skwod's cached items.
Items of a skwod (or server) that is no longer listed are never carried into the feed on screen.
Seen-state ("new posts") is kept per feed channel, on the device only (`FeedUnread`), and a
cross-posted post counts once.

## Stickers (0.57)

GIF search through the host was built for 0.57 and dropped before it shipped (owner decision,
2026-12-08): no provider, no host key, no search endpoints. Stickers stay.

**A skwod's own stickers** are sealed by the core under the skwod's space key
(`core/skwod-sync/src/engine/stickers.rs`): AEAD, the AAD `skwod/sticker-v1|<server id>|<sticker
id>`. The host stores ciphertext and decides who may add or remove one (Manage Server or
Administrator, checked on the host; at most 60 a skwod, 512 KiB each, the cap held under the
skwod's row lock). It cannot read a sticker, its name or who added it, alter one, or serve one
under another skwod or id. It can withhold one or keep serving a removed one. A member with
Manage Server can seal anything: readers accept only a PNG, GIF or WebP by its first bytes within
the size cap, clean the name, and decode through the apps' bounded decoder. Sending a sticker
sends the picture as an ordinary attachment, so no app version needs to know stickers exist to
show one. The pack that ships in the app is drawn by the app; nothing is fetched for it.

## Taking a photo with the Mac's camera (0.56.2)

Chat, posts and stories on the Mac offer "Take Photo" when a camera is attached (one entry,
`cameraCapture(isPresented:onCapture:)`, for all three). The camera session is set up and started
only when the capture sheet opens, which only that tap does, and it stops on every way out: Cancel,
the shot (while the photo is being looked at), the sheet closing, the app leaving the front (the
same lifecycle as the 0.56.1 pairing camera; the camera light follows the session). macOS asks for
camera permission the first time; a refusal shows the way to System Settings, never a black screen.
Frames are not kept; the one photo taken is decoded and written again as JPEG from its pixels with
no metadata (no camera model, time or place: `CameraStill`, tested), mirrored as the preview showed
it (the editor's Mirror flips it back), then opens in the same editor as a picked photo and is sent
as an ordinary encrypted attachment. Nothing about it reaches the host beyond the attachment itself.

## The apps' connection to the host: plaintext and redirects

The core refuses to send anything over plain `http://` to a host that is not a loopback
literal (`skwod-sync/src/client.rs`, and `ws://` likewise in `realtime.rs`). That check is made
on the server address, so from the next version the core's HTTP client also **follows no
redirects**: a skwod answers every route itself and sends none, and a followed redirect sent
the request on to wherever the `Location` header pointed, an `http://` address included,
without that check (a `307`/`308` repeats the method and body, which at sign-in is the
password). A `3xx` is now an error. (Test: `a_redirect_is_never_followed_so_nothing_reaches_its_target`.)
The **Apple app's own direct requests to a host** follow no redirect either from the next version
(`NoRedirects`: `RawSink.data`, the attachment store, the local host's owner calls, the realtime
socket). Measured (`NoRedirectsTests`): URLSession drops `Authorization` when it follows a
redirect, but keeps the request's other headers (a DM attachment's download token, the rotation
key at logout) and, for a `307`/`308`, the method and body; Apple's App Transport Security
refuses plain `http://` except on the local network. The Android app's direct requests
(`HttpURLConnection`, the realtime `OkHttpClient`) still follow redirects, by their documented
defaults (read, not measured): within the same scheme for `HttpURLConnection`, across
`http`/`https` for OkHttp, dropping `Authorization` when the host changes but keeping the other
headers. Refusing them is requested of its maintainer. Requests that are not to a host (the public
update manifest, the music search) are unchanged.

**The session token travels in the `Authorization` header only.** Until the next version the
WebSocket upgrade (`server/src/ws.rs`), the one route that did, also took it as a `?token=`
query parameter, and a token in a URL lands in reverse-proxy and access logs. The server now
ignores a query token and refuses the upgrade without the header (401). Every client has sent
the header since July 2026 (the Apple and Android apps, the core's realtime client; builds older
than `MIN_BUILD` 43 cannot use the server at all), and no REST route ever took a query token.
(Test: `a_token_in_the_query_string_is_not_accepted`.)

The **held queue's "read once" memory** (`peeked`, build 55). What it is for: a message from a
listed but unvouched device is read for the hold by `sealed_peek`, which then undoes everything
(no session, no identity, no consumed one-time or Kyber prekey, nothing in the last-resort replay
memory). libsignal's own replay protection therefore never saw it, and without this memory the
host could deliver it again to be held again, and, once the device is accepted, have it read a
second time through the ordinary path (a duplicate message, a new session, and the re-sent
sender keys a "replaced" session triggers). For everything read through the ordinary path,
libsignal itself refuses a replay: a `SignalMessage` whose counter was used, or a PreKey message
for a session it already holds, is a duplicate (`CryptoError::Duplicate`), which the engine
drops without a repair or resend request.

From the next version the memory is keyed on what libsignal **authenticates**, not on wire bytes
(`OpenedEnvelope::replay_digest`): the sender and key the certificate names, the inner message's
type and the inner `PreKeySignalMessage` / `SignalMessage` bytes, all decrypted from the sealed
layer's authenticated ciphertext. A host can re-encode the outer layer without libsignal noticing
(the low nibble of the version byte, protobuf field order, unknown or repeated fields,
non-minimal varints); every such copy has the same digest. The check is made right after the
outer layer is opened, which changes nothing, and before anything else happens: no directory
look-up, key-change notice, hold, decrypt, repair or resend. (Tests:
`a_held_envelope_stays_spent_however_its_outer_layer_is_re_encoded`,
`a_re_encoded_envelope_has_the_same_replay_digest`.)

Limits, stated plainly: entries written by earlier builds are digests of the wire bytes (all of
them, or all but the version nibble) and still match only those bytes; they are looked up, never
written any more. The memory keeps the newest 1024 entries, so a replay of a message held longer
ago than that is read again (held, or delivered once more after acceptance).

Not covered by this: the id a "couldn't decrypt" placeholder and its resend request name an
envelope by (`envelope_id`) is a hash of its wire bytes, because the sender derives the same id
from what it sent. A host that re-encodes an envelope that genuinely failed to decrypt can make
another placeholder and another resend request for it; the sender does not know that id and
resends nothing. Fixing it needs a change in what both sides name.

## Second audit pass (build 45): what changed, and what needs the apps

Findings are named as in the per-area audit reports (server, p2p transport, release).

**A superseded install gets nothing (server H-1).** A session is bound to a device at a
generation; a restore raises the generation, a removal deletes the device. A session bound to
an older generation, or to a device that is gone, is refused on **every** authenticated route
(`409 device superseded` / `403 device removed`), on the WebSocket (at the upgrade, at every
re-check, and at once when the account's devices change), for blob downloads, voice and p2p
standing. It reaches only what explains or repairs: `GET /api/auth/me`, its own device list,
`bind`, `rekey` (which is then a recovery request), the link-request routes and `register`
(`server/src/auth.rs`, `stopped_install_allows`, deny by default), plus update notes and the
instance's public identity routes (the same short list as the waiting room's; until the next
version every `GET /api/instance/*`, the LAN-discovery key included: audit 2026-12-03, L13).
A removed device's open WebSocket is closed as the removal is announced, not at the next
60-second re-check (tested from the next version, audit L21). On a re-key the old
install's push registrations are deleted, and `device_rekeyed` (with the new `generation`,
which the device directory now lists) goes to the account's devices, the members of its
servers and its DM partners.

- *The peers' side (core, build 45):* a device whose `generation` in the directory rose —
  a contact's or one of the account's own — has what it held of ours rotated: the mailbox
  delivery key, and the sender key of every channel and call it was a holder of (the next send
  distributes a new one). The apps re-read a contact's devices on `device_rekeyed`. Until a
  peer has looked, the old install holds keys it can no longer fetch ciphertext for from an
  honest host; a dishonest host is not stopped by this from serving it old ciphertext.
- *On by default:* a session bound to **no** device is refused once the account has one (a
  password alone then reaches only link / restore / bind). Build-45 apps bind before their
  first request (`bind_session`). `SKWOD_REQUIRE_BOUND_SESSIONS=0` is the operator's way out
  while members are on older builds: update the host first, then everyone, then remove it.
  While it is off, and also while the account has a `legacy_unbound` device or no device a
  session could be bound to, a session bound to no device reaches everything and is tied to no
  device, so removing a device does not end it (audit 2026-12-03, L21, not changed: the server
  cannot tell which install holds such a session). It ends with a password change or sign-out.

**The approval gate (server H-2).** A denial is final for that invite (asking again answers
409 and notifies nobody). Join requests and approvals count against `max_uses` and the
waiting-room cap. The instance owner can delete an account with `?ban=1`: the username and the
identity keys of its devices are banned on the instance and the invite it signed up with is
revoked — the only identifiers a server that stores no addresses has. A determined person
comes back with a new name, new keys and a new invite; that needs the host to hand out one.
The waiting room no longer sees `/api/instance/p2p` (the LAN-discovery key) and hears no DM
topic on the socket.

**Destructive actions need a current device (server M-3).** Clearing a channel, purging or
clearing a space, deleting a space and setting the voice (SFU) configuration are refused to a
session that is not a current install of one of the account's devices. When the request carries
a device proof it must hold: ops `clear-channel` (target: channel id), `purge-messages`
(server id; payload `older_than_ms` as 8 big-endian bytes), `clear-server`, `delete-server`
(server id) and `voice-config` (payload: `op_payload[url, key, secret]`).
The proof is mandatory by default: the build-45 core signs all five (`clear_channel_messages`,
`clear_server_messages`, `purge_server_messages`, `delete_space`, `set_voice_config`).
`SKWOD_REQUIRE_DEVICE_PROOFS=0` accepts an unsigned request from a current install again.

**Key backup download (server M-4) — mitigated, not closed.** The proof of the recovery key
cannot be demanded before the download: the key that makes the proof is sealed inside the blob
(`skwod-crypto/src/backup.rs`). So the blob can still be fetched by a session that only knows
the password, once the recovery key has seasoned. What changed: a superseded install cannot
fetch it at all; a fetch by a session that is not a current device is limited to 24 a day and
is announced to every device of the account (`backup_fetched`, with a push wake; the apps
show it as a notice and keep it in the security activity — a device that is offline then
does not learn of it later, the event is not stored). What protects the blob offline is the recovery key itself: a
generated 160-bit key, or a passphrase of at least 14 characters under Argon2id.

**Registration PIN (server M-5).** An attempt is taken with one conditional UPDATE before the
PIN is verified, so parallel guesses cannot outrun the five-attempt counter.

**Resource bounds (server M-1, M-2).** Auth bodies are capped at 16 KiB; a username is
validated before it becomes a rate-limit key; limiter keys are bounded and expired windows are
swept every minute. An upload chunk is refused from its headers before its body is read. A DM
attachment needs a live message, participation and no block. Backup history keeps the newest
8 contents per recovery key and at most 24 MiB per account (over that an upload is refused,
never evicting an older key's blobs). An unauthenticated sealed deposit stops looking up after
16 misses. A recipient device takes 600 deposits a minute from everyone together and at most
150 of them from any one source (network address or p2p node); a refused deposit counts
against neither. Until the next version one anonymous depositor holding the delivery key
could take all 600, and its refused attempts kept the bucket full, so honest senders were
answered "busy" (audit 2026-12-03, L17). *Residual:* four or more sources together still can.

**Sign-in lockout (p2p P6).** The per-account window (10 a minute) counts failed attempts
only, so the owner's own sign-ins never use it up. *Accepted residual:* ten wrong passwords a
minute against a name still hold that name's NEW sign-ins off for that minute — the brake that
protects the password; existing sessions are unaffected. The proof-of-work difficulty rises
one bit per doubling of the spent-stamp record beyond 1/64 full (20 → 26 bits); the host says
how much in `x-skwod-pow-bits`. A build that cannot do more than 20 bits cannot sign in over
p2p while a flood lasts. Password and PIN hashing (sign-up, sign-in, password change, the
registration-lock PIN) runs on the blocking pool, at most as many at once as the machine has
cores (capped at 4); a request that waits more than 10 s for a slot is answered 429. Until the
next version it ran on the async workers with no ceiling, so on a host reachable over TCP a
sign-in flood from many addresses could slow every other request (audit 2026-12-03, L15).

**p2p admission (P1–P3).** See [P2P.md](P2P.md#abuse-limits-without-ips). The connection
stamp stays at 18 bits; from the next version a full record of spent connection stamps gives
way instead of refusing newcomers (audit 2026-12-03, M7; the residual is in P2P.md).

**A host cannot reach outside its skwod through the loopback proxy (P5).** The proxy drops
`Set-Cookie` and `Cookie` and keeps a `Location` only when it is a path on the same skwod.
*The apps* should still use a cookie-less, non-redirecting HTTP session.

**The host's data directory (server M-7)** is 0700, the database 0600, and the process runs
with umask 077; an existing directory is tightened at every start.

**Host-backup restore (server M-6).** See SELF-HOSTING.md, "Backing up, restoring and moving".

