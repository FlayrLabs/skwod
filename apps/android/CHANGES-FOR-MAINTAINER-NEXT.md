# Requests for the Android maintainer — next Skwod version

Two items changed code under `apps/android/` (the first two: rich link previews, wire and fetcher
only; and a preview that is still loading at Send, behaviour only). Neither changes how anything
looks. Nothing under `apps/android/` was changed for the others. Each of those is a request
from the project owner, listed so that you can decide whether and how to do it in your own design.

## CHANGED: rich link previews (wire and fetcher only; your card is untouched)

- **Owner's ask:** "previews and thumbnails need to look more like [a popular chat app's] so we can
  read the post without having to open the link".
- **Owner's decision for Android:** the look of `LinkPreviewCard` (`ui/LinkPreviewViews.kt`) is
  yours and was **not changed at all**. Only the data it receives changed, so that previews sent from
  Android carry the full post and previews received on Android don't lose it. If you want your card
  to show the new fields, that is your call and your design.
- **Files changed:** `LinkPreviews.kt` (`LinkPreview`, `LinkPreviewWire`, `LinkPreviewRules.Page`,
  `LinkPreviewRules.page`, `tidyText`), `LinkPreviewProviders.kt` (`parse`, `merge`,
  `firstParagraphText`, new `authorLine`, `postFromXPage`, `postFromInstagramPage`),
  `LinkPreviewFetcher.kt` (new `preview(link, got, image)`, `thumbnail(data, maxBytes)`). Tests:
  `LinkPreviewRichTest.kt` (new), `LinkPreviewProvidersTest.kt` (checks the new fixture fields).
  No new network host is contacted; the endpoint and image-host allowlists are unchanged.
- **New `LinkPreview` fields** (all optional, defaults keep every existing call site working;
  `equals`/`hashCode` include them):
  - `author: String?`: who posted it. "Name (@handle)" for X, TikTok and Instagram, the channel
    for YouTube, "r/sub · u/name" for Reddit, a page's `author` / `article:author` name or its
    `twitter:creator` handle for other sites.
  - `heading: String?`: the title to show when it differs from `title`. `""` means "this post has no
    title of its own" (X, TikTok, Instagram, where `title` still holds the author line for older
    apps). `null` means show `title` as before.
  - `body: String?`: the post's full text, **line breaks kept**, up to 4000 characters. `null` means
    use `summary` (which is unchanged: one flattened line of at most 300). `""` means no text (YouTube
    and Reddit, where `summary` is the channel or "r/sub · u/name", which is the author line).
  - `video: Boolean`: the link is a video and the picture is its cover (YouTube, TikTok videos, X
    posts with a video or GIF, Instagram reels, Reddit posts with a player, pages whose `og:type` is
    `video.*`, that have `og:video`, or whose `twitter:card` is `player`).
- **Wire** (same `P1` trailer, same as Apple): new optional JSON keys `"a"` author, `"h"` heading,
  `"b"` full text, `"v":1` video. `t`/`d`/`s`/`i` are written exactly as before, so a 0.55 app
  (yours included) shows the same card it always did. `h` and `b` are only written when they
  differ from `t`/`d`. A new key with the wrong type is ignored; it never drops the card. The
  trailer still stays within the 16 K tags every app since 0.54 accepts: `attach` shortens the full
  text to fit (`fitted`, measured on the escaped form, so CJK and emoji also fit). The sender's
  thumbnail is made to fit the room the text leaves (`imageBudget`: 9 KB at most, never less than
  4 KB; the same ≤ 300 px JPEG, two extra lower-quality steps).
- **How to show it the way the Apple card does** (if you want to): the Apple app's
  `LinkPreviewShown` (`apps/apple/Sources/LinkPreviewWire.swift`) is the rule:
  `author = author ?: ""`; `title = heading ?: title`, hidden if equal to the author;
  `text = body ?: summary`, hidden if equal to the author or the title; `video = video`. The Apple card
  in a message shows a bar in the link colour on its left, the origin host (still the real host,
  never `site`), the author line, the title, up to 8 lines of text with a "more"/"less" button, and the
  picture full width with a play mark on a video's cover. The composer card stays compact.
  Today your card shows `title` and `summary` (3 lines) as before.
- **Reddit text posts:** the post's own text now comes from the embed page already asked for its
  picture (`embed.reddit.com/…`, the `…-post-rtjson-content` block; `redditEmbedText`). Saved answer:
  `apps/link-preview-fixtures/reddit-embed-text.html`.

## CHANGED: a preview still loading at Send now still arrives (behaviour; owner's call for 0.55.2)

- **Owner's ask:** "if I send a message before the preview loads it never shows; it should always
  show automatically; a user shouldn't have to wait for it to load before hitting send."
- **What happens now:** Send never waits. If the draft's link is one that would get a preview
  automatically (typed or pasted in this draft, no query unless a provider rebuilds it, setting on,
  card not removed) and its preview isn't ready, the message goes at once, the fetch goes on (the
  running one is taken over, not repeated; or it starts now if the 700 ms pause hadn't ended), and
  when it arrives the sender's device edits the sent message to carry it. The edit carries the
  preview with `"l":1` ("late"). The mark alone proves nothing (any sender can set it), so a reader
  hides "(edited)" only when it can check the edit (`LatePreviewRule.showsEdited`, `EditBaseline`,
  keyed by skwod, conversation scope, author and message id, never the id alone):
  the text it saw before the edit had no preview, the edited text without its preview is exactly
  that text, and the preview's address is a link in it. The earlier text is kept in memory only, so
  a message first seen already edited, or after a restart, shows "(edited)"; so does a changed text,
  a replaced preview or a second late update. A real edit carries no preview: "(edited)" as before.
- **Only when:** the message still exists, isn't deleted, has left the outbox (it waits up to a
  minute), still shows the same link, and has no preview yet. Mentions are kept. One fetch, one
  retry of the edit at most, then nothing. It runs outside the screen (`LatePreviewSender.scope`),
  so leaving the chat doesn't stop it; if the app is killed first, the message stays without a card.
- **Files:** `ui/LinkPreviewViews.kt` (`ComposerLinkPreview` only: `pendingAtSend`, the running fetch
  kept outside the screen's scope; `LinkPreviewCard` untouched), new `LatePreviewSender.kt`,
  `LinkPreviews.kt` (`late` field, `LatePreviewRule`), `ui/SpacesScreen.kt` and `ui/DmsScreen.kt`
  (the send hands the pending preview over; "(edited)" uses `LatePreviewRule.showsEdited` with the
  message id; no layout change). Tests: `LatePreviewTest.kt`.
- **Older apps** receiving the late edit show the card (they read `P1` as always) and "(edited)",
  because they don't know `"l"`.


## Pinch to zoom on full-screen videos (owner-requested)

- **Owner's ask:** "we need to be able to pinch to zoom on expanded videos and stuff too."
- **Apple app (next version):** a full-screen video zooms like a full-screen picture: pinch from
  1× to 4×, double tap to zoom in and back out, drag around while zoomed (the edges stop it). The
  play/pause, scrubber and mute controls stay where they are and are not zoomed. Swipe down to
  close works only at 1×; zoomed in, the same drag moves around instead.
- **Android today:** `FullscreenVideo` in `ui/VideoPlayer.kt` has no pinch zoom. `ZoomableImage`
  in `ui/ChatComfort.kt` already does this for pictures and could be a starting point.

## Feed photos full screen (optional, for parity)

- **Apple app (next version):** a feed post's photo, once its full picture is loaded, opens full
  screen on a tap and zooms like a chat picture. Opening it never downloads anything by itself.
- **Android today:** `FeedPhoto` in `ui/FeedView.kt` takes a tap only to fetch the full picture;
  there is no full-screen viewer for it (chat pictures use `ZoomableImage`).
- Stories are unchanged on Apple too: tapping a story is for the story.

## One story circle per person (user report: "my stories post separately, two separate circles")

- **The bug:** the stories row draws one circle per story message, so someone who posts two
  stories shows up as two circles.
- **Apple app (next version):** one circle per author, grouped by the author's user id (the
  `authorId` on the message), never by the display name, because two people can share one.
  The user's own stories are cached as `__me__` when queued on this device and as their user id
  once synced or posted from another device. Both count as the same author. A story with no
  author id stays a circle of its own. The ring shows "new" if any of the author's stories is
  unseen. Order: own circle first, then authors with something unseen, then the rest, newest
  first. Tapping a circle opens that author's first unseen story (else the oldest) and plays
  oldest to newest, then goes on to the next author. Tap the right of the screen to go on, the
  left to go back. Small bars at the top say which of the author's stories is showing. The rules
  are `StoryTray` in `apps/apple/Sources/StoryTray.swift`, with tests in `StoriesTests.swift`.
- **Android today (read only, not run on a device):** `items(feed.stories)` in `ui/FeedView.kt`
  draws one circle per story, so it has the same bug. `FeedItem` doesn't keep the author's id
  (`decode` in `Feed.kt` turns it into a label), so you would need to keep the id to group by.
  The look of the row and of the viewer is your call.
- **Story music and the silent switch:** the iPhone part of the same report ("to hear your story
  music i have to turn my ringer on") seems not to apply to Android. `StoryClipPlayer` plays with
  `USAGE_MEDIA`, which follows the media volume, not the ringer mode. Read, not measured.

## Requests: see who reacted

- **Owner's ask:** "Hold a message and in the menu see who reacted to it, likes and emojis, like
  the popular chat apps."
- **Apple app (next version):** a message with reactions gets "See Reactions" in its long-press
  sheet (iPhone, iPad) and right-click menu (Mac). It opens a list with an "All" tab and one tab
  per emoji, each with its count. Under each tab are the people: avatar, name, and on "All" the
  emoji. This account shows as "You", and names follow the contact book's rule, as a mention
  does. Tapping someone opens their card. Holding a reaction pill opens the list on that emoji;
  on the Mac, hovering a pill shows "You, alice and 2 others". The list follows the pills live,
  so an un-react takes the person out. Order: you first, then by name. The cache keeps no
  reaction times, so it can't order by most recent.
- **Data:** nothing new is needed from the core. `channelReactions` / `dmReactions` already
  return one row per reaction with its `userId`, and blocked people are already left out. Apple
  counts each user once per emoji, keeps DM and group reactions to this account and the
  participants (your `ReactionRules.counts`), and filters blocked people again at draw time.
  The rules are `ReactorRules` in `apps/apple/Sources/ReactorRules.swift`, with tests in
  `ReactorRulesTests.swift`.
- **Android today (read only, not run on a device):** `ReactionPill` in `ui/ChatText.kt` keeps
  only the emoji, the count and `mine`. The grouping in `refreshReactions` (`ui/SpacesScreen.kt`)
  and in `ui/DmsScreen.kt` drops the user ids, so you would need to keep them. Each pill already
  has a `combinedClickable` with an empty `onLongClick`, which could be the place for it.
- **The design is yours to choose:** whether to do it, where it goes in the menu, and how the
  list looks.

## Typing and catch-up responsiveness (owner report: "slow and glitchy, typing sometimes takes a few seconds")

**What Apple found and fixed.** Measured with a debug harness of 500 messages on the iOS
simulator:

- The unread divider sat beside the row in the list, so each list element yielded a varying number
  of views. SwiftUI's lazy stack then built every row to count them: 500 rows on each keystroke,
  each catch-up and each presence tick. That cost 67 ms of main thread per keystroke and 480 ms
  per catch-up redraw. With one view per row it builds about 6 rows: 16 ms per keystroke and
  17 ms per catch-up redraw.
- The draft lived in the conversation view and was read in its body. Every keystroke rebuilt the
  whole conversation, including the sorted mention list run through the contact book. Now only
  the composer redraws: 0 message rows per keystroke, about 12 ms in all (most of it is the
  text field itself, which costs about 11 ms even with 1 message).
- Every catch-up parsed each body several times. Message bodies are now parsed once and cached,
  and avatar pointers that were already seen are not decoded again.

**Android today (read only, not measured on a device).** The same class of problem seems
likely here:

1. **The draft recomposes the whole channel or DM screen.** `var draft` lives in `SpaceChannel`
   (`ui/SpacesScreen.kt:53`) and in the DM screen (`ui/DmsScreen.kt:224`). It is read in that
   same composable, by `SlimMessageField(draft, …)`, `Mentions.query(draft)`,
   `rememberComposerLinkPreview(draft …)`, the `SideEffect` that keeps the draft, and the send
   button's `enabled`. That function also holds the `LazyColumn`. So each keystroke reruns the
   screen body, and possibly the visible message items: `Message` is a uniffi class with lists,
   which Compose likely treats as unstable. Request: move the composer row and its draft-driven
   parts into a composable of their own. Hoist the draft as state that only that composable
   reads, for example by passing a `MutableState<String>` or a lambda. Then check with Layout
   Inspector's recomposition counts that typing leaves the message items at 0.
2. **No stable keys on the message list.** `itemsIndexed(visible)` (`SpacesScreen.kt:521`, and
   the DM list at `DmsScreen.kt:633`) has no `key =`. Prepending "Load older" pages or a
   catch-up shifts every index, so Compose recomposes, and may re-create, every visible item and
   its remembered state. Request: `itemsIndexed(visible, key = { _, m -> m.messageId })`.
3. **Parsing in composition.** Each visible message row calls `ChatTags.parse(m.content)` during
   composition (`SpacesScreen.kt:585`, `mentionsMe`). `bodyById` parses every row of the window
   whenever `visible` changes. Request: parse once per body when rows are loaded, or cache by
   body, the way Apple now does (`ChatTags` in `Attachments.swift`).
4. **The contact book per row, per recomposition.** `model.contacts.shown(…)` runs for the author
   and for the system rows' names on every recomposition. This is fine once item 1 is done, but
   it is worth keeping out of the per-keystroke path.

**Main-thread FFI looks right on Android.** The core calls in the chat screens go through
`withContext(Dispatchers.IO)`, including history, fetch, reactions, the outbox and the held keys.
The one exception is `undecryptablePlaceholder(m)`, which is called during composition for
undecryptable rows. It is small, but it is a core call on the main thread.

## Requests for the next version

On Apple, this version adds notifications for the Mac and "new" indicators on every surface.
Here is what Android already has and what it is missing. Take, adapt or decline each one, in
your own design.

Already on Android:

- the unread divider and the "N new" bar (`UnreadRules.kt`);
- red "@ n" mention badges on DM and group rows, server tiles and channel rows
  (`MentionBadge`, `MentionBadgeLedger`);
- message notifications (`MessageNotifier`).

Missing on Android:

1. **Unread counts per conversation.** Apple counts the unread messages of every channel, DM
   and group from the encrypted cache: `history_page(scope, i64::MAX, 150)` against the read
   marker. A conversation never opened on the device has no marker, so Apple counts from a
   per-skwod baseline: the moment this device started counting
   (`skwod.unread.since.<workspace>`). Without the baseline, a new DM would never show as
   unread. Only rows the chat shows as someone's message count: not mine, not system, not
   deleted, not undecryptable, not blocked, not feed, game or like traffic, and only rows where
   `message_notifies` is true. Rules and tests: `UnreadCounts.swift`, `UnreadIndicatorTests`.
2. **Channel rows.** Apple shows an unread channel with a bold, white name and a small dot.
   Mentions keep the "@ n". A muted channel stays quiet unless it has a mention.
3. **DM and group rows.** Apple shows a small unread count (accent capsule) beside the name,
   which is bold. Muted conversations show no count.
4. **DM total.** The Home or DM tile shows the sum of unread DMs and mentions.
5. **Server list and rail.** Apple shows a short pill (or a dot in list rows) on a server when any
   of its channels has something new and unmuted, plus its mentions.
6. **Feed.** Apple's feed tile gets a pill when there are new posts or unseen stories. The feed
   shows a line saying "N new posts" for that visit. Story rings use the accent gradient only
   while a story is unseen; a seen story has a faint ring. Seen-state is local to each skwod and
   account, kept in the encrypted cache (`<workspace>|feed.seen`:
   `{"postsAt": ms, "stories": {id: ms}}`), and is never synced.
7. **Read markers across the account's devices (`reads.v1`).** No new API is needed:
   `shareWithSiblings("reads.v1", body)` writes this device's sealed slot on the host, and
   the payloads from the other devices arrive through `takeSiblingPayloads()` after
   `processControlInbox`. The slot is sealed under the account key, padded, and never wakes
   anything. The body format, which Apple writes and reads, is
   `{"v": 1, "m": {"<conversation id, no prefix>": {"id": "<message id>", "at": <unix ms>}}}`.
   It has at most 500 entries and names only the conversations read since the last write. On
   receipt:
   - move a marker only forward;
   - ignore any marker dated more than 10 minutes in the future, or before 2020;
   - do not write merged markers again.

   Write rarely: when the app goes to the background (at most every 5 minutes), and at most
   every 20 minutes while it is open. Give the user a switch; Apple's is Privacy → "Sync what
   I've read", on by default. A host without the slot answers 404, and the core then returns
   0. Until Android does this, an incoming `reads.v1` payload is taken from the inbox and
   dropped: the `when (p.kind)` in `AppModel.kt` has no branch for it. Nothing else changes.
8. **Held-key arrivals while the app runs.** Apple's running app now calls `takeHeldArrivals()`
   after each mailbox sync and channel fetch. It posts "Message held: <Name>'s security key
   changed" only with a trusted name, and never for someone blocked or in a muted skwod. Please
   check whether Android's notifier does the same.

## Link previews for X, YouTube, Reddit, TikTok and Instagram (Security / privacy bug fix)

**Kind:** bug fix to a shared security feature. **No UI change**: the "Add preview" chip, the
card and the setting look and behave exactly as before. Only how the sender's device fetches
and reads a page changed.

**The bug:** "Add preview" gave nothing, or a junk card, for the big sites. Measured with the
fetcher's own requests: YouTube's watch page is built by script (no title or `og:` tags in its
first 512 KB); Reddit answers with a script challenge page titled just "Reddit" (that became the
card) and its `.json` with 403; TikTok's page has no tags (card: "TikTok - Make Your Day").

**What changed:**

- `LinkPreviewProviders.kt` (new, pure): for links to those sites, an explicit allowlist of
  endpoints, each rebuilt from the post's id (so share-link tokens such as `?si=`, `?igsh=`,
  `?s=&t=` are never sent):
  - X: its own page first; only if that gives no text or picture, `api.fxtwitter.com` (a third
    party), then `publish.x.com/oembed` (text only).
  - YouTube: `www.youtube.com/oembed`.
  - Reddit: `www.reddit.com/oembed` (title, author) and `embed.reddit.com` (the picture).
  - TikTok: the video page's own data (`shareMeta`, `cover`).
  - Instagram: the post page's `og:` tags.
  - Short links (`vm.tiktok.com`, `reddit.com/r/…/s/…`) are resolved by one request whose redirect
    must be a post on the same site.
  Pictures from a provider's answer are taken only from that provider's image hosts
  (`pbs.twimg.com`, `i.ytimg.com`, `*.redd.it`, `*.tiktokcdn*.com`).
- `LinkPreviewFetcher.kt`: runs those steps through the same client as before (pinned public
  addresses, no proxy, no cookies, fresh TLS context, same user agent). JSON answers must be
  JSON and at most 128 KB; a provider's redirects may lead only to another allowlisted host. The
  whole preview may now take 8 s (was 5 s), because a big site can take two small requests
  before its picture.
- `LinkPreviews.kt` (`LinkPreviewRules.page`): a `>` inside a quoted attribute value no longer
  ends the tag; a `<meta>` with both `property` and `name` is read under both; `<link
  rel="image_src">` is used when there is no `og:image`; a few more named entities; on a big
  site's page only its `og:`/`twitter:` tags count (never its `<title>`, the junk-card cause).
- Tests: `LinkPreviewProvidersTest.kt`, against fixtures shared with the Apple app
  (`apps/link-preview-fixtures/`, saved answers, no network).

**You:** nothing, unless you want a provider out: remove it from `ENDPOINT_HOSTS` and `match`.
`docs/SECURITY.md` ("Link previews") lists what each provider sees.

## Requests: a Google Play build

**Kind:** a build option, not a redesign. No screen changes look or layout. Your own builds and
the official GitHub release stay exactly as they are today.

FlayrLabs wants to publish Skwod on Google Play. Please add one build option for that, for
example a `play` product flavor or a Gradle property such as `-Pskwod.play=true`. It should
default to today's behaviour. That build needs the following.

1. **No self-updater (`SKWOD_SELF_UPDATE=false`).** Most of this already exists. Without
   `-Pskwod.selfUpdate=true`, `Updater.autoCheck` and `startAutomaticChecks` return early, so no
   update banner (`UpdateBanner`) appears and nothing asks GitHub. What is still missing: with
   the updater off, Settings still shows "Check for updates automatically" (`UpdateSettingRow`)
   and the "Check for updates" button (`MainScreen.kt`, around line 1104). The button does
   nothing useful; it can only end at "Up to date". Please hide both when
   `BuildConfig.SKWOD_SELF_UPDATE` is false. `HostNewerBanner`'s "Update Skwod" also uses the
   updater. In a Play build it could open the app's Play listing instead, or just say to update
   from Google Play. Your call.
2. **No `REQUEST_INSTALL_PACKAGES`.** Google Play allows that permission only for apps whose
   core purpose is installing packages. The `noselfupdate` / `fcm-noselfupdate` manifest
   overlays already remove it when the updater is off. Please keep that true for the Play
   build, and keep the tests that check it (`FcmPushTest`, `Build54SecurityReviewTest`).
3. **targetSdk / compileSdk at Google Play's current minimum.** Today both are 35 (`app/` and
   `core/`). Play requires a minimum target API level for new apps and for updates, and raises
   it every year. We'll confirm the exact number before the first upload. Please raise it for
   the Play build at least. Raising it for every build is fine too, if you'd rather keep one.
4. **A versionCode that stays above everything already shipped.** Official releases are at 56.
   Your own builds (at 5504) use your own key and app ID, so they don't collide with
   `com.skwod.app`. Any scheme that only ever goes up from 56 works. The simplest is to keep the
   one build counter the official releases use (57, 58, …). Tell us if you'd prefer something
   else, such as a reserved range for Play.
5. **A "Skwod Dev" variant (your workbench).** `applicationIdSuffix = ".dev"`, label "Skwod Dev",
   an icon you can tell apart at a glance, signed with your key, and the self-updater off. It
   installs next to the real app, and you can pair it to your real account as an extra device.
   Note: the FCM values are registered per app ID, so the `.dev` app runs without FCM (on the
   persistent connection, as today's builds without FCM do) unless you register it too.

**Small item:** please remove `Notifications.updateAvailable` (`Notifications.kt`) once it is
unused. In this tree it still has one caller, `Updater.autoCheck` (`Updater.kt:201`), which runs
only when the self-updater is on. So check your tree first, and keep the updates notification
if you still want it in the self-updating builds.

## Security audit follow-up (2026-12-03): what reaches Android, and one optional item

An audit's native findings were rechecked against the shipping code. Two fixes landed outside
`apps/android/`; **neither needs an Android change**, and nothing here was changed.

- **Core: the HTTP client follows no redirects** (`core/skwod-sync/src/client.rs`). Android gets
  it with the next core build (`./build-core.sh`). A skwod never redirects, so nothing changes
  for a real host; a test or self-hosted setup behind a proxy that answers `301`/`307` on API
  routes now gets an error instead of being followed. If you see a new connection error on such
  a setup, that is why.
- **Server: a kicked or banned author can no longer delete their old messages** (`403`, as edit
  already was). The app never offers it to someone no longer in the server, so no change.
- **Checked on Android, read only, and fine as it is:** link previews (`PublicOnlyDns`, the
  connected-socket check in a network interceptor, no proxy, manual redirects re-checked, exact
  provider host allowlist), call join failing closed without keys (`CallScreen.kt`), the
  updater's pinned Ed25519 publisher signature, and the websocket token in a header.
- **Optional, low (your call):** `LinkPreviewProviders.hostListed` reads the host with
  `java.net.URI`, while OkHttp connects to what `HttpUrl` parses. I found no address the two read
  differently that gets through (anything `URI` can't parse is refused), but checking
  `url.toHttpUrlOrNull()?.host` would make the allowlist check and the connection use one parser.

## Security audit follow-up, second round (2026-12-03): two items for Android

Nothing under `apps/android/` was changed for these.

- **Server: the session token is taken from the `Authorization` header only** (`server/src/ws.rs`).
  The websocket upgrade no longer accepts `?token=`. **No Android change is needed.** I checked
  this by reading the code only: `Realtime.kt` already sends `Authorization: Bearer …` on the
  upgrade, and no other request in `app/src/main` puts the token in a URL. If you have local
  changes that open the socket some other way, check that they send the header.
- **Requested, low: refuse redirects on the app's own requests to the host.** The core and the
  Apple app now follow no redirect on requests to a skwod (a skwod never sends one). I read
  these Android requests but did not run them. They carry the bearer and follow redirects by
  default:
  - `HttpURLConnection` in `AppModel.kt` (`/api/profiles/me/status`, `httpGet`, `httpSend`,
    `/api/auth/logout`), `AppChat.kt` (`fetchServerList`) and `Attachments.kt` (`open`);
  - the `OkHttpClient` in `Realtime.kt` (the websocket upgrade).

  What follows is from the platform and OkHttp documentation; I did not measure it on a device.
  Android's `HttpURLConnection` follows a redirect only within the same scheme. An `OkHttpClient`
  follows redirects by default, `http`↔`https` included (`followSslRedirects` defaults to true).
  Both drop `Authorization` when the host changes but keep the request's other headers
  (`x-skwod-blob-token` in `Attachments.kt`, the rotation key at logout). The Apple measurement
  showed the same for URLSession. So the exposure is small but real: a redirect to the same host
  keeps the bearer, a redirect to any host keeps the other headers, and a `307`/`308` sends a
  body again. The fix is one line per site:
  `c.instanceFollowRedirects = false`, as `Push.kt` and `Updater.kt` already do, and
  `.followRedirects(false).followSslRedirects(false)` on the realtime client. A `3xx` then comes
  back as the response code, and these callers already treat that as a failure (they want
  `200` or `204`).

## Security audit follow-up (2026-12-03): push gateway, release and docs

Nothing under `apps/android/` was changed for these.

- **Docs now say Google push is on by default (no app change needed).** `docs/SECURITY.md` and
  `docs/PUSH.md` used to say the Android app would turn FCM on "in a later update". They now
  describe what 0.54 does: in the official (FCM) build it is on by default, the app creates an
  FCM token and a Firebase Installation on the first foreground with a skwod open, and
  Preferences, "Push through Google (FCM)" turns it off. If you change that default or add a
  prompt, tell us so the docs follow.
- **Requested, low: delete the FCM token when the last skwod is signed out.** Today sign-out
  and leave revoke that skwod's credential, but the token and the Installation stay at Google
  until the switch is turned off (`FcmBridge.forget()` runs only from `FcmPush.disable`).
  Calling the same `forget()` once no skwod is signed in would leave nothing at Google for a
  phone that uses Skwod no more. Optional, your design: ask before the first `FcmPush.ensure`.
- **Push gateway (deployed by the publisher):** raw-token wakes are off, failed wakes are no
  longer counted, and a ring's "dead token" mark no longer affects alerts to the same string.
  The FCM paths are unchanged; no Android change is needed.
- **Release:** `package-release.sh` and `publish-release.sh` now refuse an apk not signed by the
  official certificate (`tools/release/official-signers.txt`, SHA-256 `5aa63ff4…051f`). Your own
  builds are unaffected; only the official release path checks it.

## Song search shows only clean versions (owner-reported: "it's only showing clean versions. We also want explicit songs on there.")

- **Cause (measured December 2026, not an app bug):** Apple's iTunes `/search` endpoint no
  longer returns any song whose `trackExplicitness` is `explicit`, whatever `explicit=Yes`,
  `country` or `lang` say. A song with a clean edition comes back only as that edition
  (`"cleaned"`), and a song without one is missing. `/lookup` is not filtered:
  `/lookup?id=<artistId>&entity=song&limit=200` returns the artist's explicit editions too.
- **Apple app (next version):** after the search, it looks up (in parallel, cached per artist for
  the session) the 3 artists with the most `"cleaned"` results. It puts each clean song's
  explicit twin right before it: same `artistId` and title (letters and digits only, case and
  accents folded); of several, the same album first, then the closest `trackTimeMillis`. Each
  explicit song is used once. The lookup holds the results back for 2.5 s at most; after that
  the clean results show. Explicit rows have a small "E" badge, and so do the song cards in
  posts, stories and chats. Rules and tests: `ITunesSearch` in
  `apps/apple/Sources/MusicSearch.swift` and `apps/apple/Tests/MusicSearchTests.swift`.
- **Wire (backwards compatible):** the music card JSON gets an optional `"explicit": true`,
  written only for explicit songs. Clean cards are byte-for-byte unchanged, and
  `MusicTrack.fromJson` in `Attachments.kt` already ignores unknown keys, so nothing breaks.
  To show the badge: read `explicit` in `fromJson`, write it in `toJson` only when true, and
  set it in `MusicSearch.parse` from `trackExplicitness == "explicit"`.
- **Android today (read only, not run):** `MusicSearch.url` in `Music.kt` calls the same
  `/search` endpoint, so it has the same clean-only problem. The race problems the Apple sheet
  had are not there: `LaunchedEffect(term)` in `ui/MusicSearchDialog.kt` cancels the previous
  search on every keystroke, so an older answer can't overwrite a newer one.

## Requests: chess

The owner wants a better in-chat chess game **on every platform**, and the Apple app now has it.
These are requests. How it looks on Android is your call, in your design. I didn't change
anything under `apps/android/`. I only read `ui/ChessScreen.kt` and `GameSync.kt`, and didn't run
them.

### 1. The wire format, v2 (needed for the rest)

- **Spec:** [`docs/GAMES.md`](../../docs/GAMES.md). It covers the messages, the fields, how every
  device reaches the same game from the snapshots it holds, the clock rules and the result rules.
- **It is backward-compatible both ways.** A v2 snapshot keeps all six v1 fields (`seq`,
  `cells`, `turn`, `white`, `black`, `by`), filled exactly as today, and adds optional ones:
  `v`, `kind`, `gid`, `start`, `moves`, `tc`, `clock`, `at`, `result`, `flag`.
  - Today's `ChessSnapshot.fromJson` ignores the extra keys, so the current Android app keeps
    playing against the new Apple app.
  - In that case the Apple app follows Android's moves from the board and turns clocks off for
    that game, with a notice.
- **Two rules matter most:**
  - Take the author of a move or resignation from the decrypted message (`authorId`, with
    `__me__` meaning yourself), never from `by`.
  - At an equal `seq`, rank new game > resign > move > flag before the `by` tiebreak.
- If it helps, `apps/apple/Tests/ChessTests.swift` is a good list of cases to mirror in
  `testDebugUnitTest`: perft counts, SAN, clocks, and two simulated devices agreeing.

### 2. The win bug: Android has it too

- **Owner's report:** "I won, but it never showed I won".
- **The cause, on both platforms:** there was no end of game at all.
  - Moves were checked only for each piece's pattern. Nothing stopped a move into check, so
    check, checkmate and stalemate never existed.
  - There was no resignation and no result field on the wire.
  - The status line could only say "White/Black to move".
  - A "win" was a captured king, and the game simply went on.
- **The same holds in `ChessScreen.kt`:**
  - `legal()` has no king-safety test, no castling and no en passant;
  - nothing computes or shows a result;
  - `ChessSnapshot` has no result.
- **The fix** is the rules, the result derived from the move list by every device, and the
  resign and flag messages in the spec. Both players then always see the same result.
- **A second, small bug in the same file:** the `seat` block reads `black == me -> true`, so a
  player in the Black seat is told "you're White ♔". It should be `false`.

### 3. Features the owner asked for (Apple builds, for reference only)

- **Board and pieces "like the popular chess sites":**
  - a two-tone board with coordinates on the edges;
  - last-move highlight, legal-move dots, check highlight, selected-square highlight;
  - pieces that slide when they move, and a flip-board button.
  - The Apple app bundles the openly licensed "cburnett" piece set as vectors. It is
    BSD-licensed: the text is in `apps/apple/Resources/LICENSE-chess-pieces.txt`, and the pieces
    are listed in `THIRD-PARTY-NOTICES.md`. The same SVGs work as Android vector drawables, or
    you can choose another openly licensed set.
- **Move list:**
  - numbered standard algebraic notation (SAN), scrollable;
  - step back and forward, jump to the start or the end, and tap a move to see that position;
  - while an old position is shown, the board is read-only, with a clear "back to live" control.
- **Captured pieces** beside each player's name, with the material difference (+N).
- **Clocks:**
  - when starting a game, choose none, 1, 3, 5, 10 or 30 minutes, with an optional increment
    (e.g. 3|2, 10|5);
  - both clocks are shown, and the side to move counts down;
  - a fallen flag loses, or draws if the opponent can't mate.
  - The sync rules, including the plausibility check on the opponent's reported time, are in the
    spec's "Clocks" section.
- **Mini board:** collapse the game into a small live board so people can keep chatting and
  playing. It updates live, takes moves, and taps to expand, and hiding it never ends the game.
  - Apple: a draggable floating board inside the chat on iPhone and iPad, and the sidebar on Mac.
  - A picture-in-picture-style overlay in the conversation would fit Android, but that's your call.
- **End of game:**
  - "You won!" with a full-screen confetti burst, replaced by a static banner when the system
    asks for reduced motion;
  - the loser sees "<name> won", with checkmate, resignation or time as the reason;
  - a draw has its own message with its reason.
## Server and p2p fixes from the 2026-12-03 shipping audit (nothing required)

None of these needs an Android change; they are listed so nothing surprises you.

- **WebSocket frames are capped**: 64 KiB from a member, 4 KiB from an account still waiting
  for approval (it may only subscribe to its own `user:` topic, where `join_approved` arrives).
  A larger frame closes the socket. Every frame the app sends today is far smaller.
- **The p2p LiveKit front forwards only `GET /rtc` and plain paths under it** (`/rtc/validate`,
  `/rtc/v1`). The LiveKit SDK uses nothing else.
- **`mention_user_ids`, `reply_to_id`** on the message routes: at most 64 ids of at most 64
  characters (the app sends none).
- **Optional, for parity later:** a group conversation can now be left with
  `POST /api/dms/:id/leave`; on the legacy DM routes a block refuses edits and reactions too.
- **Core (`skwod-net`, shared):** relay URLs in a host's DHT record are filtered to the
  allow-listed public relays, as invite links already were. This reaches Android with the next
  core build; no app code is involved.
## Shipping audit (2026-12-03): core and Apple fixes, and what they mean for Android

The audit is `docs/security/AUDIT-2026-12-03-mythos-skwod-shipping.md` in the monorepo. These
fixes are in the shared core (`core/`) and the Apple app; nothing under `apps/android/` was
changed. Read from the Android sources, not run on a device.

**Comes with the next core, no Android change needed:**

- **M1, device removals.** The sibling set, the removals and the account key now travel in one
  sealed envelope (`SiblingSync`) that a sibling acknowledges by digest; re-sends have no attempt
  cap. All inside the core; the FFI is unchanged.
- **M2, busy caches.** `attachCache` now throws for a cache that is busy or locked, or on an I/O
  error, and moves a cache aside only when SQLite says "not a database" under the key. Your
  `bind` already treats a throw as "couldn't open, nothing set up" (`AppModel.kt`, around line
  612), which is exactly right.
- **M3, unreadable saved state.** A stored state that does not parse is kept in a side slot inside
  the cache, and `cacheWasReset()` now also reports it. Your existing "This device's data could
  not be read" notice covers it.
- **L3, device names** are sealed bound to the device's identity key. A 0.54 device shows a newer
  device as unnamed until it updates. `DeviceInfo` has a new field `nameVerified` (default
  `false`): when a name is shown and it is `false`, the name is the host's word (an old build's
  unbound name, or a device nobody here approved). The Apple device list adds an orange "Name not
  verified" line under such a row; showing something similar on Android is your call.
- **L7, DM replies** are filed by arrival time; the sender's time is kept as `sentAt`, as for
  plain DMs.
- **L8, failure reasons.** The host's sentence in `pendingSends(...).error` is now one line of at
  most 160 characters, with control and direction characters removed.
- **L9, call servers.** `voiceToken` refuses a cleartext (`ws://`, `http://`) call server other
  than the p2p tunnel and the Mac's own loopback one.
- **L10.** `kvRead` / `kvWrite` (and `kvGet` / `kvSet`) refuse the core's own keys
  (`key-backup-config`, `key-backup-config-pending`, anything starting `trust|`); Android uses
  none of them. `beaconTorDiagnose` is no longer exported (Android never called it). A signed
  address record must name a public origin.

**Requests (your call how):**

1. **Delete every set-aside copy on erase (M2).** The core no longer replaces an earlier set-aside
   copy: the first goes to `<cache>.unreadable`, later ones to `<cache>.unreadable-1`, `-2`, …,
   each with its own `-wal` / `-shm` / `-journal`. `deleteCache` in `AppModel.kt` (around line
   2915) deletes only `<cache>` and `<cache>.unreadable`; each copy still holds a keyed identity.
   Deleting every file in the cache's folder whose name starts with `<cache file name>.unreadable`
   matches what the core's `erase_device` and the Apple app now do (`CacheFiles` in
   `apps/apple/Sources/WorkspaceIsolation.swift`).
2. **Freshness on automatic checks (M13, LOW on Android).** `Updater.kt` treats an expired
   statement as valid and still offers the newer build it names (around line 268), compares only
   with the installed build (around 293), and stores `updateKnownBuild` without using it to refuse
   a lower one (around 200); the stale message shows only on a manual check. The Mac now
   remembers the newest statement it has seen (`issued` and build) and calls a statement stale,
   on automatic checks too, when it is expired, issued before one seen, or names an older build
   than one seen (`UpdateFreshness` in `apps/apple/Sources/UpdateManifest.swift`, tests in
   `UpdateManifestTests.swift`). The same rule fits Android. The statement now also carries a
   `macos` entry, which Android can ignore.
3. **A push's own text is never shown (L33).** The Firebase SDK displays a `notification` block
   by itself (`FcmBridge.kt`, around lines 73 to 77). The gateway sends data-only messages, but
   whoever can send through the publisher's FCM credentials could put any text in one. Dropping
   notification-type messages (or replacing their text with the generic line) closes it, as the
   Apple extension now does before anything else.
4. **Link-preview pictures stay on the provider's image hosts across redirects (L36).** In
   `LinkPreviewFetcher.kt` (around line 135) a provider's picture may redirect to any public https
   host. SECURITY.md says provider image hosts only. The Apple app now checks every hop of a
   provider's picture against that provider's image hosts (`pictureHopAllowed` in
   `LinkPreviewProviders.swift`).
## Requests: stay in voice while chatting (owner-reported: "We need to be able to be in a voice channel and chat at the same time. Right now there's only an option to leave.")

Nothing under `apps/android/` was changed for this. The design is yours; this is the behaviour
the Apple app now has, for you to decide on.

- **The behaviour asked for:** joining a server's voice room no longer takes over the app. The
  call (audio, the LiveKit room, the per-call E2EE media keys and their refresh) keeps running
  while the user goes anywhere else: other channels' chat, DMs, the feed, the server list.
  The full call view can be minimized back to the app and opened again. **Leave** stays an
  explicit button. A screen going away never ends the call.
- **Apple app (next version):**
  - Joining from the Voice row connects and shows a "voice connected" surface. It does not
    open the full call view. Answering a ring does open it.
  - Mac and iPad: a panel at the bottom of the sidebar (above the user panel / you-bar). It shows
    the status ("Connecting…", "Voice connected", "Disconnected"), the room and server
    ("General · ‹server›"), and three bars for the link quality (LiveKit's own
    `ConnectionQuality` for the local participant). Its controls are mute, deafen, camera, open
    the call and disconnect. iPhone: a slim bar above the you-bar on the channel list and at the
    top of the chat page, with mute and leave, a camera-on mark, and tap-to-open.
  - The full call view's top-left button is "Minimize" (Escape on the Mac). The red button
    leaves.
  - Deafen sets every remote audio track's volume to 0 and mutes the microphone. Undeafening
    turns the microphone back on if it was on before. Unmuting while deafened also undeafens.
  - One call at a time: joining another server's voice room while in one asks "Switch voice
    channels?". On Switch, it leaves the old room (waiting for its disconnect) before joining
    the new one.
  - What still ends a call: Leave; the system call screen; switching to another skwod, or that
    skwod's session ending (the call's keys travel through that skwod's client, so a call is
    never left running on a skwod the app no longer has bound); the app lock locking (nothing
    of the app is mounted while locked, and before this change that took the call down too);
    and, on the Mac, closing the last window. A call that fails while minimized opens the full
    view with the reason. In the background it is let go of.
  - Rules and tests: `VoiceCallState` in `apps/apple/Sources/VoiceCallState.swift` and
    `apps/apple/Tests/VoiceCallTests.swift`. The panel and bar are in `VoicePanel.swift`.
- **Android today (read only, not run):** the call lives inside the call screen.
  `VoiceCallScreen` in `ui/CallScreen.kt` holds the `Room` in `remember` state and tears it down
  in `DisposableEffect(Unit) { onDispose { teardown() } }`, so the call ends whenever the
  screen leaves composition. It is shown in a `CallWindow` from `MainScreen.kt`
  (`callServer` for an answered ring, `voiceCallServer` from the Voice row), which covers the
  app. To keep the call while chatting, the `Room` and its key refresh would have to move out of
  the composable into something longer-lived. One option is `CallState` in
  `ConnectionService.kt`, next to `CallService`, which already keeps the process alive with the
  ongoing-call notification and its Hang up button. The call window would then close without
  calling `teardown()`. Keep "Calls: their window fits the screen" (`CallWindow`, `callInsets`)
  as it is.

## Request: chess board colours (owner's call, 2026-12-04)

The owner wants the chess board in Skwod's own colours, not the classic green. On Apple
(`apps/apple/Sources/ChessView.swift`, `ChessPalette`):

- It's still a checkerboard, with flat, matte fills and no gloss.
- Both tones run along the screen diagonal, from the logo's cyan at the top left to its blue at
  the bottom right. The gradient stays fixed on screen whichever side is at the bottom.
  - Light squares: rgb(0.792, 0.945, 0.976) to rgb(0.776, 0.843, 0.965).
  - Dark squares: rgb(0.137, 0.643, 0.792) to rgb(0.231, 0.384, 0.824).
  - Linear in RGB, with t = (screenCol + screenRow) / 14.
- Coordinates use the opposite tone of their square.
- Highlights (last move, selection, check, move hints) are unchanged.

Match it however suits the Android board; the colours are the part that matters.

## Suggestion: look-alike check per row (perf, 2026-12-04)

On Apple, checking every name drawn on screen against the whole contact book and roster was a
large part of the chat's catch-up cost (287 ms → 13 ms once the shapes were indexed once per
book/roster change). Android already has the index (`Contacts.CollisionSet`), but the
convenience `collides(userId, name, book, roster)` (Contacts.kt:121) builds a fresh one on every
call. Worth checking it isn't called once per message row. Your call; no change made.

## Security fix made: a provider's preview picture stays on its image hosts (2026-12-04)

`LinkPreviewFetcher.get` checked a big site's picture address against that site's image hosts
when it was read from the answer, but followed the picture's redirects to any public host. A
redirect from an image host could send your phone (and its IP address) to a third party. Every
hop of a provider's picture now has to be on that provider's image hosts
(`LinkPreviewProviders.pictureHopAllowed`), as in the Apple app. A plain link's own picture is
unchanged. No screen changes. Separate commit so it can be taken on its own.

## Fix made: X previews try every picture until one works (2026-12-04)

Owner report: X previews come without a thumbnail. Both apps asked for one picture only, the
page's `og:image` (X serves `name=large`, up to ~1 MB); if that one failed, the card went out
without a picture and fxtwitter's media and the author's picture were never tried. Now every
picture of the post is kept (`Page.fallbacks`) and tried in order (`pictureCandidates`: X's
small rendition, then as given, then the next answer's, then the author's), and on the 8 s
deadline the text already read is sent instead of nothing. Video and GIF covers are asked small
too. No change to the card or any screen.

## Change made (owner's call): role tools only for role managers (2026-12-04)

Owner: roles looked creatable by anyone. The host already refuses role changes without Manage
Roles (403), but every member saw the tools. Now only the owner and members whose
roles grant Manage Roles or Administrator (`RoleRule.mayManageRoles`, `AppModel.mayManageRoles`,
mirroring `InviteRule`) see them. Per screen:

- Drawer header menu: "Manage permissions" shows only for them (checked when the menu opens).
- Permissions sheet (`RolesSheet`): "Create a role", "Assign" and the delete icon only for them;
  everyone else who reaches it sees the roles read-only.
- Members sheet, a member's dialog: the "Roles" toggles only for them.
- The server long-press menu was already owner-only for permissions: unchanged.

No look changes; nothing moved. Overlaps your screens: your call before merge.

## Change made (owner's call): one "Add a device" instead of Add and Link (2026-12-04)

Owner: two buttons for one job confused people. Now one, "Add a device", on every platform. No
protocol, server or core change: both ways in work exactly as before. Per screen:

- Devices: the "Link a device…" button is removed. "Add a device" stays where it was (it reads
  "Add a device (a device is waiting)" when a request came in, as the Link button used to).
- Add a device dialog: with QR available, unchanged plus a text button under it, "Scan the new
  device's code instead" (opens the old Link dialog, now titled "Add a device", with "Show a code
  for the new device instead" to go back). Without QR (host has it off, or not reachable by key)
  it goes straight to that scan/type dialog, which then says "Sign in on the new device with your
  username and password, then scan its code here." The old "Use Link a device instead" errors are gone.
- Erase this device: "Link another device" → "Add another device", opens the Add a device dialog.
- New device: "Link from another device" → "Use your other device" (chooser card and its dialog
  title, instruction now points at Profile → Devices → Add a device → "Scan the new device's code instead").
- Wording only: the reset screen's "Use your other device instead", the "already has a device" error,
  the join/server-recovery hints, the device-limit line, the address dialog, and the security
  notices ("New device added").

Every safety sentence stays. Strings are in `AddDeviceCopy` (unit-tested). No look changes.

## Change made (owner's call): the standing invite link (2026-12-04)

Owner: one long-lived invite link per server, like a community link. The host now has it (server
`GET/DELETE /api/servers/<id>/standing-invite`, `POST …/reset`): it never expires and has no use
limit, but everyone it brings in waits for approval and the pending cap still holds. Only the
owner and members with Manage Invites or Administrator get it (403 otherwise). Needs the matching
server update; with an older server the card just shows the spinner/failure line and the 7-day
invites work as before. Per screen:

- Server long-press menu: for those members, "Copy Skwod link" becomes "Copy invite link" and
  copies the standing link (everyone else still gets the Skwod link).
- Invite screen (`SecureJoinScreen`): a new first card, "Invite link", with the link (copy, share),
  its QR, the waiting count, "Reset link" and "Turn off" (confirmed), or "Turn on" when off. The
  "Create an invite" card below is renamed "Or make an invite that works for 7 days" and is
  otherwise unchanged.
- Sign-in error with a plain link and no account: "…needs an invite link from the owner or an admin."

Same card style (`Card2`, `CopyRow`) as the rest of the screen; no other look changes.

## Change made (owner's call): Mirror for photos (2026-12-04)

- Photo editor, Crop tab: a Mirror button (`Icons.Filled.Flip`) next to Rotate; accent-tinted when on.
- Story/post editor top bar: a Mirror button next to Crop and rotate; flips the photo at once.

The flip is in the pixels (`PhotoEdit.mirrored`, applied after the EXIF orientation and the
quarter turns) and the result is a fresh JPEG with no metadata, as every edit. Front camera: the
app uses the system camera app, whose own setting decides whether a selfie is saved mirrored;
Skwod applies whatever EXIF orientation it writes (flips included), so nothing to fix here.
Song/music code untouched.

## Change made (owner's call): link previews without "Add preview" (2026-12-04)

Owner: "stop having to click allow for link previews; it should work automatically across all
apps." The owner authorised this Android change for this release ahead of your review: it alters
the 0.54 "Add preview" flow on your list, so it is your call before merge.

- Composer: the first-time "Not now / Add preview" dialog is gone, and so is the "Add preview"
  chip for most links. When the person types or pastes a link (Link previews on, not editing),
  its preview is fetched automatically once the link looks finished (something typed after it,
  or it arrived in one paste) and 700 ms pass with no further edit (`ComposerLinkPreview.typed`,
  `pending`, `tick`, `autoFetch`, a `LaunchedEffect` in `rememberComposerLinkPreview`).
- Security review: a link with a query string (`?…`) can carry a one-time token (sign-in links,
  password resets, private shares). Such a link is automatic only if `LinkPreviewProviders`
  matches it (its requests are rebuilt from the post id, never carrying the query); any other
  link with a query keeps your "Add preview" chip, unchanged in look, for that link only, and a
  tap fetches it with no dialog (`ComposerLinkPreview.autoFetchAllowed`, `chipLink`, `add`). The card shows as before
  (`LinkPreviewCard` with its ×, unchanged). A new first link cancels and starts over; a removed
  card's link, or one that gave nothing, is not fetched again for that draft; a failure shows
  nothing; while it loads nothing is shown (the spinner lived in the chip).
- Security review: a draft the app sets (kept from before, given back after a failed send) is
  never fetched for until the person edits it; only the message field's own `onValueChange`
  schedules a fetch (one call added in `DmsScreen` and `SpacesScreen`).
- Unchanged: edits carry no preview and fetch nothing; sending never waits (no card yet, no
  preview); the proxy check, the pinned public-only client, provider allowlists and caps; no
  fetch on the receiving side; `LinkPolicy.withoutPreviewedLink`.
- Settings → Appearance → Link previews: the description now states what the site sees
  (`LINK_PREVIEW_EXPLAINER`, the old dialog's text). Still on by default. The unused
  `linkPreviewExplained` flag is removed.

No look changes beyond the dialog going away and the chip showing only for links with a query.
