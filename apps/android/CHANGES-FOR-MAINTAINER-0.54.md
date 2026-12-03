# Android compatibility change — Skwod 0.54

This lists every change to `apps/android/` in 0.54 that is **not** the Android maintainer's own
work, so it can be reviewed. Your three commits from pull request #9 and the agent rules from #10
are in 0.54 with your authorship. Where they conflicted, your side was taken. A separate commit
then puts back only what is listed below.

Each item is one of four kinds:

- **Security / privacy**: needed on every platform; it keeps your design.
- **Core compatibility**: needed for the 0.54 core or server.
- **Owner-requested**: asked for by the project owner, not you. Please review it.
- **Uncertain**: kept for 0.54, but whether it is needed is open. Say if you want it out.

## Owner decisions (0.54)

The project owner has decided every open point in this document. This section is the complete
list, written so that you (or an agent working for you) can act on it. Each item says what
changed from your code, why, and what, if anything, you should do.

### The seven differences from your pull request

1. **Pictures load when the message syncs, not when it scrolls into view.**
   - **Why:** privacy. The host sees every download, so a fetch on view tells it when you read
     the message.
   - **Now:** the sync-time cap is your 15 MB (`AttachmentLimits.AUTO_MAX_BYTES` equals
     `MediaPreview.AUTO_LOAD_BYTES`). On mobile data or Data Saver, or above 15 MB, a picture
     loads on tap.
   - **You:** nothing.
2. **Videos play on tap; they are not fetched on view.** Same reason. **You:** nothing.
3. **Neutral names for sent media** (`photo-<send seconds>.<ext>`, `MediaSniff.neutralName`). The
   name you pick must not carry the capture time. **You:** nothing.
4. **The second camera in posts and stories stays for now** (`rememberCameraCapture`).
   **You:** you are welcome to swap in your `CameraCapture` there.
5. **The photo editor in chat.** **You:** please add it to your own picker flow, in your design,
   for example as an optional "Edit" step that keeps direct send as the default. (This is also
   request 1 below.)
6. **The new log-in and account screens stay.**
   - **Why:** they carry security checks:
     - the pinned key is checked before a password is sent;
     - "Sign in to …?" shows the host key;
     - the join confirmation.
   - **You:** restyle them as you like, but keep those checks.
7. **The key-hold UI and the link-preview UI on your screens are required.**
   - **What they are:** the banner, member notes and held-send line; the "Add preview" chip and the
     cards.
   - **Why:** without them a conversation with a changed key stops, and previews would be
     fetched by recipients.
   - **You:** keep them working when you restyle.

### Screen privacy

- Screenshot blocking and the hidden recent-apps preview stay **off by default**, as you set them.
  The switches are in Profile → Privacy ("Block screenshots and screen recording", "Hide Skwod in
  recent apps").
- **Only an explicit choice is stored** (`AppSettings`, `ScreenSecurityDefault`). Nothing stored
  means the current default, so a changed default reaches every install that never touched the
  switch.
- Before 0.54 the app wrote the default as if it were chosen. The old value is migrated once: an
  "on" is kept, and an "off" is forgotten.
- **Screenshots are always blocked on the secret screens**, whatever the setting:
  - the recovery key and restoring with it;
  - the backup passphrase;
  - the device-link QR and code;
  - the pairing QR and emoji pick;
  - the safety number.

  They are dialogs, so this is `SecretDialog.properties` (`SecureFlagPolicy.SecureOn`) on each.
  The look is unchanged.
- The incoming-call screen now applies your setting too.
- **You:** nothing.

### Self-update is opt-in per build

- `SKWOD_SELF_UPDATE` is on only with `-Pskwod.selfUpdate=true` or `selfUpdate=true` in
  `keystore.properties`. The official release turns it on.
- Off (your builds): `REQUEST_INSTALL_PACKAGES` is removed from the merged manifest, and the app
  never checks GitHub for updates.
- **You:** nothing. Your `selfUpdate=false` keeps working, and is now also the default.

### Push through Google (FCM)

The owner approved adding this to the Android app. It follows `PUSH-GATEWAY-SPEC.md`.

- **Configuration:**
  - The build needs four Firebase values, as Gradle properties `skwod.fcm.projectId`,
    `skwod.fcm.gcmSenderId`, `skwod.fcm.applicationId` and `skwod.fcm.apiKey`.
  - They can come from `-P…`, from a properties file named by `-Pskwod.fcm.file=…`, or from a
    gitignored `apps/android/fcm.properties`. The gateway is `-Pskwod.pushGateway=https://…`.
  - The official release supplies them from a local file that is never committed.
- **Without them** (your builds, F-Droid-style builds): there is no Firebase code, Google library or
  Firebase manifest entry in the app at all (`src/nofcm`, like the paywall), and the connection
  service works exactly as before. The Firebase manifest entries are in `src/fcm/AndroidManifest.xml`
  (and `src/fcm-noselfupdate/`), an overlay used only in an FCM build.
- **With them:**
  - Firebase Messaging only, started by the app itself (`FcmBridge`).
  - No google-services plugin. No Analytics, Crashlytics or other measurement library.
  - Auto-init is off. The delivery-metrics export is off, and its transport is never registered.
  - In front, the open skwod gets a wake credential from the gateway, which is handed to that
    skwod (`FcmPush` in `Push.kt`).
  - A wake is data-only: `kind` and an opaque `skwod_cred`, which the app maps to its skwod.
    - A message wake syncs that skwod and notifies through `MessageNotifier`, with your preview
      and privacy rules.
    - A call wake rings from the server's kept ring.
    - An unknown `skwod_cred` does nothing.
    - If the work can't finish in time (about 9 s), a generic line ("New message" / "Skwod
      call") is shown.
    - A wake for a skwod that is not the open one also shows the generic line, without syncing
      it. Only the open skwod is kept connected today.
- **Fallback:**
  - With a live credential, the connection service and its notification stop.
  - They come back by themselves when push isn't possible: no Play services, no configuration,
    the switch is off, or registration failed.
  - Sign-out, leaving and erase revoke that skwod's credential.
- **Preferences:** "Push through Google (FCM)". It is shown only where push is possible and is on
  by default. Its line says Google sees when your phone is woken, never the content or the sender.
  Off: every credential is revoked, the FCM token and Firebase Installation are deleted, and the
  connection service takes over.
- **What Google sees:**
  - when the phone is woken;
  - an opaque per-registration id;
  - the FCM token and Firebase Installation id that Messaging needs;
  - Firebase's SDK-version heartbeat header on those requests.

  Google never sees content, who sent it, or which skwod.
- **Limits for now:** only the skwod that is open is registered, as only it is kept connected
  today. The per-skwod dial budget from the spec is not ported yet.
- **You:** please review the wording of your battery dialogs ("Notifications without Google").
  They are unchanged and only appear for the connection. "Stay connected for notifications" now
  says Google wakes the phone when push is in use.

### Unverified-device notice and key-hold banner (L2)

- The "Unverified device for <name>" notice no longer has **Accept**. The core can only accept a
  contact's held keys as a whole set, so Accept took on every held key. It offers **Open
  conversation** (a plain OK when there is no conversation with them); the banner there has
  Accept / Verify / Block for exactly what it shows.
- When the core raises `identity_changed` again (a held key was quietly replaced), the DM banner
  drops the fingerprint it froze and is drawn again (`AppModel.keyChangeRevision`). An open
  key-hold note dialog closes.
- **You:** nothing.

### Other security fixes (no change to your design)

- **M7, blocked people's pictures:** they are fetched at sync time under the same rule as
  everyone's, then deleted unread (never decrypted, cached or shown). Belt and braces: the host
  already knows blocks, because it enforces them.
  - This covers what reaches the app: DMs and live channel events. Channel history leaves a
    blocked author's messages out before the app sees them, which reveals nothing the host lacks.
- **L4, no cover art:** audio sent from a container (M4A and similar) goes with no thumbnail. Its
  embedded cover art was the thumbnail before.
- **L6, link previews:**
  - no proxy is ever used, and with a proxy configured no preview is fetched;
  - the page's picture must be JPEG, PNG, WebP or GIF by its own header, and at most 16 MP, before
    it is decoded.
- **L7, more formats recognised:**
  - CAF and AC-3 / E-AC-3 are refused;
  - MXF goes through the video scrub, which refuses it;
  - AIFF was already refused.
- **L8, downloads and wipes:** a tapped download is tied to the cache generation. A file that
  lands after a wipe (sign-out, erase) is deleted.

### Your decision: emoji fonts (L9)

With Blob emoji **off**, the app uses the phone's downloadable emoji font through Google Play
services (`DefaultEmojiCompatConfig` in `EmojiStyle`), which can contact Google to fetch or update
it. With Blob emoji on (your default) nothing is fetched. Nothing was changed. One option: with
Blob emoji off, use no EmojiCompat at all, so only the phone's own font is used.

## Where 0.54 differs from your pull request

1. **Pictures are not fetched when they scroll into view** (security / privacy).
   - **Before:** your `ImageAttachment` fetched pictures up to 15 MB as soon as the row was on
     screen.
   - **Why it changed:** the host sees every download, so a fetch on view tells it when someone
     looked at a message, like a read receipt.
   - **Now:** pictures up to 15 MB (your size) are fetched when the message *syncs*
     (`AttachmentPrefetch`), and never on a metered or Data Saver connection. The row uses the
     cached file if there is one; otherwise a tap fetches it.
   - **Unchanged:** your `MediaPreview` sizes, sharp decode and border apply once the file is on
     the phone.
   - **Consequence:** on mobile data, or for pictures over 15 MB, the chat shows your sharper
     preview (`previewJpeg`, up to 960 px) until the picture is tapped.
   - **Could be:** a Preferences switch to also fetch on mobile data.
2. **Videos are not fetched when they scroll into view** (security / privacy).
   - **Why:** the same reason as pictures. Videos also have no sync-time fetch, so a video is
     fetched when Play is tapped, and only then does your video-frame cover replace the sender's
     poster.
   - **Could be:** fetch small videos at sync time, like pictures.
3. **Sent photo name** (privacy): a sent photo is named `photo-<send seconds>.<ext>`
   (`MediaSniff.neutralName`) rather than `photo-<milliseconds>`. Your `previewJpeg` is used for
   its preview, as you wrote it.
4. **`SkLink`** (the colour of links in messages) is defined as your `SkAccent`, so links keep your
   cyan. The name stays only because 0.54 code uses it.
5. **A second camera, for posts and stories** (owner-requested; it came with a bug fix).
   - **Before:** the old capture returned a thumbnail of about 200 px and launched without the
     CAMERA permission.
   - **Now:** `rememberCameraCapture` (`ui/CameraCapture.kt`) takes full-size photos for the post
     composer and story editor. It writes to `skwod-capture/`; your `CameraCapture` (channels)
     writes to `skwod-camera/`. Both are in `file_paths.xml`.
   - **Could be:** use your `CameraCapture` there instead.
6. **The photo editor is not in chat.** The owner's editor (filters, crop, rotate) was wired in
   front of the chat pickers. That conflicted with your channel picker and camera flow, so it was
   left out of chat (channels and DMs alike). Your pickers send directly, as you designed them.

Your screen-privacy defaults (screenshot blocking off, the recent-apps preview not hidden) are
kept; the owner has decided on them (see "Owner decisions (0.54)").

Kept from your side where we had a different version: mention weight (SemiBold), link colour, the
plain "Copy" buttons on the recovery-key and account-security screens, and your picture box sizing.

## Security and privacy fixes (keep your design)

- **Media scrubbing on every send path** (`VideoScrub`, `VideoScrubRules`, `MediaSniff`,
  `MediaRules`, `Uploads`, `Attachments`):
  - a video leaves with picture and sound only;
  - video NAL units are allowlisted;
  - sound is re-encoded to AAC;
  - a container counts as video unless it is proven to be sound only;
  - animated pictures keep only an allowlist of blocks;
  - MP3, FLAC and WAV files leave without their tags, with whole MP3 frames only (`PlainAudio`);
  - media gets neutral file names.

  Your pickers, camera and DM gallery all go through `Uploads.prepare` / `prepareImage`, so all of
  them are covered.
- **Sender-made link previews** (`LinkPreviews`, `LinkPreviewFetcher`, `ui/LinkPreviewViews`, the
  "Link previews" setting in `ConnectionViews`, the trailer handling in `Mentions` and
  `Attachments`):
  - the page is fetched only when "Add preview" is tapped;
  - each fetch uses a fresh client and TLS context and a pinned address, sends no Accept-Language
    header, and is read by a 64 KB bounded parser;
  - the preview travels inside the encrypted message, so recipients never contact the site;
  - the card names the real host and needs its link in the text.

  The cards use your 6 dp card corners.
- **Honest links** (`ContentSafety`, `ChatText.messageText`): bare addresses become links, and a
  link whose label is its own address is shown exactly as written.
- **Pairing-code warning** (`PairingCopy`, `DeviceLinkScreens`): never send the pairing code to
  anyone.
- **Sync-time picture download** (`AttachmentPrefetch`, `Policies`, `Realtime`, `MessageNotifier`,
  `AppModel`): see items 1 and 2. A download is tied to the sender, the skwod and the cache
  generation, so signing out or wiping the cache stops it.
- **Join confirmation** (`ui/SecureJoinScreen`, `AuthScreen`): an invite to a skwod you are already
  in asks first.
- **Confirmed hosts cleanup** (`ConfirmedHosts`): the "Sign in to …?" answer for a host is
  forgotten with its skwod and on sign-out.
- **Pins before passwords** (`AccountFlow`, `AppModel.provesPinnedKey`): a classic https skwod's
  pinned key is checked before a password is sent.

## Core compatibility

- **A contact's changed key is held.** The 0.54 core holds messages to and from a contact whose
  security key changed until you **Accept** the new key, **Verify** it or **Block** it. Without
  this UI, a conversation would stop with no way forward. The parts:
  - the banner in `DmsScreen`, which keeps the old banner's shape and amber colours;
  - the note by a member's name in channels and groups;
  - the held line under a send (`SafetyDialogs`);
  - the card on `SafetyNumberScreen`;
  - the supporting code: `ui/KeyHold.kt`, `SecurityNotices.IdentityHold`, `Outbox` and
    `MessageNotifier`.

  A held arrival notifies "Message held: <name>'s security key changed", with no content.
- **Recovery-key notice dedupe**: the 0.54 core keeps a persisted notice ledger, so a recovery-key
  change is raised once per install. Your `RecoveryNoticeRule` is kept. With the 0.54 core it is
  redundant but harmless: it only skips a notice with the same change time.
- Build 54 (`versionCode 54`, `versionName "0.54"`).

## Uncertain: please review

- **The log-in screen and account flow** (`AccountFlow`, `ui/AuthScreen`, `ui/CopyButton`,
  "Copy Skwod link" in `Build46Rules` + `ServerMenus`). Since 0.54, each skwod has its own
  accounts:
  - an invite opens Create account;
  - a member signs in on another device with the skwod's link (no invite code) or a pairing code.

  This rework of your log-in screen was done before your pull request, and your `imePadding` is in
  it. It also carries security checks: the join confirmation, "Sign in to …?" with the host key,
  and pins before passwords. **It changes how the log-in screen looks.** The alternative is your
  0.53 screen with only those checks ported in. Please review and restyle it as you like.

## Owner-requested features (please review)

- **Photo editor** (`PhotoEdit`, `ui/PhotoEditor`): filters, crop, rotate, straighten. It is used
  in the **story** editor only (see item 6), with near-square corners on its tiles.
- **Post song section** (`FeedView`, `Feed`, `ui/StoryMusic`, `MusicContent(playable, clip)` in
  `AttachmentViews`): a post carries the part of its song its author picked, and the post's music
  card plays it.
- **Music playback fixes** (`MusicPlaybackRules`, `ui/StoryMusic`). Song previews now:
  - read the app's own call state instead of the phone's audio mode;
  - resume after a brief loss of audio focus;
  - are kept on the phone for a day (six at most, cleared at sign-out).
- **Camera in posts and stories**: see item 5.

## Not in 0.54 (dropped in favour of your design)

The owner's build 55 polish was taken back out of the Android app:

- the type scale (`SkFont`, `SkwodTypography`);
- the highlight on a held message row;
- the muted verified mark, and showing it on fewer surfaces;
- the owner's full-screen video player.

0.54 uses your `SkwodType`, `VideoWithControls` and `FullscreenVideo`.

## Requests from the 0.54 parity review

These are **requests, not changes**: nothing under `apps/android/` was changed for them. They are
features the Apple app has that the Android app does not (see `docs/FEATURE-PARITY-0.54.md`).
Take, adapt or decline each one, in your own design.

1. **Photo editor in chat.** On Apple, a photo picked or taken in a channel or DM opens in the
   editor (filters, crop, rotate, straighten) before Send. On Android it is in stories only, by
   design (item 6 above). Would you want it in chat, for example as an optional "Edit" step that
   leaves your direct-send flow as the default?
2. **Select part of a message's text.** Apple has "Select Text…", which opens the text in a
   selectable sheet. Android's menu offers "Copy Text" only.
3. **Unread divider and "N new" bar in DMs.** Channels have them (`SpacesScreen`), but DMs seem to
   show only the jump-to-latest arrow (`DmsScreen.JumpToLatestArrow`). Please confirm, and match
   channels if it is a gap.
4. **Drag and drop into the message box.** Apple accepts files and pictures dropped on the
   composer. This matters for tablets and Chromebooks; paste already works (`ComposerPaste`).

Already at parity, so there is nothing to do:

- the link-preview chip;
- the key-hold UI;
- pasting a pairing code;
- the post song section;
- the camera for posts and stories;
- the recovery hold countdown.

The Apple app took these from your pull request in 0.54:

- pinch to zoom the conversation text (iPhone/iPad);
- tap an avatar to see it large;
- the zoomable full-screen photo viewer;
- your preview sizes (`ThumbRule`'s 960 / 720 / 480 px steps under 90 KiB) for photo previews
  and video covers.
