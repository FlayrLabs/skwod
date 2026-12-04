# Android app — notes for AI agents and contributors

**Read this before changing anything under `apps/android/`.**

## Who directs this app

The Android app has its own maintainer (GitHub: `meandherin`), who is also its only day-to-day
Android user. They direct the app's **design** and its **Android-specific features**. Many of those
choices are deliberate and will look different from the Apple and web apps on purpose.

## Two kinds of updates

- **App updates** (anything under `apps/android/`): made by the Android maintainer. They build,
  sign and install the Android app themselves.
- **Server updates** (`server/`, and the shared `core/` the server speaks through): made by the
  server maintainer.
- Android app releases go out through the Android maintainer's own update channel
  (`RELEASING.md`, `release-ota.sh`; `Updater.MANIFEST_URL` and the pinned update key). Don't point
  the Android updater at another feed or key.

**If you are working on a server update, leave the Android app alone**, except when the server
change makes it *necessary* for the app to keep working. "Necessary" means without it the app
would stop connecting, signing in, sending/receiving messages, joining servers and channels,
making voice/video calls, or would otherwise lose a core Skwod feature. Only then:

1. Make the **smallest** Android change that restores compatibility. No redesign, no cleanup, no
   new features, no matching the Apple app.
2. Keep every design choice and feature listed below working.
3. Put **"Android compatibility change"** at the top of the pull request and say exactly what in
   the app changed and why the server update needed it, so the Android maintainer can review it.

A server change the current Android app already copes with needs no Android change at all.

## The maintainer runs their own build

The Android maintainer uses an app they build and sign themselves, updated through their own channel.
The official APK **cannot** be installed over it: it has another signing certificate and a lower
`versionCode`.

- **Never tell them to uninstall, clear data, or install the official APK.** Uninstalling erases their
  security key.
- Changes here reach them when they merge them into their build, not through the official update.
- **A feature that needs build settings, keys, a gateway or a certificate allow-list is not finished for
  them until their build can use it.** Say what it needs in the pull request and release notes ("Android
  maintainer's build: needs X"), send private values privately, and allow their certificate.
  Their certificate's SHA-256 is
  `b3524df608989f4ec60397f81b5127ad15cb494566318d3abca801a92879cb29` (not a secret).
- Their update feed, update key and version numbers live in their own build and are not in this
  repository's defaults. Say when an app update is needed because of a server update, or the reverse.
- **Ask first on overlap.** If a change replaces or alters a feature or design choice listed below, get the
  maintainer's answer before it is merged, also when the project owner asked for it. Listing it afterwards
  is not asking. An urgent security fix may go first: make it as small as possible, and say so at the top.
- Keep security fixes separate from visual or feature changes, so the fix can be taken on its own.

## Do not undo, restyle or "re-sync" their work

Unless the Android maintainer asks for it in the task you were given:

- **Do not change the look or layout** of Android screens: spacing, margins, sizes, colors,
  fonts, shapes, ordering, navigation or animations. Don't "tidy" it, and don't make it match the
  Apple or web app.
- **Do not remove, disable, hide or rework Android features they added**, even if no other
  platform has them. Examples so far:
  - Pinch to zoom the conversation text, like Google Messages (`ChatTextScale`, `pinchToScaleText`
    in `ui/ChatComfort.kt`). The pinch is caught at the window (`ChatPinch`,
    `MainActivity.dispatchTouchEvent`) so the list's scrolling can't swallow it; keep it there.
  - Tap a profile picture to see it large (`TappableAvatar` in `ui/ChatComfort.kt`).
  - Message profile pictures are 34dp and grow/shrink with the pinched text size
    (`ChatComfort.avatarSize`, `LocalChatTextScale`).
  - Conversations are drawn from the newest message up (`reverseLayout`, `StayAtNewest`): a chat opens at the
    newest message without moving, and follows the keyboard up. Scrolling never closes the
    keyboard; only a tap on the conversation or the back button does (`dismissKeyboardOnTapOrDrag`).
  - Back button order: keyboard closes → chat goes to the sidebar/main screen → app exits (`BackRule`).
  - Full-resolution camera photos (`CameraCapture`), and a zoomable full-screen photo viewer (`ZoomableImage`).
  - Narrow side margins in conversations, with a gap above the message box (`ChatComfort.BOTTOM_GAP`).
  - Photos and videos together in the attach picker (channels and DMs).
  - The + button opens a panel in the keyboard's place (`AttachPanel`, `RecentMedia`): Camera / Gallery /
    Files / Song, then the phone's newest photos and videos. Taps pick several (numbered, up to 10), shown
    above the message box (`PickedStrip`), sent in order with Send. The photo permission is asked for only
    there, and everything but the recents works without it.
  - New messages are followed (auto-jump to the newest) unless the reader has scrolled up so the
    newest message is mostly out of view (`ChatComfort.showsNewest`, `ChatScrollRule`).
  - The in-chat video player with controls: tap to show/hide, play/pause, seek bar, mute and
    full screen (`VideoWithControls`, `FullscreenVideo` in `ui/VideoPlayer.kt`). In a narrow
    (portrait) video the bar shrinks (`VideoRules.barLayout`) so full screen always fits.
    Full screen turns a sideways-filmed video itself (`VideoRules.turnsInFullscreen`, `TextureVideo`),
    whatever the phone's orientation lock says; don't swap it back to VideoView, which can't be turned.

  - The '90s look (`Theme.kt`): near-black indigo background with faint scanlines, the logo's
    cyan/blue as accents (`SkAccent`, `SkAccentBlue`, `AccentHairline`), near-square corners,
    bevelled edges (`bevel`), title-bar chat headers (`titleBar`), square avatars, monospace titles
    and times.
  - Slim, inset message box (`SlimMessageField`) and full-width message text (`ChatComfort.BODY_INDENT`).
  - Large, sharp photo previews that load in full, and sharper video covers (`MediaPreview`, `ThumbRule`).
  - Video previews take the video's own shape and fill it edge to edge, never black bars
    (`MediaPreview.videoAspect`, ContentScale.Crop, upright frames via `VideoShape`).

  - The log-in screen moves up above the keyboard (`imePadding` in `ui/AuthScreen.kt`).

  - Screenshot blocking and the hidden recent-apps preview are OFF by default (`ScreenSecurityDefault`,
    `recentsPrivacy`); the user can turn them on in Privacy.

  - Blob emoji: the bundled Blobmoji font through EmojiCompat, on by default (`EmojiStyle`,
    `assets/BlobmojiCompat.ttf`, license in `assets/licenses/`). Don't remove the font or the
    manifest entry that turns off the library's automatic emoji initializer.
  - Squid emoji: the maintainer's own face emoji, the Skwod squid in the Outline style
    (`SquidEmoji`, `ui/SquidEmojiViews.kt`, `assets/squid/outline/`), drawn in messages, reactions
    and the emoji picker; every other emoji stays a blob. Settings → Appearance → Emoji is a choice
    of Squid (outline), Blob or Phone's own (`EmojiChoice`), not an on/off switch. Only this phone
    is affected: messages still carry the normal emoji characters.
  - App settings live behind the cog at the bottom left of the main sidebar (`AppSettingsScreen`
    in `ui/Preferences.kt`): Notifications, Appearance (blob emoji, CRT effect, link previews),
    Privacy, Connection, App updates, About. Profile is only you and your Skwods (photo, Skwods,
    encryption/devices, sign out); a Skwod's own settings stay in its menu. Don't move app
    settings back into Profile or Skwod settings.
  - App updates are announced only by the banner inside Skwod, never a phone notification
    (`Updater.autoCheck`), and always worded as an app update, not a server update. The banner can be
    swiped away (`UpdateBannerRule`); the next build shows it again. Updates run outside any screen
    (`Updater.startInstall`).
  - Notification icons from the logo: plain squid = connection, squid + speech bubble = messages,
    squid + asterisk = app updates (`drawable-*/ic_stat_*.png`).
  - The connection notification's channel is `skwod.connection.quiet` at minimum importance (the
    old `skwod.connection` channel is deleted on start).

  - Link previews are the sender's (0.54: "Add preview" in the composer; since 0.55, owner's call, made
    automatically after a short pause once the person types or pastes a link; a link with a query keeps
    "Add preview" unless a provider rebuilds it, `ComposerLinkPreview`,
    `LinkPreviewWire`), drawn as the
    maintainer's card (`LinkPreviewCard`: cyan bar, pixel-font site, full-width picture). Sites whose pages
    don't describe themselves go through `LinkPreviewProviders` (fixed endpoints, host allowlists). While a card shows, the address itself is not repeated as text
    (`LinkPolicy.withoutPreviewedLink`). Settings → Link previews turns them off (its description states what the site sees).

  - A server's menu keeps "Copy Skwod link" (sign-in only, lets nobody in) for everyone; the owner and members who may
    invite also get "Copy invite link" (the standing invite) as a separate item. Never swap one for the other (`ServerMenus.kt`).

  - Calls: their window fits the screen (`CallWindow`, `callInsets`), so the buttons clear the navigation bar.
    The room token goes in the query on the tunnel (`CallSignalAuth`), because the core's front removes
    Authorization there; keep it until the core is fixed and shipped.

  - Skwod '98 and Skwod '98 Dark (`Skwod98.kt`, Settings → Appearance → Theme, `Look`; off by default): grey (or
    charcoal) windows, navy title bars, teal desktop.
    Ordinary screens use `SkInk` / `inkA` / `skTone` / `SkOnAccent` instead of fixed white, black and status
    colours; calls, the story viewer and the photo and story editors stay dark (`ClassicTheme`). A dialog's
    OK and Cancel are raised boxes (`TextButton` in `Skwod98.kt`; don't import Material's, or Material's AlertDialog).

  - Opening a chat, or coming back to it, clears its notification (`Notifications.seen`, `SeenNotices`); other chats' stay.

  - The connection bubble is tight around its words and sits at the bottom right, never beside the name (`ConnectionPillFace`, `YouBarRow`).

  - Settings → Appearance → Songs open in: Apple Music or Spotify (`SongApp`, `SpotifySong`). Sending a song is unchanged; Spotify is only
    given the title and artist, on tap. Asked once after the first server joined (`SongPrompt`).

  - The "N new messages since" bar goes by itself once the first of them has been on screen (`UnreadRule.inView`).

  - Reactions under a message are large (`ChatComfort.REACTION_SP`) and wrap onto more lines.

  - Chess opens above the conversation, which stays usable underneath (`ChatComfort.boardSide`, `ChessScreen(boardSide)`).

  - A message's menu needs a deliberate hold (`ChatComfort.HOLD_MS`, `LocalChatMoving`), so scrolling and resting a finger don't open it.

  - The CRT effect is off for new installs (`CrtDefault`); an install that already had it on keeps it.

  - Hold a reaction, or "See reactions" in a message's menu, to see who reacted (`ReactorsDialog`, `ReactorRule`).
    The menu also has "Add a reaction" and "Select Text…".
  - "New channel" in a server's menu, for every member; the host decides who may (`ServerMenu.Item.NEW_CHANNEL`).
  - Each channel shows its unread count, and no channel is highlighted for being the last one open
    (`ChannelUnreads`, `ChannelUnreadRule`).

  - Themes: "Skwod Android" (the usual look, stored as `Look.USUAL`) and "Skwod Classic" (`Look.CLASSIC`, `ClassicLook.kt`),
    an option that looks like the iPhone app: dark glass, soft glows, white accents, rounder corners (`skCorner`),
    dialogs that blur what's behind them on Android 12+ (`FrostBehind`). It is an option; never replace the Android look with it.

  - A call can be minimized (the ⌄ in the call) and keeps going while you chat; a green call bar at the top
    returns to it or hangs up (`CallState.minimized`, `CallBar`). The call's window stays, hidden and
    untouchable, so the call itself is never torn down; calls open at the top of `MainScreen` for that reason.

  - Chess follows the full rules and the version 2 format shared with the Apple app (`ChessRules.kt`, `ChessWire.kt`,
    docs/GAMES.md): legal-move dots, check and mate, castling, en passant, promotion, a numbered move list to step
    through, optional clocks, resign, and the result on both sides. The board keeps the Android squares and glyphs.

  - Holding a message highlights it and opens a compact menu directly under it, at the phone's own size whatever the
    pinch zoom; the conversation scrolls up first so the menu always fits below (`MessageMenuPopup`, `MessageMenuRule`).

  Add new ones to this list when they land.
- **Do not revert their changes** to make a merge, a refactor or a cross-platform change easier.
  Work around them, or stop and ask.

## What you may still do

- Fix real bugs: crashes, security problems, broken sending/receiving, data loss. Keep the
  maintainer's design and features intact while you do it.
- Make protocol, encryption, storage and server-compatibility changes that Skwod needs on every
  platform. If one would change how an Android screen looks or behaves, say so in the pull request
  and leave the visual part to the Android maintainer.
- If a change would touch their design or a feature listed above, **stop and ask**, or call it out
  plainly at the top of the pull request description so they can review it.

The project-wide rules in `CONTRIBUTING.md` still apply.
