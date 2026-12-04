# Feature parity, 0.54: Android, Apple (iOS, macOS) and web

What each client does, feature by feature, at 0.54. It is checked against the code, not against
the release notes.

**Kinds of row**

- **Functional**: the same feature is expected on every client.
- **Design**: a platform's own look or behaviour. No parity is expected.

**Status marks:** ✅ present · ◐ partial · ❌ absent · n/a not applicable.

**Web:** there is no web client. The website (`web/`) is the download and project site, plus the
`/join` page. That page reads an invite from the URL fragment and hands it to the installed app as
`skwod://join/…`. It makes no network request and has no chat, sign-in or crypto. The web column is
therefore left out of the tables below: every chat feature is "no client" there.

## 1. Android pull request #9 features, and where Apple stands

| Feature | Kind | Android | iOS | macOS | Apple notes |
|---|---|---|---|---|---|
| Pinch to zoom the conversation text, kept across launches | Functional | ✅ `ChatTextScale` | ✅ new | n/a | `ChatTextZoom` / `ChatTextPinch`. It steps the conversation's Dynamic Type size, so the 0.54 type scale (`DesignType`) moves as one. The Mac has no pinch-to-text convention. |
| Tap an avatar to see it large | Functional | ✅ `TappableAvatar` | ✅ new | ✅ new | `TappableAvatar` / `AvatarLargeView` on the message row's picture. |
| Conversation follows the keyboard | Functional | ✅ `KeepBottomInView` | ✅ | n/a | `KeyboardFrame` + `ChatComponents` keeps the newest row above the composer while the reader is at the bottom. |
| Back-button order | Design | ✅ `BackRule` | n/a | n/a | Android's system back. |
| Full-resolution camera photos | Functional | ✅ `CameraCapture` | ✅ | n/a | `CameraPicker` takes `.originalImage`; the editor renders at up to 4096 px (`PhotoEdit.render`), the same outbound cap as `SafeImage.outboundEdge` and Android's `OUTBOUND_EDGE`. |
| Zoomable full-screen photo viewer | Functional | ✅ `ZoomableImage` | ✅ new | ✅ new | `ZoomableImage`: pinch or trackpad pinch, double tap, and drag only while zoomed (so the sheet still swipes away). |
| Narrow margins, gap above the message box | Design | ✅ | n/a | n/a | Apple keeps its own layout. |
| Photos and videos together in the picker | Functional | ✅ | ✅ | n/a | `libraryPicker` offers `.any(of: [.images, .videos])` wherever files can be sent (channels and DMs). The Mac uses the file picker and drag and drop. |
| Auto-follow the newest message unless scrolled up | Functional | ✅ `showsNewest` | ✅ | ✅ | `ChatScrollRule.onArrival` / `stillAtBottom` (60 pt from the end), with the "↓ N new" pill otherwise. |
| In-chat video player with controls | Functional | ✅ `VideoWithControls`, `FullscreenVideo` | ✅ | ✅ | Tap opens the system player full screen: play/pause, seek, volume, AirPlay. Android plays in the row first. The difference is design. |
| '90s CRT theme | Design | ✅ | n/a | n/a | |
| Slim message box | Design | ✅ | n/a | n/a | |
| Large, sharp photo previews (960 px / 90 KiB) | Functional | ✅ `ThumbRule`, `previewJpeg` | ✅ new | ✅ new | `ChatPreview`: the same steps (960/0.72, 720/0.62, 480/0.50, then 320/0.40) and the same 90 KiB cap. It was 480 px at 0.4. Recipients already decode an embedded preview at up to 2048 px into a 340 pt frame. |
| Sharper video covers | Functional | ✅ | ✅ new | ✅ new | `AttachmentService.videoThumb` grabs at 960 px and goes through `ChatPreview`. It was 480 px at 0.45. |
| Log-in screen above the keyboard | Functional | ✅ `imePadding` | ✅ (unconfirmed) | n/a | SwiftUI keyboard avoidance. Not checked on a device. |
| Blob emoji | Design | ✅ | n/a | n/a | Apple uses the system emoji. |
| Preferences menu | Design | ✅ | n/a | n/a | It holds Android-only switches (blob emoji, CRT, connection notification). Apple's settings live in Profile. |
| Notification icons | Design | ✅ | n/a | n/a | |
| Quiet connection notification | Design | ✅ | n/a | n/a | Android keeps an always-on connection. iOS uses a blind push gateway and the notification extension. |
| Recovery-notice rule | Functional | ✅ `RecoveryNoticeRule` | ✅ | ✅ | The 0.54 core's notice ledger raises a recovery-key change once per install on every platform. |

## 2. Features Apple has that Android lacks or has differently

Each row was checked by symbol in both trees. Several commonly assumed gaps turned out to be
present on Android already; they are listed so nobody asks for them again.

| Feature | Kind | iOS | macOS | Android | Notes |
|---|---|---|---|---|---|
| Photo editor in chat (filters, crop, rotate, straighten before Send) | Functional | ✅ `photoEditorCover` | ✅ | ◐ stories only | Left out of Android chat on purpose in 0.54 (see `apps/android/CHANGES-FOR-MAINTAINER-0.54.md`, item 6). It is a question for the maintainer. |
| Select part of a message's text | Functional | ✅ "Select Text…" | ✅ | ◐ "Copy Text" only | |
| Unread divider and "N new" bar in DMs | Functional | ✅ | ✅ | ◐ channels have them; DMs show only a jump-to-latest arrow (unconfirmed) | |
| Drag and drop files into the composer | Functional | ✅ (unconfirmed on iPhone) | ✅ | ❌ | Paste works on Android (`ComposerPaste`). |
| Account-recovery hold countdown ("in 6 days 23 hours") | Functional | ✅ `HoldCountdown` | ✅ | ✅ `AccountSecurity.kt` | Already at parity. |
| Hosting a skwod from the app | Design | n/a | ✅ `HostWizardView`, `HostManager` | n/a | A Mac-only role. |
| Keyboard shortcuts, hover rows, titlebar back/forward | Design | n/a | ✅ | n/a | |
| Bold mentions, blue links | Design | ✅ | ✅ | ✅ in Android's own style | Android keeps SemiBold mentions and cyan links by the maintainer's choice. |
| Link previews made automatically (0.55; was the "Add preview" chip) | Functional | ✅ | ✅ | ✅ `LinkPreviewViews` | At parity. |
| Key-hold UI (accept / verify / block a changed key) | Functional | ✅ | ✅ | ✅ `ui/KeyHold.kt` | Already at parity. |
| Pairing by code (paste the "Add a device" code) | Functional | ✅ | ✅ | ✅ `PairingCopy.PASTE_CODE` | Already at parity. |
| Post song section | Functional | ✅ | ✅ | ✅ | Already at parity. |
| Camera for posts and stories | Functional | ✅ | n/a | ✅ `rememberCameraCapture` | Already at parity. |

## 3. Shared features (parity, for reference)

These are at parity across Android, iOS and macOS:

- messaging: forward; edit, delete, reply and reactions; typing indicator;
- media and sharing: music sharing in chat; feed, posts and stories with filters and story music;
  audio attachments with artwork; link-preview cards;
- conversations and people: group DMs; mute; mention profile card; trust badges and contact names;
- games: chess and whiteboard;
- security and accounts: app lock; safety numbers; device linking and the recovery key;
- moderation and administration: reports inbox, roles, bans and invites; waiting room;
- the rest: emoji picker with search and recents; P2P direct connection; avatar and contact sync
  between your own devices; in-app updates (each platform its own way).

**Platform-limited rows:**

- **QR scanning** for safety numbers and device linking is on iOS and Android, not on the Mac,
  which has no camera scan.
- **Pull to refresh** is on iOS and Android.
- **Not on any client:** pinned messages, message search, voice messages and screen sharing. Calls
  only show a "sharing screen" mark from the roster.

## 4. Follow-ups (bigger than a same-day change)

- **Apple:**
  - Play videos inside the row, as Android does, before going full screen. Apple goes straight to
    the system player now. *(Done after 0.54: a tap plays it in the bubble, muted, one at a time;
    a second tap or the expand chip opens the zoomable full-screen player.)*
  - Pinch-to-zoom for feed and story photos. Only the chat viewer zooms today.
  - A way back to "follow the system text size" after a pinch. Today, pinch back to the same size.
    *(Done after 0.54: "Reset text size" in Settings, shown once a size was pinched.)*
  - Check the new gestures on a device. Pinching while at the newest message changes the content
    height without a scroll to the end, so the newest row may slip under the composer. *(Fixed
    after 0.54: the list is held at its end while the rows settle; still to check on a device.)*
- **Android:** the requests in `apps/android/CHANGES-FOR-MAINTAINER-0.54.md`, "Requests from the
  0.54 parity review".
- **Cross-platform (not parity):** pinned messages, message search, voice messages and screen
  share. All are absent on every client.
