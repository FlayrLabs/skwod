# Android push through the blind gateway (FCM) — spec for the app

Status: the gateway side is built and tested (`push-gateway/`, `docs/PUSH.md` "Android (FCM)").
The Android app turns it on in a later app update; until then every Android phone uses its
persistent connection. This document is what the Android app has to do. It changes nothing in
the app by itself.

The decision (`docs/DECISIONS.md` ADR-013): Android phones **with Google Play services** are
woken by Firebase Cloud Messaging through the same blind gateway the iPhone uses. In return
for no permanent "connected" notification and better battery life, **Google sees WHEN an
Android phone is woken, and with each wake `skwod_cred`: an opaque random id, one per Skwod the
phone registered with, replaced at every registration and renewal (30 days at most). Google can
therefore count how many Skwods wake the phone and tell their wakes apart while a credential
lasts — never which Skwods, who sent what, or any content.** The gateway sends no `tag` and no
collapse key to Google. Phones without Play services keep today's persistent connection
(`ConnectionService.kt`) unchanged.

The Apple app is the reference implementation of every step below:
`apps/apple/Sources/PushManager.swift` (the flow) and `apps/apple/Sources/PushRegistration.swift`
(the decisions, as pure functions — port those and their tests rather than re-deriving them).

## 1. Dependency and manifest

Firebase Messaging only. No Analytics, Crashlytics, Performance, In-App Messaging, Remote Config
or any other Firebase or Google measurement library, now or later.

`app/build.gradle.kts`:

```kotlin
dependencies {
    implementation(platform("com.google.firebase:firebase-bom:35.2.0"))
    implementation("com.google.firebase:firebase-messaging")
}
```

35.2.0 is the BoM current when this was written (it maps to `firebase-messaging` 26.0.2); take
the latest at implementation time and pin it. What `firebase-messaging` pulls in (from its POM):
`firebase-installations` (see below), `firebase-datatransport` and
`com.google.android.datatransport:transport-*` (used only for the BigQuery delivery-metrics
export, off by default and turned off again below), `firebase-measurement-connector` (an
interface only — it does nothing unless Analytics is in the app, which it must not be), and
`play-services-cloud-messaging`, `-base`, `-basement`, `-tasks`, `-stats`. Add a check (CI or a
unit test over `./gradlew :app:dependencies --configuration releaseRuntimeClasspath`) that fails
if any of `firebase-analytics`, `play-services-measurement*`, `firebase-crashlytics`,
`firebase-perf` or `firebase-config` ever appears.

**Firebase Installations.** The Messaging SDK registers a Firebase Installation: an installation
ID (FID) and auth token are sent to Google to issue and manage the FCM token. That is the price
of FCM and is stated in `docs/PUSH.md`. Nothing else is sent by the SDK as configured here.

`AndroidManifest.xml`, inside `<application>`:

```xml
<!-- No FCM token (and no Firebase Installation) until the app asks for one: see §2. -->
<meta-data android:name="firebase_messaging_auto_init_enabled" android:value="false" />
<!-- Belt and braces: there is no Analytics in the app; if a library ever brings it, it stays off for good. -->
<meta-data android:name="firebase_analytics_collection_enabled" android:value="false" />
<meta-data android:name="firebase_analytics_collection_deactivated" android:value="true" />
<meta-data android:name="google_analytics_adid_collection_enabled" android:value="false" />
<meta-data android:name="google_analytics_default_allow_analytics_storage" android:value="false" />
<meta-data android:name="google_analytics_default_allow_ad_storage" android:value="false" />
<!-- No message-delivery metrics export to BigQuery (off by default; stated). -->
<meta-data android:name="delivery_metrics_exported_to_big_query_enabled" android:value="false" />

<service
    android:name=".SkwodMessagingService"
    android:exported="false">
    <intent-filter>
        <action android:name="com.google.firebase.MESSAGING_EVENT" />
    </intent-filter>
</service>
```

Confirmed in Firebase's Android client docs: `firebase_messaging_auto_init_enabled` and
`firebase_analytics_collection_enabled`. **To be confirmed** against the current docs when
implementing (they are the documented Analytics / Consent Mode / FCM keys as far as this spec
knows, but were not re-checked): `firebase_analytics_collection_deactivated`,
`google_analytics_adid_collection_enabled`, the two `google_analytics_default_allow_*` keys and
`delivery_metrics_exported_to_big_query_enabled`. Harmless if a key is unknown; useless if
misspelled — so check each against the SDK's documentation.

`firebase_messaging_auto_init_enabled = false` is the right setting here: the token is created
only when the user is signed in to a Skwod and the build has a gateway (§2), never at first
launch. When the app wants a token it calls `FirebaseMessaging.getInstance().token` (and, if
that alone does not create one with auto-init off on the SDK version used, sets
`isAutoInitEnabled = true` at that moment — it persists, so set it back to `false` on erase).
Do not add the `notification` channel meta-data (`default_notification_channel_id`): the
gateway never sends a `notification` block, so the SDK never displays anything itself.

**`google-services.json`.** It is public configuration (project id, sender id, app id, API key),
not a secret — but it is NOT committed: the public tree's export check rejects Google API keys
(`AIza…`), and a fork must use its own Firebase project. Either keep it at
`app/google-services.json` with that path in `.gitignore` and apply
`com.google.gms.google-services` only when the file exists, or (preferred: no Gradle plugin)
initialise Firebase by hand from four `buildConfigField`s read from a gitignored properties file
or environment, the way `keystore.properties` is handled:

```kotlin
FirebaseApp.initializeApp(context, FirebaseOptions.Builder()
    .setProjectId(BuildConfig.FCM_PROJECT_ID)
    .setApplicationId(BuildConfig.FCM_APP_ID)        // 1:<sender id>:android:<hex>
    .setApiKey(BuildConfig.FCM_API_KEY)
    .setGcmSenderId(BuildConfig.FCM_SENDER_ID)
    .build())
```

and `tools:node="remove"` the SDK's `FirebaseInitProvider` (`com.google.firebase.provider.FirebaseInitProvider`,
to be confirmed for the SDK version used) so nothing starts before that call.
A build without those values has no FCM and behaves like a phone without Play services.

## 2. When to use FCM, and the fallback

- The build has a gateway URL (a `BuildConfig` field, the counterpart of iOS `SKWOD_PUSH_GATEWAY`;
  empty = off; only `https://` accepted) **and**
  `GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(ctx) == ConnectionResult.SUCCESS`
  **and** an FCM token was obtained → push mode.
- Otherwise → today's behaviour: `ConnectionService` (the persistent connection) with its
  notification. Never prompt the user to install Play services.
- In push mode the persistent foreground service is **not** run while the app is in the
  background. A message wake may briefly start it to sync, then stop it — Android 12+ exempts
  an app handling a high-priority FCM message from the background foreground-service start
  restriction (to be confirmed for the target SDK and the `remoteMessaging` service type).
- If push stops working (the gateway answers `503 unavailable` to `/v1/challenge`, or no
  challenge arrives twice — the iOS `challengeFailuresBeforeFallback` rule), fall back to the
  persistent connection and say so in Profile → Notifications.

## 3. Gateway endpoints

Base URL: the build's gateway. All `POST`, `content-type: application/json`, body ≤ 2 KB, exact
key sets (an extra key is `400`). Full rules: `push-gateway/README.md`.

| Route | Body | Answer |
|---|---|---|
| `/v1/challenge` | `{ "fcm_token": "<token>", "topic": "com.skwod.app" }` | `202 {"ok":true}`, and a data message (§4) arrives |
| `/v1/register` | `{ "fcm_token", "topic", "challenge": "c1.…" }` or with `"revoke": "r1.…"` instead of `challenge` (renewal). Send no `tag`: the gateway would seal it but never forwards it to FCM | `200 { "ok": true, "credential": "w1.…", "revoke": "r1.…", "id": "<22 chars>", "expires_at": <unix s> }` |
| `/v1/revoke` | `{ "revoke": "r1.…" }` | `200`, idempotent |
| `/v1/revoke-all` | `{ "fcm_token", "topic", "challenge" or "revoke" }` | `200` |

- `topic` is the app's `applicationId`, **`com.skwod.app`** (`app/build.gradle.kts`; not the
  Kotlin `namespace` `io.skwod.app`).
- `fcm_token` exactly as Firebase returned it — case-sensitive, never lower-cased or trimmed
  (32–512 of `[A-Za-z0-9_:-]`).
- Never send `apns_token` or `voip_token` (`400`). There is one token for both kinds.
- Status handling, as `PushRegistration.gatewayAnswer`: `2xx` ok; `403` forbidden (bad or used
  challenge/proof); `400`/`410` rejected (`410` on `/v1/challenge`: Google does not know the
  token — get a fresh one); `429` + `retry-after`: wait that long; `503` with
  `"error":"unavailable"`: the gateway has no FCM configured — treat as unsupported, fall back
  (§2); `503` with `"error":"upstream"`: Google is failing or the gateway is backing off — retry
  after `retry-after`; no answer: later.

## 4. Data messages the app receives

`SkwodMessagingService : FirebaseMessagingService`. Every message is data-only: there is no
`notification` part, `remoteMessage.notification` is always null, and `onMessageReceived` runs
for every one, in the foreground and the background. All values are strings.

| `remoteMessage.data` | Priority / TTL | Meaning |
|---|---|---|
| `{ "skwod_challenge": "c1.…" }` | normal, 2 min | a registration challenge (§5) |
| `{ "kind": "message", "skwod_cred": "<id>" }` | high, 1 h, no collapse key | something new on the Skwod that registered `skwod_cred` |
| `{ "kind": "call", "skwod_cred": "<id>" }` | high, 30 s, no collapse key | someone is ringing on that Skwod |

There is no `tag` (unlike the APNs payload): `skwod_cred` alone says which Skwod, through the
app's own map from registration id to Skwod. Keep the ids of the credential being replaced until
its revoke has landed, so a wake sent under it in between is still recognised. Messages are not
collapsed: several wakes from one Skwod may arrive after the phone was offline — handle them as
one sync of that Skwod.

Rules (the iOS `WakeRule` / `WakeOrigin`, docs/PUSH.md "What a wake may make the device do"):

1. **Check `skwod_cred` first.** It must be one of the ids this install got from
   `/v1/register` and still holds (kept per Skwod, with its expiry, in encrypted storage). A
   wake with an unknown or missing `skwod_cred` is nobody's: dial no host, ring nothing; for a
   message show at most the generic notification.
2. **`message`:** dial only the Skwod that `skwod_cred` belongs to, sync, decrypt,
   and post the local notification(s) as the persistent connection does today
   (`MessageNotifier`). **Post a visible notification for every message wake** — the generic
   "New message" when the host cannot be reached, the work runs out of time, or previews are
   off; a quiet, low-importance one when the Skwod or conversation is muted. Google
   deprioritises an app whose high-priority messages do not lead to a visible notification,
   and a missed notification is worse than an extra one. Do the work inside
   `onMessageReceived`'s window (short — Google documents seconds, not minutes; check the
   current figure) or start the foreground service for it; apply the iOS dial budget (60
   connections an hour per Skwod) and time limits (12 s per Skwod, 22 s in all).
3. **`call`:** show the incoming-call UI at once (full-screen intent / `IncomingCallActivity`,
   or Telecom self-managed calls), labelled "Skwod call" — the wake names no caller and no
   room. Then connect and take the room from the `ring` event the server replays on subscribe,
   or `GET /api/rings` (docs/PUSH.md "The server keeps the ring for late devices"). End it
   after 45 s unanswered, and at once if the Skwod is muted.
4. **`onDeletedMessages()`** (FCM dropped pending messages for this device — too many while it
   was offline): sync every signed-in Skwod once, within the dial budget. This callback comes
   from Google Play services, not from a Skwod, so it cannot be used to make the phone dial.
5. **`onNewToken(token)`:** the old token is dead. Do what iOS does when the APNs token
   changes (`PushRegistration` `cutOffOldToken`): `/v1/revoke-all` for the **old** token with a
   revoke token held for it (best effort; queue single `/v1/revoke`s if unconfirmed), forget
   everything held for it, and register every signed-in Skwod again with a challenge for the
   new token.

## 5. Registration, per Skwod

One credential per signed-in Skwod and install, exactly as `PushManager.registerIfNeeded`:

1. Have an FCM token. (No `tag`: unlike iOS, the Android app does not make one — Google would
   be the only other party to see it, and the gateway does not forward it.)
2. If no valid challenge is held: `POST /v1/challenge`. Ask only while the app is in front.
   **Keep the latest `skwod_challenge` that arrives, asked for or not**, in encrypted storage,
   with the token it was for and when it arrived; it is good for 10 minutes and once. While one
   is outstanding the gateway sends no other, so a challenge somebody else caused is the one to
   use. Wait 45 s for it; on a timeout back off from 10 minutes, doubling, up to 6 hours.
3. `POST /v1/register` with the challenge (or, renewing, the `revoke` token of the credential
   held for this Skwod and this token). Spend the challenge once the gateway answered about it.
   Store `{ credential, revoke, id, expires_at, issued_at, token }` for the Skwod, and add `id`
   to the set of known `skwod_cred`s.
4. Hand it to the Skwod — the same request the iPhone sends, nothing Android-specific:

   ```
   POST <skwod>/api/push/register        Authorization: Bearer <session token>
   { "provider": "gateway", "gateway": "<gateway URL>", "wake_credential": "w1.…", "device_id": "<this install's device id>" }
   ```

   `200`: done. `410`: the credential is dead — forget it and mint another. `400`/`422`: the host
   does not take credentials — no push for it (never send raw tokens), call
   `POST /api/push/unregister`, and tell the user that host needs updating. `401`/`403`/`429`/5xx:
   later, not remembered as done.
5. Only after the Skwod accepted a new credential, `/v1/revoke` the one it replaced (no gap).
6. **Renew** silently when less than a third of the lifetime (`expires_at − issued_at`) is
   left, with the held `revoke` token as proof; if the gateway refuses it (`403`), use a
   challenge.

The Skwod server is platform-agnostic: it stores the credential and wakes with
`{ "credential", "kind" }`; it neither sees nor needs the FCM token or the platform.

## 6. Revocation

- **Sign-out and leaving a Skwod** (iOS `release`): forget the credential and its `skwod_cred`
  at once (its wakes are no longer ours), `POST /api/push/unregister` to that Skwod while the
  session still works, then `POST /v1/revoke { "revoke" }`. Queue revokes that did not get a
  `2xx`/`400`/`410` in encrypted storage and retry them on the next start and before every
  registration.
- **Erase / factory reset, and "cut off every Skwod"** (iOS `revokeEverything`), BEFORE the
  per-Skwod data is deleted: `POST /v1/revoke-all { "fcm_token", "topic", "revoke": <any held
  revoke token for this FCM token> }`; if none is held or it is refused, with a challenge
  (kept, or asked for and sent when it arrives). Then delete the FCM token
  (`FirebaseMessaging.getInstance().deleteToken()`), set `isAutoInitEnabled = false`, and delete
  the Firebase Installation (`FirebaseInstallations.getInstance().delete()`), so nothing of this
  install remains at Google.
- Removing this device from the account on another device makes the Skwod delete its
  registration rows (`device_id`); the app revokes its credentials the next time it runs.

## 7. Text in the app that must change (owned by the Android maintainer)

These say there is no FCM / no Google on Android; in push mode they become wrong:

- `app/src/main/AndroidManifest.xml` — the comment "Notifications without Google: there is no
  FCM and no push gateway on Android" (lines ~19–24).
- `app/src/main/java/io/skwod/app/Notifications.kt:18` — "There is no FCM, no push gateway and
  no Google dependency on Android."
- `app/src/main/java/io/skwod/app/Realtime.kt:44` — "that is the whole notification transport on
  Android (no FCM)."
- `app/src/main/java/io/skwod/app/ConnectionService.kt:19` — "skwod uses neither FCM nor a push
  gateway on Android".
- `app/src/main/java/io/skwod/app/ui/ConnectionViews.kt:188` — "Skwod uses no Google push
  service…" and `:261` — the dialog title "Notifications without Google". Suggested user-facing
  wording for phones with Play services: "Skwod wakes your phone through Google's push service.
  Google sees when your phone is woken and can tell your Skwods' wake-ups apart — never what
  was said, by whom, or which Skwods they are." Phones
  without Play services keep the current text.

`app/build.gradle.kts:119` and `ui/QrCode.kt` ("no Google Play Services / ML Kit" for the QR
scanner) stay true and stay as they are.

## 8. Tests to port or write

- `PushRegistration` decisions (Apple `PushRegistrationTests`): challenge kept/spent/expired,
  renewal at a third, back-off, rotation revokes the old credential only after the Skwod has the
  new one, token change cuts off the old token.
- The messaging service: a `kind` without a known `skwod_cred` dials nothing; every message wake
  posts a notification; `call` shows the incoming-call UI; `onDeletedMessages` syncs all
  Skwods; `onNewToken` re-registers.
- The dependency check of §1 and a manifest check for the meta-data values.
