# Releasing the Android app (app updates only)

Android **app** updates are published by the Android maintainer (`meandherin`) to
<https://github.com/meandherin/skwod-android-releases>. Installed apps read
`releases/latest/download/manifest.json` from there (`Updater.MANIFEST_URL`), show
**"Skwod app update available"** and install the new build after the user taps. Server updates
are separate and never go through this channel.

## Each release
1. Bump `versionCode` and `versionName` in `own-build.properties` (gitignored).
   `versionCode` = server build × 100 + Android release number (5301, 5302, … on top of
   build 53; 5401 for the first on top of 54). It must always go up.
2. Commit.
3. `apps/android/release-ota.sh "What changed."` This runs the tests, builds and checks the apk
   (package, versionCode, signing certificate), signs the manifest and publishes the release.

## Keys (never on GitHub)
- App signing: `apps/android/keystore.properties` → `~/skwod-signing/skwod-android-release.jks`.
  Android only installs an update signed with the same certificate.
- Update signing (Ed25519): `~/skwod-signing/android-update-ed25519.pem`. Its public half is pinned
  in `Updater.UPDATE_PUBLIC_KEY_B64`; a manifest or apk not signed with it is refused.
- Both are backed up off this machine. Losing the app signing key means users must uninstall
  and reinstall; losing the update key means shipping a build with a new pinned key by hand.
