import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release signing config, loaded from apps/android/keystore.properties (kept out of source control).
// A STABLE release key is required for the native self-update to work: Android refuses an update apk
// whose signature differs from the installed app, so every distributed build must use this same key.
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) keystorePropsFile.inputStream().use { load(it) }
}

val paywall = (project.findProperty("skwod.paywall") as String?) == "true"

// The built-in updater (download + install the official release apk). OPT-IN since 0.54: on only
// with `-Pskwod.selfUpdate=true` (package-release.sh passes it for official builds) or
// `selfUpdate=true` in keystore.properties. Off, the build has no REQUEST_INSTALL_PACKAGES and
// never asks GitHub for updates. A build signed with another key can't take the official
// releases anyway (Android refuses an update with a different signature).
val selfUpdate = (project.findProperty("skwod.selfUpdate") as String?) == "true" ||
    keystoreProps.getProperty("selfUpdate")?.trim() == "true"
if (paywall) require(file("src/paywall/java").isDirectory) {
    "-Pskwod.paywall=true needs app/src/paywall, which is not part of this source tree"
}

// Push through Google (FCM), Firebase Messaging only, initialised by hand (no google-services
// plugin, no google-services.json). The four values are public Firebase configuration but are not
// committed: they come from -Pskwod.fcm.* or from the properties file named by -Pskwod.fcm.file
// (package-release.sh passes ~/.skwod/fcm.properties), else apps/android/fcm.properties
// (gitignored). Without all four (the maintainer's and F-Droid builds) the build has no Firebase
// code at all and keeps the persistent connection exactly as before. The gateway URL is
// -Pskwod.pushGateway (https only; empty = no push).
val fcmFile = (project.findProperty("skwod.fcm.file") as String?)?.let { file(it) } ?: rootProject.file("fcm.properties")
val fcmProps = Properties().apply { if (fcmFile.isFile) fcmFile.inputStream().use { load(it) } }
fun fcmValue(key: String): String = ((project.findProperty("skwod.fcm.$key") as String?) ?: fcmProps.getProperty("skwod.fcm.$key") ?: "").trim()
val fcmProjectId = fcmValue("projectId")
val fcmSenderId = fcmValue("gcmSenderId")
val fcmAppId = fcmValue("applicationId")
val fcmApiKey = fcmValue("apiKey")
val fcm = listOf(fcmProjectId, fcmSenderId, fcmAppId, fcmApiKey).all { it.isNotEmpty() }
val pushGateway = ((project.findProperty("skwod.pushGateway") as String?) ?: fcmProps.getProperty("skwod.pushGateway") ?: "").trim()
// Someone else's own build (signed with their own key): their update feed and version numbers, from
// apps/android/own-build.properties (gitignored, see own-build.properties.example). Only that file
// counts, never -P. Without it the build is the official one: every value below stays as written.
val ownFile = rootProject.file("own-build.properties")
val ownProps = Properties().apply { if (ownFile.isFile) ownFile.inputStream().use { load(it) } }
fun own(key: String): String = ownProps.getProperty(key)?.trim() ?: ""
val ownRepo = own("updateRepo")
val ownKey = own("updatePublicKey")
require(ownRepo.isEmpty() == ownKey.isEmpty()) { "own-build.properties: updateRepo and updatePublicKey go together" }
require(ownRepo.isEmpty() || Regex("[A-Za-z0-9-]+/[A-Za-z0-9._-]+").matches(ownRepo)) { "own-build.properties: updateRepo is owner/name" }
require(ownKey.isEmpty() || Regex("[A-Za-z0-9+/]{43}=").matches(ownKey)) { "own-build.properties: updatePublicKey is a base64 Ed25519 public key" }

fun quoted(v: String) = "\"" + v.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

android {
    namespace = "io.skwod.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.skwod.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 55   // bump on every new build; mirrors iOS CURRENT_PROJECT_VERSION
        versionName = "0.54"
        versionCode = 56   // bump on every new build; mirrors iOS CURRENT_PROJECT_VERSION
        versionName = "0.54.1"
        if (own("versionCode").isNotEmpty()) versionCode = own("versionCode").toInt()
        if (own("versionName").isNotEmpty()) versionName = own("versionName")
        buildConfigField("String", "OWN_UPDATE_REPO", quoted(ownRepo))
        buildConfigField("String", "OWN_UPDATE_KEY", quoted(ownKey))
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Paywall: OFF by default — nothing checks billing and nothing gates the app (same as the
        // Apple build's SKWOD_PAYWALL flag). `./gradlew assembleRelease -Pskwod.paywall=true` turns
        // the Play-subscription gate on. The pricing model is not settled; leave it off.
        buildConfigField("boolean", "SKWOD_PAYWALL", paywall.toString())
        // The built-in updater: see `selfUpdate` above. Default: off.
        buildConfigField("boolean", "SKWOD_SELF_UPDATE", selfUpdate.toString())
        // FCM (see `fcm` above): all four values, or none and SKWOD_FCM = false.
        buildConfigField("boolean", "SKWOD_FCM", fcm.toString())
        buildConfigField("String", "FCM_PROJECT_ID", quoted(if (fcm) fcmProjectId else ""))
        buildConfigField("String", "FCM_SENDER_ID", quoted(if (fcm) fcmSenderId else ""))
        buildConfigField("String", "FCM_APP_ID", quoted(if (fcm) fcmAppId else ""))
        buildConfigField("String", "FCM_API_KEY", quoted(if (fcm) fcmApiKey else ""))
        buildConfigField("String", "SKWOD_PUSH_GATEWAY", quoted(if (fcm) pushGateway else ""))
    }

    // The paywall code is its own source set, so the app compiles with that directory absent:
    // src/paywall (Play subscription gate) with -Pskwod.paywall=true, src/nopaywall (a gate that
    // never gates) otherwise. Both define `PaywallGate`, the only name the rest of the app uses.
    sourceSets.getByName("main").java.srcDir(if (paywall) "src/paywall/java" else "src/nopaywall/java")
    // FCM glue (Firebase classes) only in an FCM build; src/nofcm has the same names, doing nothing.
    sourceSets.getByName("main").java.srcDir(if (fcm) "src/fcm/java" else "src/nofcm/java")
    // The build types' manifest is an overlay over src/main, chosen by the two switches:
    //  - without the updater, REQUEST_INSTALL_PACKAGES is taken out (tools:node="remove");
    //  - with FCM, the Firebase entries (wake service, quiet meta-data, no start-up provider)
    //    come in. A build without FCM has no trace of Firebase in its manifest.
    val overlay = when {
        fcm && !selfUpdate -> "src/fcm-noselfupdate/AndroidManifest.xml"
        fcm -> "src/fcm/AndroidManifest.xml"
        !selfUpdate -> "src/noselfupdate/AndroidManifest.xml"
        else -> null
    }
    if (overlay != null) for (type in listOf("debug", "release")) sourceSets.getByName(type).manifest.srcFile(overlay)

    signingConfigs {
        create("release") {
            if (keystorePropsFile.exists()) {
                storeFile = rootProject.file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // R8 code shrinking + obfuscation. Keep rules live in proguard-rules.pro (JNA/uniffi FFI,
            // Tink/EncryptedSharedPreferences, and reflection-touched models are kept there).
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Only sign with the release key when the keystore is present (CI/dev without it still builds).
            if (keystorePropsFile.exists()) signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true; buildConfig = true }   // BuildConfig.DEBUG gates the dev unlock
    packaging { resources.excludes += "/META-INF/{AL2.0,LGPL2.1}" }
    lint {
        // The tree has long-standing style findings; fail the build only on real errors.
        abortOnError = true
        checkReleaseBuilds = false
        warningsAsErrors = false
    }
    testOptions { unitTests.isReturnDefaultValues = true }
}

// package-release.sh points SKWOD_RELEASE_DIR at the packaged release and runs UpdaterTest against
// it; that input lives outside the project, so such a run must never be skipped as up-to-date.
tasks.withType<Test>().configureEach {
    val releaseDir = System.getenv("SKWOD_RELEASE_DIR") ?: ""
    inputs.property("skwodReleaseDir", releaseDir)
    outputs.upToDateWhen { releaseDir.isEmpty() }
}

dependencies {
    implementation(project(":core"))
    implementation(platform("androidx.compose:compose-bom:2024.09.03"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.core:core-ktx:1.13.1")
    // EmojiCompat: swaps in the bundled Blobmoji font when "Blob emoji" is on (EmojiStyle).
    implementation("androidx.emoji2:emoji2:1.3.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-process:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    // Pinned explicitly. NOTE: androidx.security:security-crypto is stuck on an ALPHA (1.1.0-alpha06)
    // and is effectively unmaintained by Google — EncryptedSharedPreferences/MasterKey are deprecated
    // upstream. Track it and plan a migration (e.g. to Tink directly or Jetpack DataStore + Tink) but
    // do NOT float the version: an accidental bump could silently change the at-rest key scheme.
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.1")   // WebSocket relay (realtime presence + notifications)
    implementation("io.livekit:livekit-android:2.27.0")    // WebRTC SFU client for E2EE voice/video
    constraints {
        // livekit-android 2.27.0 resolves protobuf-javalite 3.22.0, which has CVE-2024-7254
        // (stack overflow parsing deeply nested groups — reachable from a hostile SFU's signalling).
        // Same 3.x runtime line, patched; drop this once LiveKit's own requirement is >= 3.25.5.
        implementation("com.google.protobuf:protobuf-javalite:3.25.9") { because("CVE-2024-7254") }
    }
    // QR: scanning (invites, device-link codes) and drawing. CameraX for the preview/frames, ZXing's
    // pure-Java decoder for the code — fully offline, NO Google Play Services / ML Kit dependency.
    implementation("androidx.camera:camera-camera2:1.3.4")
    implementation("androidx.camera:camera-lifecycle:1.3.4")
    implementation("androidx.camera:camera-view:1.3.4")
    implementation("com.google.zxing:core:3.5.4")

    // Push through Google: Firebase Messaging ONLY, and only in an FCM build. Never Analytics,
    // Crashlytics, Performance, Remote Config or any measurement library (a unit test checks).
    if (fcm) {
        implementation(platform("com.google.firebase:firebase-bom:35.2.0"))
        implementation("com.google.firebase:firebase-messaging")
        // GoogleApiAvailability (is Play services usable?): already in the tree through
        // firebase-messaging, at this version; named so the app may call it.
        implementation("com.google.android.gms:play-services-base:18.9.0")
    }

    testImplementation("junit:junit:4.13.2")
    // The real org.json for JVM unit tests (android.jar only has throwing stubs): the updater's
    // manifest parsing is tested as shipped. Test classpath only — nothing is added to the app.
    testImplementation("org.json:json:20240303")

    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.8.1")
}
