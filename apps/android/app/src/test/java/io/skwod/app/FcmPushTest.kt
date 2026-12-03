package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Push through Google (FCM): config-absent path, the option and fallback, wake handling. */
class FcmPushTest {
    private fun src(path: String) = File(path).readText()

    // ---- config absent (this test build: no -Pskwod.fcm.*) ----

    @Test fun withoutConfigurationThereIsNoFcmAndTheConnectionStays() {
        if (BuildConfig.SKWOD_FCM) return   // only meaningful for the plain build
        assertEquals("", BuildConfig.FCM_API_KEY)
        assertEquals("", BuildConfig.SKWOD_PUSH_GATEWAY)
        assertFalse(PushRules.available(BuildConfig.SKWOD_FCM, BuildConfig.SKWOD_PUSH_GATEWAY, playServices = true))
        // The no-FCM bridge starts nothing and has no token.
        assertFalse(FcmBridge.init(android.content.ContextWrapper(null)))
        assertNull(kotlinx.coroutines.runBlocking { FcmBridge.token() })
        // So the persistent connection runs exactly as before.
        assertTrue(PushRules.keepConnection(keepConnected = true, hasWorkspaces = true, pushMode = false))
    }

    @Test fun firebaseCodeAndDependencyOnlyInAnFcmBuild() {
        val gradle = src("build.gradle.kts")
        assertTrue(gradle.contains("""if (fcm) "src/fcm/java" else "src/nofcm/java""""))
        val deps = gradle.substring(gradle.indexOf("if (fcm) {"), gradle.indexOf("testImplementation("))
        assertTrue(deps.contains("com.google.firebase:firebase-messaging"))
        // Messaging only: never a measurement, crash or config library.
        for (bad in listOf("firebase-analytics", "play-services-measurement", "firebase-crashlytics", "firebase-perf", "firebase-config", "com.google.gms.google-services"))
            assertFalse(bad, gradle.contains(bad))
        assertFalse(File("src/main/java/io/skwod/app/Push.kt").readText().contains("com.google.firebase"))
    }

    @Test fun manifestKeepsFirebaseQuietAndOutOfPlainBuilds() {
        for (path in listOf("src/fcm/AndroidManifest.xml", "src/fcm-noselfupdate/AndroidManifest.xml")) {
            val m = src(path)
            for ((k, v) in listOf("firebase_messaging_auto_init_enabled" to "false", "firebase_analytics_collection_deactivated" to "true",
                    "firebase_analytics_collection_enabled" to "false", "delivery_metrics_exported_to_big_query_enabled" to "false"))
                assertTrue("$path $k", m.contains("""android:name="$k" android:value="$v""""))
            assertTrue(path, m.contains("com.google.firebase.provider.FirebaseInitProvider"))
            assertTrue(path, m.contains("com.google.firebase.datatransport.TransportRegistrar"))
            assertTrue(path, m.contains(".SkwodMessagingService"))
        }
        // Without the updater, the FCM overlay still takes the install permission out.
        assertTrue(src("src/fcm-noselfupdate/AndroidManifest.xml").contains("""REQUEST_INSTALL_PACKAGES" tools:node="remove""""))
        assertFalse(src("src/fcm/AndroidManifest.xml").contains("REQUEST_INSTALL_PACKAGES"))
        // A plain build's manifest names nothing of Firebase.
        assertFalse(src("src/main/AndroidManifest.xml").contains("com.google.firebase"))
        assertFalse(src("src/noselfupdate/AndroidManifest.xml").contains("firebase"))
    }

    // ---- the option and the fallback ----

    @Test fun pushOnlyWhenAvailableAllowedAndRegistered() {
        assertTrue(PushRules.available(true, "https://push.example.org", true))
        assertFalse(PushRules.available(true, "https://push.example.org", false))   // no Play services
        assertFalse(PushRules.available(false, "https://push.example.org", true))   // no configuration
        assertFalse(PushRules.available(true, "", true))                            // no gateway
        assertFalse(PushRules.available(true, "http://push.example.org", true))     // https only
        assertTrue(PushRules.pushMode(available = true, userOn = true, registered = true))
        assertFalse(PushRules.pushMode(available = true, userOn = false, registered = true))   // turned off
        assertFalse(PushRules.pushMode(available = true, userOn = true, registered = false))   // registration failed
        // The connection runs unless push carries the wakes.
        assertFalse(PushRules.keepConnection(true, true, pushMode = true))
        assertTrue(PushRules.keepConnection(true, true, pushMode = false))
        assertFalse(PushRules.keepConnection(false, true, pushMode = false))
        assertFalse(PushRules.keepConnection(true, false, pushMode = false))
    }

    @Test fun theOptionDefaultsOnAndTheServiceFollowsIt() {
        assertTrue(src("src/main/java/io/skwod/app/Settings.kt").contains("""flag("fcmPush", true)"""))
        val prefs = src("src/main/java/io/skwod/app/ui/Preferences.kt")
        assertTrue(prefs.contains("if (!FcmPush.available(ctx)) return"))
        assertTrue(prefs.contains("Push through Google (FCM)"))
        assertTrue(prefs.contains("FcmPush.disable(ctx)"))
        assertTrue(src("src/main/java/io/skwod/app/ConnectionService.kt").contains("FcmPush.active(app)"))
    }

    @Test fun aCredentialIsLiveForItsTokenUntilItExpires() {
        val c = PushState.Cred("w1.abc", "r1.abc", "id-1", issuedAt = 1000, expiresAt = 4000, token = "tok")
        val s = PushState(token = "tok", creds = mapOf("ws-a" to c))
        assertTrue(s.registered("ws-a", 3999)); assertFalse(s.registered("ws-a", 4000))
        assertFalse(s.registered("ws-b", 2000))
        assertFalse(s.copy(token = "other").registered("ws-a", 2000))   // the token changed
        assertTrue(s.registered(null, 2000))
        assertFalse(PushRules.renewDue(1000, 4000, 2999)); assertTrue(PushRules.renewDue(1000, 4000, 3000))
        // Round trip through the stored form; anything unreadable is "nothing held".
        val back = PushState.decode(s.copy(challenge = PushState.Challenge("c1.x", "tok", 5), revokeQueue = listOf("r1.q")).encode())
        assertEquals(c, back.creds["ws-a"]); assertEquals("c1.x", back.challenge?.value); assertEquals(listOf("r1.q"), back.revokeQueue)
        assertEquals(PushState(), PushState.decode("{not json"))
    }

    @Test fun gatewayAndSkwodAnswers() {
        assertEquals(PushRules.Gateway.OK, PushRules.gatewayAnswer(202, null))
        assertEquals(PushRules.Gateway.FORBIDDEN, PushRules.gatewayAnswer(403, null))
        assertEquals(PushRules.Gateway.REJECTED, PushRules.gatewayAnswer(410, "gone"))
        assertEquals(PushRules.Gateway.UNAVAILABLE, PushRules.gatewayAnswer(503, "unavailable"))
        assertEquals(PushRules.Gateway.RETRY, PushRules.gatewayAnswer(503, "upstream"))
        assertEquals(PushRules.Gateway.RETRY, PushRules.gatewayAnswer(0, null))
        assertEquals(PushRules.Skwod.DONE, PushRules.skwodAnswer(200))
        assertEquals(PushRules.Skwod.DEAD, PushRules.skwodAnswer(410))
        assertEquals(PushRules.Skwod.UNSUPPORTED, PushRules.skwodAnswer(422))
        assertEquals(PushRules.Skwod.LATER, PushRules.skwodAnswer(503))
        assertEquals(0L, PushRules.backoffMs(0))
        assertEquals(10 * 60_000L, PushRules.backoffMs(1)); assertEquals(20 * 60_000L, PushRules.backoffMs(2))
        assertEquals(6 * 60 * 60_000L, PushRules.backoffMs(20))
        assertTrue(PushRules.challengeUsable(PushState.Challenge("c1.x", "tok", 1000), "tok", 1000 + 9 * 60_000))
        assertFalse(PushRules.challengeUsable(PushState.Challenge("c1.x", "tok", 1000), "tok", 1000 + 10 * 60_000))
        assertFalse(PushRules.challengeUsable(PushState.Challenge("c1.x", "old", 1000), "tok", 1001))
        assertTrue(PushRules.validToken("a".repeat(40) + ":APA91b-_x"))
        assertFalse(PushRules.validToken("short")); assertFalse(PushRules.validToken("a".repeat(40) + " "))
    }

    // ---- wakes ----

    @Test fun aWakeActsOnlyForACredentialThisInstallHolds() {
        val known = setOf("cred-a")
        assertEquals(PushRules.Wake.Message("cred-a"), PushRules.wake(mapOf("kind" to "message", "skwod_cred" to "cred-a"), known))
        assertEquals(PushRules.Wake.Call("cred-a"), PushRules.wake(mapOf("kind" to "call", "skwod_cred" to "cred-a"), known))
        assertEquals(PushRules.Wake.Nobody, PushRules.wake(mapOf("kind" to "message", "skwod_cred" to "cred-x"), known))   // not ours: dial nothing
        assertEquals(PushRules.Wake.Nobody, PushRules.wake(mapOf("kind" to "message"), known))
        assertEquals(PushRules.Wake.Nobody, PushRules.wake(mapOf("kind" to "other", "skwod_cred" to "cred-a"), known))
        assertEquals(PushRules.Wake.Challenge("c1.abcdef"), PushRules.wake(mapOf("skwod_challenge" to "c1.abcdef"), emptySet()))
        assertEquals(PushRules.Wake.Nobody, PushRules.wake(mapOf("skwod_challenge" to "x"), emptySet()))
        assertEquals(PushRules.Wake.Resync, PushRules.wake(mapOf(PushRules.DELETED to "1"), emptySet()))
        // skwod_cred alone names the skwod, locally.
        val s = PushState(token = "t", creds = mapOf("ws-a" to PushState.Cred("w1.a", "r1.a", "cred-a", 0, 10, "t")))
        assertEquals("ws-a", s.workspaceOf("cred-a")); assertNull(s.workspaceOf("cred-x"))
        assertEquals(setOf("cred-a"), s.known())
    }

    @Test fun nothingButTheGatewayKeysIsSent() {
        val push = src("src/main/java/io/skwod/app/Push.kt")
        assertFalse("no tag to the gateway", push.contains(""".put("tag""""))
        assertTrue(push.contains(""".put("fcm_token", token).put("topic", PushRules.TOPIC)"""))
        assertEquals("com.skwod.app", PushRules.TOPIC)
    }
}
