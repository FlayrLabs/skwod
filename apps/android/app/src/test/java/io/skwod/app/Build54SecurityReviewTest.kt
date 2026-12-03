package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy

/** The Android findings of the final 0.54 security review. */
class Build54SecurityReviewTest {
    private fun src(path: String) = File("src/main/java/io/skwod/app/$path").readText()

    /** The body of `fun name(` up to the next top-level declaration. */
    private fun body(path: String, name: String): String {
        val s = src(path)
        val i = s.indexOf("fun $name(")
        assertTrue("$name not found in $path", i >= 0)
        val next = Regex("\n(@Composable\n)?(private |internal )?fun ").find(s, i + 10)
        return s.substring(i, next?.range?.first ?: s.length)
    }

    // ---- M1: screen privacy ----

    @Test fun onlyAnExplicitChoiceIsStoredAndNothingStoredMeansTheCurrentDefault() {
        assertEquals(ScreenSecurityDefault.SCREENSHOTS_BLOCKED, ScreenSecurityDefault.value(null))
        assertEquals(ScreenSecurityDefault.RECENTS_HIDDEN, ScreenSecurityDefault.recents(null))
        assertTrue(ScreenSecurityDefault.value(true)); assertFalse(ScreenSecurityDefault.value(false))
        assertTrue(ScreenSecurityDefault.recents(true)); assertFalse(ScreenSecurityDefault.recents(false))
        // The maintainer's defaults, kept for now.
        assertFalse(ScreenSecurityDefault.SCREENSHOTS_BLOCKED)
        assertFalse(ScreenSecurityDefault.RECENTS_HIDDEN)
    }

    @Test fun aDefaultWrittenByAnOlderBuildIsForgottenButAnOnIsKept() {
        assertNull(ScreenSecurityDefault.migratedChoice(false))   // was the stored default: forgotten
        assertNull(ScreenSecurityDefault.migratedChoice(null))
        assertEquals(true, ScreenSecurityDefault.migratedChoice(true))   // never weakened
    }

    @Test fun settingsStoreTheChoiceOnlyFromTheSwitch() {
        val s = src("Settings.kt")
        assertFalse("the default must not be written as a choice", s.contains("fun decideScreenSecurity"))
        assertFalse(src("AppModel.kt").contains("decideScreenSecurity"))
        assertTrue(s.contains("get() = ScreenSecurityDefault.value(screenSecurityChoice.value)"))
        assertTrue(s.contains("get() = ScreenSecurityDefault.recents(recentsPrivacyChoice.value)"))
    }

    @Test fun secretScreensAlwaysBlockScreenshots() {
        val screens = listOf(
            "ui/DeviceRecoveryScreens.kt" to "RecoveryKeyDialog",      // the recovery key
            "ui/DeviceRecoveryScreens.kt" to "RestoreDialog",          // typing it back in
            "ui/AccountSecurityScreens.kt" to "KeyBackupDialog",       // the backup passphrase
            "ui/DeviceLinkScreens.kt" to "DeviceLinkDialog",           // the device-link QR and code
            "ui/DeviceLinkScreens.kt" to "DeviceLinkApproveDialog",    // typing that code
            "ui/DeviceLinkScreens.kt" to "AddDeviceDialog",            // the pairing QR and emoji pick
            "ui/DeviceLinkScreens.kt" to "PairNewDeviceDialog",        // the pairing emoji
            "ui/SafetyNumberScreen.kt" to "SafetyNumberDialog",        // the safety number
        )
        for ((file, fn) in screens) assertTrue("$fn must use SecretDialog.properties", body(file, fn).contains("SecretDialog.properties"))
        assertTrue(src("ui/SecretDialog.kt").contains("SecureFlagPolicy.SecureOn"))
    }

    @Test fun theIncomingCallScreenFollowsTheScreenPrivacySetting() {
        assertTrue(src("IncomingCallActivity.kt").contains("ScreenPrivacy.apply(this)"))
    }

    // ---- M2: the updater is opt-in ----

    @Test fun selfUpdateIsOptIn() {
        val gradle = File("build.gradle.kts").readText()
        assertTrue(gradle.contains("""(project.findProperty("skwod.selfUpdate") as String?) == "true""""))
        assertTrue(gradle.contains("""keystoreProps.getProperty("selfUpdate")?.trim() == "true""""))
        assertFalse("no default-on", gradle.contains("""getProperty("selfUpdate") ?: "true""""))
        assertTrue(gradle.contains("src/noselfupdate/AndroidManifest.xml"))
        assertTrue(File("src/noselfupdate/AndroidManifest.xml").readText()
            .contains("""android.permission.REQUEST_INSTALL_PACKAGES" tools:node="remove""""))
        // Off, nothing asks GitHub.
        assertTrue(body("Updater.kt", "autoCheck").contains("if (!BuildConfig.SKWOD_SELF_UPDATE) return"))
        assertTrue(body("Updater.kt", "startAutomaticChecks").contains("if (!BuildConfig.SKWOD_SELF_UPDATE) return"))
        // The release script, where this tree has it: both of its gradle runs turn the updater on.
        val script = File("../../../package-release.sh")
        if (script.isFile) assertEquals(2, Regex("""-Pskwod\.selfUpdate=true""").findAll(script.readText()).count())
    }

    // ---- M7: blocked authors are fetched the same, and discarded ----

    @Test fun blockedAndUnblockedPicturesFollowOneRuleInOrder() {
        fun pic(blob: String) = ChatTags.ATTACH + ChatAttachment("x", "image/jpeg", 1_000, "image", blob, "a2V5", "dGh1bWI=", null, "ZGlnZXN0", null).toJson()
        val items = listOf(AttachmentPrefetch.Eligible(pic("a")), AttachmentPrefetch.Eligible(pic("b"), discard = true), AttachmentPrefetch.Eligible(pic("c")))
        assertEquals(listOf("a" to false, "b" to true, "c" to false),
            AttachmentPrefetch.wantedItems(items, costly = false).map { it.first.blobId to it.second })
        // A costly network fetches neither.
        assertTrue(AttachmentPrefetch.wantedItems(items, costly = true).isEmpty())
        // The discard path never decrypts or stores.
        val discard = body("Attachments.kt", "fetchAndDiscard")
        assertFalse(discard.contains("decryptAttachmentFile")); assertFalse(discard.contains("AttachmentCrypto")); assertFalse(discard.contains("renameTo")); assertTrue(discard.contains("delete()"))
        // No call site drops a blocked author before the prefetch.
        assertFalse(src("Realtime.kt").contains("""topic.startsWith("channel:") && !BlockList.contains"""))
    }

    // ---- L4: no cover art as an audio thumbnail ----

    @Test fun audioLeavesWithoutItsCoverArt() {
        assertFalse(src("Uploads.kt").contains("audioArtworkBase64("))
    }

    // ---- L6: link previews ----

    @Test fun aConfiguredProxyMeansNoPreview() {
        val none: (String) -> String? = { null }
        assertFalse(LinkPreviewRules.proxyConfigured(listOf(Proxy.NO_PROXY), none))
        assertTrue(LinkPreviewRules.proxyConfigured(listOf(Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved("p", 8080))), none))
        assertTrue(LinkPreviewRules.proxyConfigured(listOf(Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved("p", 1080))), none))
        assertTrue(LinkPreviewRules.proxyConfigured(null, none))   // can't tell: fail closed
        assertTrue(LinkPreviewRules.proxyConfigured(listOf(Proxy.NO_PROXY)) { if (it == "https.proxyHost") "10.0.0.1" else null })
        assertTrue(src("LinkPreviewFetcher.kt").contains(".proxy(java.net.Proxy.NO_PROXY)"))
    }

    @Test fun onlyCommonPictureFormatsOfABoundedSizeAreDecoded() {
        for (f in listOf(SafeImage.Format.JPEG, SafeImage.Format.PNG, SafeImage.Format.WEBP, SafeImage.Format.ANIMATED_WEBP, SafeImage.Format.GIF))
            assertTrue(f.name, LinkPreviewRules.imageAllowed(f, 1200, 630))
        assertFalse(LinkPreviewRules.imageAllowed(SafeImage.Format.HEIF, 1200, 630))
        assertFalse(LinkPreviewRules.imageAllowed(SafeImage.Format.OTHER, 1200, 630))
        assertFalse(LinkPreviewRules.imageAllowed(SafeImage.Format.PNG, 4001, 4000))   // > 16 MP
        assertTrue(LinkPreviewRules.imageAllowed(SafeImage.Format.PNG, 4000, 4000))
        assertFalse(LinkPreviewRules.imageAllowed(SafeImage.Format.PNG, 0, 10))
        // A TIFF or anything unknown never reaches the decoder.
        assertEquals(null, LinkPreviewFetcher.thumbnail("II*\u0000junk".toByteArray(Charsets.ISO_8859_1)))
    }

    // ---- L7: more sound and broadcast formats ----

    private fun head(vararg b: Int) = ByteArray(512).also { for ((i, v) in b.withIndex()) it[i] = v.toByte() }
    private fun ascii(s: String) = ByteArray(512).also { s.toByteArray(Charsets.ISO_8859_1).copyInto(it) }

    @Test fun cafMxfAndAc3AreRecognisedAndNeverSentAsTheyAre() {
        assertEquals(MediaSniff.Sniff.UNHANDLED_AUDIO, MediaSniff.sniff(ascii("caff\u0000\u0001")))
        assertEquals(MediaSniff.Sniff.UNHANDLED_AUDIO, MediaSniff.sniff(head(0x0B, 0x77, 0x12, 0x34, 0x14, 0x40)))   // AC-3, bsid 8
        assertEquals(MediaSniff.Sniff.UNHANDLED_AUDIO, MediaSniff.sniff(head(0x0B, 0x77, 0x01, 0xFF, 0x3F, 0x80)))   // E-AC-3, bsid 16
        assertEquals(MediaSniff.Sniff.OTHER, MediaSniff.sniff(head(0x0B, 0x77, 0x00, 0x00, 0x00, 0xF8)))             // bsid 31: not AC-3
        assertEquals(MediaSniff.Sniff.VIDEO, MediaSniff.sniff(head(0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01, 0x0D, 0x01, 0x02, 0x01, 0x01)))
        assertEquals(MediaSniff.Sniff.UNHANDLED_AUDIO, MediaSniff.sniff(ascii("FORM\u0000\u0000\u0000\u0000AIFF")))
        assertEquals(MediaSniff.Sniff.UNHANDLED_AUDIO, MediaSniff.sniff(ascii("FORM\u0000\u0000\u0000\u0000AIFC")))
        // Whatever the picker claimed: refused (sound) or through the video scrub (MXF), never as is.
        assertTrue(MediaSniff.decide("file", MediaSniff.sniff(ascii("caff")), { MediaSniff.Tracks.UNKNOWN }).refuseAudio)
        assertEquals("video", MediaSniff.decide("file", MediaSniff.Sniff.VIDEO, { MediaSniff.Tracks.UNKNOWN }).kind)
    }

    // ---- L8: tapped downloads are tied to the cache generation ----

    @Test fun everyDownloadNamesItsCacheGeneration() {
        assertTrue(src("ui/AttachmentViews.kt").contains("generation = AttachmentService.cacheGeneration()"))
        assertTrue(src("ui/FeedView.kt").contains("generation = AttachmentService.cacheGeneration()"))
        assertFalse(AttachmentService.generationHolds(3, 4))
    }

    // ---- L2: the unverified-device notice no longer accepts every held key ----

    @Test fun theUnverifiedDeviceNoticeOpensTheConversationInsteadOfAccepting() {
        val a = SecurityNotices.alert("unverified_contact_device", "u1", "dev12345678", false, null, { "Bob" })!!
        assertEquals(NoticeAction.OpenConversation("u1"), a.action)
        assertEquals("Open conversation", a.action!!.label)
        assertFalse(src("AppModel.kt").contains("acceptIdentityChange(action.userId"))
    }

    // ---- owner decision: the sync-time picture cap is the maintainer's in-chat size ----

    @Test fun syncTimePicturesUpToTheMaintainersInChatSize() {
        assertEquals(MediaPreview.AUTO_LOAD_BYTES, AttachmentLimits.AUTO_MAX_BYTES)
        assertEquals(15L * 1024 * 1024, AttachmentLimits.AUTO_MAX_BYTES)
        assertTrue(AttachmentLimits.mayAutoDownload("image", 15L * 1024 * 1024, inFeed = false, costly = false))
        assertFalse(AttachmentLimits.mayAutoDownload("image", 15L * 1024 * 1024 + 1, inFeed = false, costly = false))
        assertFalse(AttachmentLimits.mayAutoDownload("image", 1_000, inFeed = false, costly = true))
    }
}
