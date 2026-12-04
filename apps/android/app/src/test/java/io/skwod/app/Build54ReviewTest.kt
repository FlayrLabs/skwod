package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The build-54 security/privacy review: Android's fixes. */
class Build54ReviewTest {
    private fun ip6(s: String) = LinkPreviewRules.ipv6(s)!!

    // MARK: M5 — the page parser is linear and bounded

    @Test(timeout = 2_000) fun eightThousandUnclosedTitlesFinishFast() {
        val html = "<html><head>" + "<title>".repeat(8_000) + "x".repeat(10_000)
        val p = LinkPreviewRules.page(html, "https://example.com/")
        assertEquals("", p.title)
    }

    @Test(timeout = 2_000) fun unclosedMetaTagsAndLongAttributeRunsFinishFast() {
        val metas = "<meta " .repeat(10_000)
        assertEquals("", LinkPreviewRules.page("<head>$metas", "https://example.com/").title)
        val run = "<meta " + "a".repeat(60_000)
        assertEquals("", LinkPreviewRules.page("<head>$run>", "https://example.com/").title)
    }

    @Test fun onlyTheFirst64KBAreParsed() {
        val pad = "<!--" + " ".repeat(LinkPreviewRules.MAX_PARSED_CHARS) + "-->"
        val p = LinkPreviewRules.page("<head>$pad<meta property=\"og:title\" content=\"late\"></head>", "https://example.com/")
        assertEquals("", p.title)
    }

    @Test fun titleIsFoundByPlainSearch() {
        assertEquals("Hello – there", LinkPreviewRules.page("<HEAD><TITLE lang=en>Hello &#8211; there</TiTlE>", "https://e.com/").title)
        assertEquals("", LinkPreviewRules.page("<titles>no</titles>", "https://e.com/").title)
        val m = LinkPreviewRules.page("<metadata><meta name=\"description\" content=\"d\"/>", "https://e.com/")
        assertEquals("d", m.summary)
    }

    // MARK: L1 — NAT64 only for a public embedded IPv4

    @Test fun nat64IsAllowedOnlyForAPublicIpv4() {
        assertTrue(LinkPreviewRules.publicAddress(ip6("64:ff9b::8.8.8.8")))
        assertTrue(LinkPreviewRules.publicAddress(ip6("64:ff9b::5db8:d822")))       // 93.184.216.34
        assertFalse(LinkPreviewRules.publicAddress(ip6("64:ff9b::127.0.0.1")))
        assertFalse(LinkPreviewRules.publicAddress(ip6("64:ff9b::10.0.0.1")))
        assertFalse(LinkPreviewRules.publicAddress(ip6("64:ff9b::192.168.1.1")))
        assertFalse(LinkPreviewRules.publicAddress(ip6("64:ff9b::169.254.169.254")))
        // Not the well-known /96: the local-use 64:ff9b:1::/48 and anything with bits set in the middle.
        assertFalse(LinkPreviewRules.publicAddress(ip6("64:ff9b:1::8.8.8.8")))
        assertFalse(LinkPreviewRules.publicAddress(ip6("64:ff9b:0:0:1::808:808")))
        assertTrue(LinkPreviewRules.hostAllowed("[64:ff9b::8.8.8.8]"))
        assertFalse(LinkPreviewRules.hostAllowed("[64:ff9b::7f00:1]"))
    }

    // MARK: H1, as changed in 0.55 (owner's call): a preview is made automatically, after a
    // pause, for a link the person typed or pasted once it looks finished, and only for a link
    // without a query (or a provider link, rebuilt without it); any other link with a query keeps
    // "Add preview". Never for a draft the app loaded, an edit, or with the setting off; never
    // again for a removed card; sending never waits.

    private val card = LinkPreview("https://example.com/a", "Title")
    private fun cardFor(u: String) = LinkPreview(u, "Title")

    /** Runs what the composer's LaunchedEffect runs for the scheduled link (no debounce in tests). */
    private suspend fun ComposerLinkPreview.runPending(fetched: MutableList<String>, result: (String) -> LinkPreview? = { cardFor(it) }) {
        val l = pending ?: return
        autoFetch(l, 0) { fetched.add(it); result(it) }
    }

    @Test fun debounceIsAShortPause() { assertTrue(ComposerLinkPreview.DEBOUNCE_MS in 600L..800L) }

    @Test fun typingALinkSchedulesItsFetch() = kotlinx.coroutines.runBlocking {
        val c = ComposerLinkPreview()
        val fetched = mutableListOf<String>()
        for (d in listOf("h", "see https://example.com/a")) c.typed(d, enabled = true)
        assertEquals("https://example.com/a", c.pending)
        // Nothing is fetched at send time: before the fetch, the text goes as typed.
        assertEquals("see https://example.com/a", c.text("see https://example.com/a", enabled = true))
        c.runPending(fetched)
        assertEquals(listOf("https://example.com/a"), fetched)
        assertEquals(card, c.preview)
        assertTrue(c.text("https://example.com/a", enabled = true).length > "https://example.com/a".length)
        // Typing around the same link: not scheduled again.
        c.typed("see https://example.com/a and more https://example.org/b", enabled = true)
        c.runPending(fetched)
        assertEquals(1, fetched.size)
    }

    @Test fun aChangedLinkReschedulesAndOnlyTheLastIsFetched() = kotlinx.coroutines.runBlocking {
        val c = ComposerLinkPreview()
        val fetched = mutableListOf<String>()
        c.typed("https://example.com/a", enabled = true)
        val first = c.pending!!
        c.typed("https://example.com/ab", enabled = true)       // typed on: not finished yet
        assertNull(c.pending)
        c.typed("https://example.com/ab ", enabled = true)      // a space after it: finished
        assertEquals("https://example.com/ab", c.pending)
        // The wait for the old link ends with nothing fetched (its effect is cancelled too).
        c.autoFetch(first, 0) { fetched.add(it); cardFor(it) }
        assertTrue(fetched.isEmpty())
        c.runPending(fetched)
        assertEquals(listOf("https://example.com/ab"), fetched)
        // A link gone before the wait ends: nothing.
        c.typed("https://example.com/c ", enabled = true)
        val gone = c.pending!!
        c.typed("no link", enabled = true)
        assertNull(c.pending)
        c.autoFetch(gone, 0) { fetched.add(it); cardFor(it) }
        assertEquals(1, fetched.size)
    }

    @Test fun settingOffOrEditingSchedulesNothing() {
        val c = ComposerLinkPreview()
        c.typed("https://example.com/a", enabled = false)
        assertNull(c.pending)
        // An edit: the screens pass "" for the draft while a message is being edited.
        c.typed("", enabled = true)
        assertNull(c.pending)
        assertEquals("https://example.com/a", c.text("https://example.com/a", enabled = false))
    }

    @Test fun restoredDraftWithALinkFetchesNothingUntilAnEdit() = kotlinx.coroutines.runBlocking {
        val c = ComposerLinkPreview()
        val fetched = mutableListOf<String>()
        // A kept draft (or text given back after a failed send): only noted.
        c.draftChanged("kept https://example.com/a", enabled = true)
        assertEquals("https://example.com/a", c.link)
        assertNull(c.pending)
        c.runPending(fetched)
        c.draftChanged("kept https://example.com/b", enabled = true)
        c.runPending(fetched)
        assertTrue(fetched.isEmpty())
        // The person edits it: now its link is fetched.
        c.typed("kept https://example.com/b and", enabled = true)
        c.draftChanged("kept https://example.com/b and", enabled = true)   // the recomposition's note
        c.runPending(fetched)
        assertEquals(listOf("https://example.com/b"), fetched)
        // Another chat's kept draft (state reset): nothing.
        c.reset()
        c.draftChanged("https://example.com/a", enabled = true)
        assertNull(c.pending)
    }

    @Test fun aTypedLinkWaitsUntilItLooksFinished() {
        val c = ComposerLinkPreview()
        var draft = "see "
        c.typed(draft, enabled = true)
        val before = c.tick
        for (ch in "https://example.com/a") { draft += ch; c.typed(draft, enabled = true) }
        assertNull("the cursor is still at the link", c.pending)
        c.typed("$draft ", enabled = true)
        assertEquals("https://example.com/a", c.pending)
        // Each further edit starts the wait over.
        val t = c.tick
        c.typed("$draft n", enabled = true)
        assertEquals(t + 1, c.tick)
        assertTrue(t > before)
    }

    @Test fun onlyLinksWithoutAQueryOrFromAProviderAreAutomatic() {
        assertTrue(ComposerLinkPreview.autoFetchAllowed("https://example.com/a"))
        assertTrue("the fragment is never sent", ComposerLinkPreview.autoFetchAllowed("https://example.com/a#part?x=1"))
        assertFalse(ComposerLinkPreview.autoFetchAllowed("https://example.com/login?token=abc"))
        assertFalse(ComposerLinkPreview.autoFetchAllowed("https://example.com/reset?"))
        assertTrue(ComposerLinkPreview.autoFetchAllowed("https://x.com/someone/status/1234567890?s=20"))
        assertTrue(ComposerLinkPreview.autoFetchAllowed("https://www.youtube.com/watch?v=dQw4w9WgXcQ"))
        assertFalse("not a post", ComposerLinkPreview.autoFetchAllowed("https://x.com/settings?token=abc"))
    }

    @Test fun providerLinkWithAQueryIsAutomaticAndTheQueryIsNeverSent() = kotlinx.coroutines.runBlocking {
        val link = "https://x.com/someone/status/1234567890?s=20"
        val match = LinkPreviewProviders.match(link)!!
        assertTrue(match.steps.isNotEmpty())
        for (step in match.steps) assertFalse(step.url, step.url.toString().contains("s=20"))
        val c = ComposerLinkPreview()
        val fetched = mutableListOf<String>()
        c.typed(link, enabled = true)
        assertNull(c.chipLink)
        c.runPending(fetched)
        assertEquals(listOf(link), fetched)
    }

    @Test fun unknownLinkWithATokenOffersTheChipAndFetchesOnlyOnATap() = kotlinx.coroutines.runBlocking {
        val c = ComposerLinkPreview()
        val fetched = mutableListOf<String>()
        val link = "https://example.com/login?token=abc123"
        c.typed("sign in: $link ", enabled = true)
        assertEquals(link, c.chipLink)
        assertNull(c.pending)
        c.runPending(fetched)
        assertTrue("never fetched by itself", fetched.isEmpty())
        c.add { fetched.add(it); cardFor(it) }                 // no explanation first
        assertEquals(listOf(link), fetched)
        assertEquals(link, c.preview?.url)
        assertNull(c.chipLink)
        // A restored draft with such a link: the chip, nothing fetched.
        c.reset()
        c.draftChanged("https://example.com/share?key=s3cret", enabled = true)
        c.typed("https://example.com/share?key=s3cret and more", enabled = true)
        assertNull(c.pending)
        assertEquals("https://example.com/share?key=s3cret", c.chipLink)
        assertEquals(1, fetched.size)
    }

    @Test fun removedOrEmptyPreviewIsNotFetchedAgain() = kotlinx.coroutines.runBlocking {
        val c = ComposerLinkPreview()
        val fetched = mutableListOf<String>()
        c.typed("https://example.com/a", enabled = true)
        c.runPending(fetched)
        c.dismiss()
        assertNull(c.preview); assertNull(c.pending)
        c.typed("https://example.com/a ", enabled = true)
        assertNull(c.pending)
        // A → B → A: B is fetched (and gives nothing: no card, no retry), A stays removed.
        c.typed("https://example.com/b ", enabled = true)
        c.runPending(fetched) { null }
        assertNull(c.preview)
        c.typed("https://example.com/b more", enabled = true)
        c.runPending(fetched)
        c.typed("https://example.com/a", enabled = true)
        assertNull(c.pending)
        assertEquals(listOf("https://example.com/a", "https://example.com/b"), fetched)
        // The link left the draft while the fetch ran: the card is not kept.
        c.typed("https://example.com/c ", enabled = true)
        c.runPending(fetched) { c.draftChanged("no link", enabled = true); cardFor(it) }
        assertNull(c.preview)
        // A sent message starts a new draft.
        c.reset()
        c.typed("https://example.com/a", enabled = true)
        assertEquals("https://example.com/a", c.pending)
    }

    // MARK: L2 — nothing links two previews together

    @Test fun everyPreviewHasItsOwnConnectionsAndTlsSessions() {
        val a = LinkPreviewFetcher.newClient(); val b = LinkPreviewFetcher.newClient()
        assertTrue(a.connectionPool !== b.connectionPool)
        assertTrue(a.sslSocketFactory !== b.sslSocketFactory)
        assertEquals(0, a.connectionPool.idleConnectionCount())
        assertFalse(a.followRedirects)
    }

    @Test fun theRequestSaysNothingAboutTheDeviceOrPerson() {
        val r = LinkPreviewFetcher.request("https://example.com/a", html = true)
        assertEquals(setOf("User-Agent", "Accept", "Accept-Encoding"), r.headers.names())
        assertEquals(LinkPreviewRules.USER_AGENT, r.header("User-Agent"))
        assertEquals("identity", r.header("Accept-Encoding"))
        assertNull(r.header("Accept-Language"))
    }

    // MARK: H2 / M3 — every video is found and scrubbed; cleaned files get neutral names

    private fun bytes(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }
    private fun ftyp(brand: String) = bytes(0, 0, 0, 0x18) + "ftyp$brand".toByteArray(Charsets.ISO_8859_1) + ByteArray(12)

    @Test fun videoIsRecognisedByItsBytes() {
        assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(ftyp("qt  ")))
        assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(ftyp("isom")))
        assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(ftyp("mp42")))
        assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(bytes(0, 0, 0, 8) + "wide".toByteArray()))
        assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(bytes(0x1A, 0x45, 0xDF, 0xA3, 0, 0, 0, 0)))
        assertEquals(MediaSniff.Sniff.VIDEO, MediaSniff.sniff("RIFF\u0000\u0000\u0000\u0000AVI LIST".toByteArray(Charsets.ISO_8859_1)))
        assertEquals(MediaSniff.Sniff.VIDEO, MediaSniff.sniff(bytes(0, 0, 1, 0xBA, 0x44)))
        assertEquals(MediaSniff.Sniff.VIDEO, MediaSniff.sniff("FLV".toByteArray() + bytes(1, 5)))
        val ts = ByteArray(400).also { it[0] = 0x47; it[188] = 0x47 }
        assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(ts))
        // Pictures and sound are not videos.
        assertEquals(MediaSniff.Sniff.IMAGE, MediaSniff.sniff(ftyp("heic")))
        assertEquals(MediaSniff.Sniff.IMAGE, MediaSniff.sniff(ftyp("mif1")))
        assertEquals(MediaSniff.Sniff.IMAGE, MediaSniff.sniff(ftyp("avif")))
        assertEquals(MediaSniff.Sniff.IMAGE, MediaSniff.sniff(bytes(0xFF, 0xD8, 0xFF, 0xE1)))
        // An audio brand is only a claim: the tracks are looked at.
        assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(ftyp("M4A ")))
        assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(ftyp("zzzz")))
        assertEquals(MediaSniff.Sniff.OTHER, MediaSniff.sniff("%PDF-1.7".toByteArray()))
    }

    @Test fun aVideoOfferedAsAPlainFileIsStillAVideo() {
        fun d(claimed: String, head: ByteArray, t: MediaSniff.Tracks) = MediaSniff.decide(claimed, MediaSniff.sniff(head)) { t }
        // A file manager's "*/*" pick says application/octet-stream; the bytes say MP4 with video.
        assertEquals(MediaSniff.Decision("video"), d("file", ftyp("isom"), MediaSniff.Tracks.VIDEO))
        // Can't look inside: treated as a video (and refused unless it can be scrubbed).
        assertEquals(MediaSniff.Decision("video"), d("file", ftyp("isom"), MediaSniff.Tracks.UNKNOWN))
        assertEquals(MediaSniff.Decision("video"), d("audio", ftyp("M4A "), MediaSniff.Tracks.UNKNOWN))
        // Proven sound only: sound, and still re-written (its boxes may name a place).
        assertEquals(MediaSniff.Decision("audio", remuxAudio = true), d("audio", ftyp("M4A "), MediaSniff.Tracks.AUDIO_ONLY))
        // The type says video: always scrubbed, whatever the bytes.
        assertEquals(MediaSniff.Decision("video"), d("video", "%PDF".toByteArray(), MediaSniff.Tracks.AUDIO_ONLY))
        // A photo sent as a file is still stripped.
        assertEquals(MediaSniff.Decision("image"), d("file", bytes(0xFF, 0xD8, 0xFF, 0xE0), MediaSniff.Tracks.UNKNOWN))
        assertEquals(MediaSniff.Decision("file"), d("file", "%PDF".toByteArray(), MediaSniff.Tracks.VIDEO))
    }

    // A small MP4, box by box: ftyp, then moov with one trak per (handler, sample entry), then udta.
    private fun box(type: String, vararg body: ByteArray): ByteArray {
        val inner = body.fold(ByteArray(0)) { a, b -> a + b }
        val n = 8 + inner.size
        return bytes(n ushr 24, (n ushr 16) and 0xFF, (n ushr 8) and 0xFF, n and 0xFF) + type.toByteArray(Charsets.ISO_8859_1) + inner
    }
    private fun trak(handler: String, entry: String) = box("trak", box("mdia",
        box("hdlr", ByteArray(8), handler.toByteArray(Charsets.ISO_8859_1), ByteArray(12)),
        box("minf", box("stbl", box("stsd", ByteArray(4), bytes(0, 0, 0, 1), box(entry, ByteArray(28)))))))
    private fun mp4(brand: String, tracks: List<Pair<String, String>>, udta: ByteArray = ByteArray(0)): java.io.File {
        val moov = box("moov", *(tracks.map { trak(it.first, it.second) } + listOf(udta)).toTypedArray())
        return java.io.File.createTempFile("sniff", ".mp4").apply { writeBytes(box("ftyp", brand.toByteArray(), ByteArray(4)) + moov) }
    }
    private fun verdict(f: java.io.File, extractor: List<String>?) =
        MediaSniff.tracksFrom(extractor, MediaSniff.isIso(f.readBytes())) { VideoScrubRules.isoAudioOnly(f) }

    @Test fun aVideoWithAnAudioBrandIsStillAVideo() {
        val f = mp4("M4A ", listOf("soun" to "mp4a", "vide" to "avc1"))
        try {
            assertEquals(MediaSniff.Sniff.CONTAINER, MediaSniff.sniff(f.readBytes()))
            // Even when the platform's extractor were to list sound only, the boxes say video.
            assertEquals(MediaSniff.Tracks.VIDEO, verdict(f, listOf("audio/mp4a-latm")))
            assertEquals(MediaSniff.Tracks.VIDEO, verdict(f, listOf("audio/mp4a-latm", "video/avc")))
        } finally { f.delete() }
        // A video sample entry under a sound handler, or an unknown handler, is not sound.
        for (t in listOf("soun" to "avc1", "meta" to "mebx", "soun" to "alac")) {
            val g = mp4("isom", listOf(t))
            try { assertEquals("$t", MediaSniff.Tracks.VIDEO, verdict(g, listOf("audio/mp4a-latm"))) } finally { g.delete() }
        }
    }

    @Test fun aVideoWithAnUnknownBrandIsLookedInto() {
        val f = mp4("zzzz", listOf("vide" to "hvc1"))
        try {
            assertEquals(MediaSniff.Decision("video"), MediaSniff.decide("file", MediaSniff.sniff(f.readBytes())) { verdict(f, listOf("video/hevc")) })
        } finally { f.delete() }
    }

    @Test fun aTruncatedContainerCountsAsAVideo() {
        val whole = mp4("M4A ", listOf("soun" to "mp4a")).let { val b = it.readBytes(); it.delete(); b }
        val f = java.io.File.createTempFile("sniff", ".m4a").apply { writeBytes(whole.copyOf(whole.size - 20)) }
        try {
            assertFalse(VideoScrubRules.isoAudioOnly(f))
            assertEquals(MediaSniff.Tracks.VIDEO, verdict(f, listOf("audio/mp4a-latm")))
            assertEquals(MediaSniff.Tracks.UNKNOWN, verdict(f, null))
            assertEquals(MediaSniff.Decision("video"), MediaSniff.decide("audio", MediaSniff.sniff(whole)) { verdict(f, null) })
        } finally { f.delete() }
    }

    @Test fun soundCarryingALocationIsProvenSoundOnlyAndItsBoxesAreCleaned() {
        val xyz = box("udta", box("\u00A9xyz", bytes(0, 12, 0x15, 0xC7), "+40.7128-074.0060/".toByteArray()))
        val f = mp4("M4A ", listOf("soun" to "mp4a"), xyz)
        try {
            assertEquals(MediaSniff.Tracks.AUDIO_ONLY, verdict(f, listOf("audio/mp4a-latm")))
            assertEquals(MediaSniff.Decision("audio", remuxAudio = true),
                MediaSniff.decide("audio", MediaSniff.sniff(f.readBytes())) { verdict(f, listOf("audio/mp4a-latm")) })
            // What the re-write's check does on the result: the place is found, then removed.
            assertTrue(VideoScrubRules.leftover(f, audioOnly = true).any { it.endsWith("udta") })
            VideoScrubRules.neutralize(f)
            assertEquals(emptyList<String>(), VideoScrubRules.leftover(f, audioOnly = true))
            assertFalse(String(f.readBytes(), Charsets.ISO_8859_1).contains("40.7128"))
            // A video track fails the sound-only check.
        } finally { f.delete() }
        val v = mp4("isom", listOf("soun" to "mp4a", "vide" to "avc1"))
        try { assertTrue(VideoScrubRules.leftover(v, audioOnly = true).contains("video-tracks:1")) } finally { v.delete() }
    }

    @Test fun cleanedFilesAreNamedFromTheSendTimeOnly() {
        assertEquals("video-1764633600.mp4", MediaSniff.neutralName("video", "mp4", 1_764_633_600_123))
        assertEquals("photo-1764633600.jpg", MediaSniff.neutralName("image", "jpg", 1_764_633_600_999))
        assertEquals("audio-1764633600.m4a", MediaSniff.neutralName("audio", "m4a", 1_764_633_600_000))
        assertEquals("photo-1764633600.gif", MediaSniff.neutralName("image", "gif", 1_764_633_600_000))
        // Every branch that strips, scrubs or re-writes names the result neutrally — never from the picked name.
        val uploads = java.io.File("src/main/java/io/skwod/app/Uploads.kt").readText()
        for (kind in listOf("\"image\", clean.extension", "\"image\", mime.substringAfter", "\"video\", \"mp4\"", "\"audio\", \"m4a\""))
            assertTrue(kind, uploads.contains("MediaSniff.neutralName($kind"))
        assertFalse(uploads.contains("substringBeforeLast('.', name) + \"."))
    }

    // MARK: L3 — NAL allowlist, AAC only

    @Test fun onlyAllowlistedH264UnitsSurvive() {
        fun unit(type: Int) = bytes(0, 0, 0, 2, type, 0x11)
        val kept = listOf(1, 2, 3, 4, 5, 7, 8, 9, 10, 11)
        val dropped = listOf(0, 6, 12, 13, 14, 15, 19, 20, 21, 24, 31)
        val all = (kept + dropped).map(::unit).reduce { a, b -> a + b }
        assertTrue(VideoScrubRules.cleanNals(all, hevc = false).contentEquals(kept.map(::unit).reduce { a, b -> a + b }))
        for (t in dropped) assertTrue("type $t", VideoScrubRules.hasDisallowed(unit(t), hevc = false))
    }

    @Test fun onlyAllowlistedHevcUnitsSurviveDolbyVisionIncluded() {
        fun unit(type: Int) = bytes(0, 0, 0, 3, type shl 1, 1, 0x11)
        val kept = (0..37).toList()
        val dropped = listOf(38, 39, 40, 41, 47, 48, 55, 62, 63)
        for (t in kept) assertFalse("type $t", VideoScrubRules.hasDisallowed(unit(t), hevc = true))
        for (t in dropped) assertTrue("type $t", VideoScrubRules.hasDisallowed(unit(t), hevc = true))
        assertTrue(VideoScrubRules.cleanNals(unit(1) + unit(62) + unit(63), hevc = true).contentEquals(unit(1)))
    }

    @Test fun soundMustBeAac() {
        assertTrue(VideoScrubRules.supportedAudio("audio/mp4a-latm"))
        for (m in listOf("audio/opus", "audio/ac3", "audio/eac3", "audio/vorbis", "audio/flac", "audio/raw", null))
            assertFalse("$m", VideoScrubRules.supportedAudio(m))
    }

    // MARK: M2 — small pictures are fetched when a message syncs, not when it is seen

    private fun attach(kind: String, size: Long, blob: String = "b-$kind-$size", thumb: String? = "dGh1bWI=") =
        ChatTags.ATTACH + ChatAttachment("x", "image/jpeg", size, kind, blob, "a2V5", thumb, null, "ZGlnZXN0", null).toJson()

    @Test fun syncTimePrefetchTakesOnlySmallPicturesOffACostlyNetwork() {
        val texts = listOf(attach("image", 2_000_000), attach("image", AttachmentLimits.AUTO_MAX_BYTES + 1), attach("video", 1_000),
            attach("file", 1_000), attach("image", 1_000, blob = "upload:123"), attach("image", 1_000, thumb = null),
            "plain text", "skwod/feed|{\"text\":\"post\"}")
        assertEquals(listOf("b-image-2000000"), AttachmentPrefetch.wanted(texts, costly = false).map { it.blobId })
        assertTrue(AttachmentPrefetch.wanted(texts, costly = true).isEmpty())
    }

    // MARK: M1 — the pairing code is never to be sent to anyone

    @Test fun pairingWarnsAgainstSendingTheCode() {
        assertEquals("Never send this code to anyone. Only continue if the new device is in your hand.", PairingCopy.NEVER_SEND)
    }

    // MARK: L5 — "Sign in to …?" answers go with the skwod

    @Test fun confirmedHostsFollowTheSkwodsOnThisPhone() {
        val list = setOf("https://a.example", "skwod://join/abc")
        assertEquals(setOf("skwod://join/abc"), ConfirmedHosts.after(list, "https://a.example", listOf("skwod://join/abc")))
        // Another entry (a second account) still uses that address: it stays.
        assertEquals(list, ConfirmedHosts.after(list, "https://a.example", listOf("https://a.example", "skwod://join/abc")))
        // Nothing left on the phone: nothing kept.
        assertEquals(emptySet<String>(), ConfirmedHosts.after(list, "skwod://join/abc", emptyList()))
    }

    // MARK: M2 review — who, which skwod, and never across a wipe

    @Test fun prefetchOnlyForShownMessagesFromOthersBlockedOnesDiscarded() {
        val pic = attach("image", 1_000)
        val rows = listOf(
            AttachmentPrefetch.Synced(pic, "alice"),
            AttachmentPrefetch.Synced(pic, "me"),
            AttachmentPrefetch.Synced(pic, "__me__"),
            AttachmentPrefetch.Synced(pic, "bob", fromSelf = true),
            AttachmentPrefetch.Synced(pic, "carol", system = true),
            AttachmentPrefetch.Synced(pic, "dave", undecryptable = true),
            AttachmentPrefetch.Synced(pic, "erin", deleted = true),
            AttachmentPrefetch.Synced(pic, "mallory"),
            AttachmentPrefetch.Synced(pic, null),
            AttachmentPrefetch.Synced(null, "frank"),
        )
        // A blocked author's picture is fetched under the same rule (the host must not see the
        // block list), but marked to be thrown away unread (0.54 review M7).
        assertEquals(listOf(AttachmentPrefetch.Eligible(pic), AttachmentPrefetch.Eligible(pic, discard = true)),
            AttachmentPrefetch.eligible(rows, "me") { it == "mallory" })
    }

    @Test fun aPrefetchJobBelongsToOneSkwodAndOneCacheGeneration() {
        val boundA = Any(); val store = BlobStore("https://a.example", "t")
        val t = AttachmentPrefetch.Target("ws-a", boundA, store, generation = 4)
        assertTrue(AttachmentPrefetch.stillFor(t, boundA, "ws-a", 4))
        assertFalse(AttachmentPrefetch.stillFor(t, Any(), "ws-a", 4))     // re-bound (another client)
        assertFalse(AttachmentPrefetch.stillFor(t, boundA, "ws-b", 4))    // another skwod in front
        assertFalse(AttachmentPrefetch.stillFor(t, null, null, 4))        // signed out
        assertFalse(AttachmentPrefetch.stillFor(t, boundA, "ws-a", 5))    // the cache was wiped
    }

    @Test fun aDownloadAcrossAWipeIsNeverPutInPlace() {
        assertTrue(AttachmentService.generationHolds(7, 7))
        assertFalse(AttachmentService.generationHolds(6, 7))
        val before = AttachmentService.cacheGeneration()
        // (The Android stubs give no cache directory here; the wipe itself is best-effort.)
        AttachmentService.purgeCache(android.content.ContextWrapper(null))
        assertEquals(before + 1, AttachmentService.cacheGeneration())
    }
}
