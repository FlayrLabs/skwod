package io.skwod.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Build 54: what a picked video or animated picture may carry when it leaves. The movies are
 * real files written by a phone's media stack with place, make, model, software and date in
 * them (`src/test/resources/media`).
 */
class MediaStripTest {
    private fun fixture(name: String): File {
        val src = File(javaClass.classLoader!!.getResource("media/$name")!!.toURI())
        return File.createTempFile("strip", "-$name").also { src.copyTo(it, overwrite = true) }
    }

    private fun File.has(s: String): Boolean {
        val b = readBytes(); val n = s.toByteArray()
        return (0..b.size - n.size).any { i -> n.indices.all { b[i + it] == n[it] } }
    }

    // ---- container metadata ----

    @Test fun phoneMovieMetadataIsFoundAndNeutralized() {
        for (name in listOf("phone-metadata.mov", "phone-metadata.mp4")) {
            val f = fixture(name)
            try {
                val before = VideoScrubRules.leftover(f)
                assertTrue("$name: $before", before.any { it.endsWith("udta") })
                assertTrue(VideoScrubRules.neutralize(f) > 0)
                assertEquals(name, emptyList<String>(), VideoScrubRules.leftover(f))
                for (s in listOf("40.7128", "iPhone 99", "back-wide", "2026-11-30")) assertFalse("$name: $s survived", f.has(s))
                // The same size: no offset moved, the samples are where they were.
                assertEquals(File(javaClass.classLoader!!.getResource("media/$name")!!.toURI()).length(), f.length())
            } finally { f.delete() }
        }
    }

    @Test fun somethingThatIsNotAnMp4CannotBeVerified() {
        val f = File.createTempFile("strip", ".mp4").apply { writeBytes("not a movie at all".toByteArray()) }
        try {
            var threw = false
            try { VideoScrubRules.leftover(f) } catch (_: Exception) { threw = true }
            assertTrue("verification must fail (and the video be refused)", threw)
        } finally { f.delete() }
    }

    @Test fun onlyCodecsThatCanBeCleanedAreAccepted() {
        assertTrue(VideoScrubRules.supported("video/avc"))
        assertTrue(VideoScrubRules.supported("video/hevc"))
        assertFalse(VideoScrubRules.supported("video/x-vnd.on2.vp9"))
        assertFalse(VideoScrubRules.supported(null))
    }

    // ---- SEI ----

    private fun b(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }

    @Test fun h264SeiIsRemovedFromAnnexBSamples() {
        val sps = b(0, 0, 0, 1, 0x67, 1, 2, 3)
        val sei = b(0, 0, 0, 1, 0x06, 5, 0x10, 'S'.code, 'E'.code, 'C'.code, 0x80)
        val idr = b(0, 0, 1, 0x65, 9, 9, 9)
        assertArrayEquals(sps + idr, VideoScrubRules.cleanNals(sps + sei + idr, hevc = false))
        assertTrue(VideoScrubRules.hasDisallowed(sps + sei + idr, hevc = false))
        assertFalse(VideoScrubRules.hasDisallowed(sps + idr, hevc = false))
    }

    @Test fun hevcSeiIsRemovedFromLengthPrefixedSamples() {
        fun unit(vararg v: Int) = b(0, 0, 0, v.size) + b(*v)
        val prefixSei = unit(39 shl 1, 1, 5, 'u'.code, 's'.code, 'e'.code, 'r'.code)
        val suffixSei = unit(40 shl 1, 1, 5, 0)
        val slice = unit(1 shl 1, 1, 0xAF, 0x11)
        assertArrayEquals(slice, VideoScrubRules.cleanNals(prefixSei + slice + suffixSei, hevc = true))
        // An H.264 reading of the same bytes is a different rule: type 6 only.
        val h264Sei = unit(0x06, 1, 2)
        assertArrayEquals(slice, VideoScrubRules.cleanNals(h264Sei + slice, hevc = false))
    }

    @Test fun aSampleThatIsNeitherFormatIsRefused() {
        var threw = false
        try { VideoScrubRules.cleanNals(b(0, 0, 0, 9, 1, 2), hevc = false) } catch (_: IllegalArgumentException) { threw = true }
        assertTrue(threw)
    }

    // ---- animated pictures ----

    private val plainGif = b(
        'G'.code, 'I'.code, 'F'.code, '8'.code, '9'.code, 'a'.code, 1, 0, 1, 0, 0x80, 0, 0,
        0, 0, 0, 0xFF, 0xFF, 0xFF,                     // global colour table (2 entries)
        0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0,               // image descriptor
        2, 2, 0x44, 0x01, 0,                           // LZW min size, one sub-block, end
        0x3B)

    private fun gifWith(block: ByteArray) = plainGif.copyOfRange(0, 19) + block + plainGif.copyOfRange(19, plainGif.size)

    @Test fun gifOnlyKeepsFramesAndLooping() {
        assertArrayEquals(plainGif, AnimatedImageRules.clean(plainGif))
        val gce = b(0x21, 0xF9, 4, 0, 10, 0, 0, 0)
        val loop = b(0x21, 0xFF, 11) + "NETSCAPE2.0".toByteArray() + b(3, 1, 0, 0, 0)
        val ok = gifWith(loop + gce)
        assertArrayEquals(ok, AnimatedImageRules.clean(ok))
        // Refused: a comment, an XMP packet, any other application block, anything after the end.
        val comment = b(0x21, 0xFE, 4, 'h'.code, 'o'.code, 'm'.code, 'e'.code, 0)
        val xmp = b(0x21, 0xFF, 11) + "XMP DataXMP".toByteArray() + b(3, 'x'.code, 'm'.code, 'p'.code, 0)
        val unknown = b(0x21, 0xFF, 11) + "ACMEDATA1.0".toByteArray() + b(2, 7, 7, 0)
        val unknownLabel = b(0x21, 0x99, 1, 5, 0)
        for (bad in listOf(gifWith(comment), gifWith(xmp), gifWith(unknown), gifWith(unknownLabel), plainGif + "GPS 40.7128".toByteArray())) {
            assertEquals(null, AnimatedImageRules.clean(bad))
            assertTrue(AnimatedImageRules.carriesMetadata(bad))
        }
        // Image data that happens to contain 0x21 0xFE is image data, not a comment.
        val tricky = plainGif.copyOfRange(0, 29) + b(2, 2, 0x21, 0xFE, 0) + b(0x3B)
        assertFalse(AnimatedImageRules.carriesMetadata(tricky))
    }

    private fun chunk(id: String, body: ByteArray) = id.toByteArray() + b(body.size, 0, 0, 0) + body + (if (body.size % 2 == 1) b(0) else ByteArray(0))
    private fun webp(vararg chunks: ByteArray): ByteArray {
        val payload = "WEBP".toByteArray() + chunks.fold(ByteArray(0)) { a, c -> a + c }
        return "RIFF".toByteArray() + b(payload.size and 0xFF, (payload.size shr 8) and 0xFF, 0, 0) + payload
    }

    @Test fun webpIsRewrittenWithItsFramesOnly() {
        val vp8x = { flags: Int -> chunk("VP8X", b(flags, 0, 0, 0, 9, 0, 0, 9, 0, 0)) }
        val anim = chunk("ANIM", ByteArray(6))
        val vp8 = chunk("VP8 ", ByteArray(10) { 7 })
        val frame = chunk("ANMF", ByteArray(16) + vp8)
        val plain = webp(vp8x(0x02), anim, frame)
        assertArrayEquals(plain, AnimatedImageRules.clean(plain))
        // EXIF, XMP, an ICC profile (free-text description) and an unknown chunk are dropped,
        // and VP8X no longer claims them.
        val loaded = webp(vp8x(0x02 or 0x08 or 0x04 or 0x20), chunk("ICCP", "desc: someone's phone".toByteArray()), anim, frame,
            chunk("EXIF", "GPS 40.7128".toByteArray()), chunk("XMP ", "<x:xmpmeta/>".toByteArray()), chunk("ZZZZ", b(1, 2, 3)))
        assertTrue(AnimatedImageRules.carriesMetadata(loaded))
        assertArrayEquals(plain, AnimatedImageRules.clean(loaded))
        // Metadata hidden inside a frame is dropped too (only ALPH/VP8/VP8L stay in an ANMF).
        val hidden = webp(vp8x(0x02), anim, chunk("ANMF", ByteArray(16) + chunk("EXIF", "GPS 40.7128".toByteArray()) + vp8 + chunk("ZZZZ", b(1))))
        assertArrayEquals(plain, AnimatedImageRules.clean(hidden))
        assertEquals(null, AnimatedImageRules.clean(webp(vp8x(0x02), anim, chunk("ANMF", ByteArray(16) + chunk("XMP ", b(1, 2))))))
        // Broken: refused.
        assertEquals(null, AnimatedImageRules.clean(webp(vp8x(0)).copyOfRange(0, 20)))
        assertEquals(null, AnimatedImageRules.clean(webp(vp8x(0), chunk("EXIF", ByteArray(4)))))   // no image at all
    }
}
