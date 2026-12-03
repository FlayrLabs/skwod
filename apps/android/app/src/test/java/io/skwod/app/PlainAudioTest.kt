package io.skwod.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File

/** Plain sound files (MP3, FLAC, WAV) leave without their tags; anything doubtful is refused. */
class PlainAudioTest {
    private fun ascii(s: String) = s.toByteArray(Charsets.ISO_8859_1)
    private fun bytes(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }
    private fun le32(v: Long) = ByteArray(4) { ((v ushr (8 * it)) and 0xFF).toByte() }
    private fun syncsafe(v: Int) = bytes(v ushr 21 and 0x7F, v ushr 14 and 0x7F, v ushr 7 and 0x7F, v and 0x7F)
    private fun cat(vararg parts: ByteArray) = ByteArrayOutputStream().apply { parts.forEach { write(it) } }.toByteArray()
    private fun contains(hay: ByteArray, needle: String): Boolean {
        val n = ascii(needle)
        return (0..hay.size - n.size).any { i -> n.indices.all { hay[i + it] == n[it] } }
    }

    /** Words that only the tags carry: none may survive. */
    private val SECRETS = listOf("SECRET-TITLE", "Home Street 5", "PhoneModel X", "2026-11-30", "COVERART", "APEKEY", "LYRICSBEGIN", "TAG")

    private fun run(input: ByteArray): Pair<PlainAudio.Format, ByteArray> {
        val src = File.createTempFile("plain", ".in").apply { writeBytes(input) }
        val dst = File.createTempFile("plain", ".out")
        try {
            val format = PlainAudio.clean(src, dst)
            return format to dst.readBytes()
        } finally { src.delete(); dst.delete() }
    }

    private fun refused(input: ByteArray) {
        val src = File.createTempFile("plain", ".in").apply { writeBytes(input) }
        val dst = File(src.parentFile, "plain-out-${System.nanoTime()}")
        try {
            PlainAudio.clean(src, dst)
            fail("expected a refusal")
        } catch (_: PlainAudio.Refused) {
            assertFalse("no partial output is left", dst.exists())
        } finally { src.delete(); dst.delete() }
    }

    private fun decide(claimed: String, head: ByteArray) = MediaSniff.decide(claimed, MediaSniff.sniff(head)) { MediaSniff.Tracks.UNKNOWN }

    // ── MP3 ──

    /** An MPEG-1 layer III frame, 128 kb/s, 44.1 kHz, no padding: 417 bytes. */
    private fun frame(fill: Int) = cat(bytes(0xFF, 0xFB, 0x90, 0x64), ByteArray(413) { ((fill + it) % 200 + 1).toByte() })
    private val frames = cat(frame(1), frame(2), frame(3))

    private fun id3v2(): ByteArray {
        fun textFrame(id: String, text: String) = cat(ascii(id), byteArrayOf(0, 0, 0, (text.length + 1).toByte()), bytes(0, 0), bytes(0), ascii(text))
        val body = cat(
            textFrame("TIT2", "SECRET-TITLE"), textFrame("TXXX", "Home Street 5"), textFrame("TSSE", "PhoneModel X"),
            textFrame("TDRC", "2026-11-30"),
            cat(ascii("APIC"), byteArrayOf(0, 0, 0, 20), bytes(0, 0), ascii("COVERART-JPEG-BYTES!")),
            ByteArray(64), // padding
        )
        return cat(ascii("ID3"), bytes(3, 0, 0), syncsafe(body.size), body)
    }

    private val apeFooter: ByteArray get() {
        val items = cat(le32(5), le32(0), ascii("APEKEY"), bytes(0), ascii("hello"))
        val size = items.size + 32L
        val header = cat(ascii("APETAGEX"), le32(2000), le32(size), le32(1), le32(0xA000_0000L), ByteArray(8))
        val footer = cat(ascii("APETAGEX"), le32(2000), le32(size), le32(1), le32(0x8000_0000L), ByteArray(8))
        return cat(header, items, footer)
    }
    private val lyrics3v2: ByteArray get() {
        val body = cat(ascii("LYRICSBEGIN"), ascii("LYRSECRET-TITLE"))
        return cat(body, ascii("%06d".format(body.size)), ascii("LYRICS200"))
    }
    private val id3v1 = cat(ascii("TAG"), ascii("SECRET-TITLE".padEnd(30)), ascii("Home Street 5".padEnd(30)), ByteArray(65))

    @Test fun mp3KeepsOnlyTheFrames() {
        val (format, out) = run(cat(id3v2(), frames, apeFooter, lyrics3v2, id3v1))
        assertEquals(PlainAudio.Format.MP3, format)
        assertArrayEquals(frames, out)
        SECRETS.forEach { assertFalse(it, contains(out, it)) }
    }

    @Test fun mp3WithoutTagsIsUnchanged() {
        assertArrayEquals(frames, run(frames).second)
    }

    @Test fun aTruncatedLastFrameIsDropped() {
        val whole = cat(frame(1), frame(2))
        assertArrayEquals(whole, run(frames.copyOf(frames.size - 100)).second)
        assertArrayEquals(whole, run(cat(whole, frame(3).copyOf(2))).second)     // a header's first bytes
        // A cut frame followed by an ID3v1 tag: the tag is taken off, the cut frame dropped.
        assertArrayEquals(whole, run(cat(whole, frame(3).copyOf(200), id3v1)).second)
    }

    @Test fun aTagHiddenAfterAPartialFrameDoesNotSurvive() {
        val whole = cat(frame(1), frame(2))
        val out = run(cat(whole, frame(3).copyOf(60), ascii("TITLE=SECRET-TITLE Home Street 5 PhoneModel X"))).second
        assertArrayEquals(whole, out)
        SECRETS.forEach { assertFalse(it, contains(out, it)) }
    }

    @Test fun junkAfterTheLastFrameIsRefused() {
        refused(cat(frames, ascii("junk!")))
        refused(cat(frames, ascii("zz")))
        refused(cat(frames, ByteArray(1000) { 'x'.code.toByte() }))
        // A partial frame of another rate is not this stream's.
        refused(cat(frames, bytes(0xFF, 0xFB, 0x94, 0x64), ByteArray(10)))
    }

    @Test fun mp3WithATagOrJunkBetweenFramesIsRefused() {
        refused(cat(frame(1), id3v2(), frame(2)))
        refused(cat(frame(1), ascii("junk"), frame(2)))
        refused(cat(id3v2(), ascii("not a frame at all"), frames))
        // A stream that changes rate half way is not trusted.
        refused(cat(frame(1), bytes(0xFF, 0xFB, 0x94, 0x64), ByteArray(380), frame(2)))
        // A bad ID3v2 size (not syncsafe).
        refused(cat(ascii("ID3"), bytes(3, 0, 0, 0x80, 0, 0, 0), frames))
    }

    // ── FLAC ──

    private fun block(type: Int, last: Boolean, body: ByteArray) =
        cat(bytes((if (last) 0x80 else 0) or type, body.size ushr 16 and 0xFF, body.size ushr 8 and 0xFF, body.size and 0xFF), body)
    private val streamInfo = ByteArray(34) { (it + 1).toByte() }
    private val seekTable = ByteArray(36) { (it + 7).toByte() }
    private val flacFrames = cat(bytes(0xFF, 0xF8, 0x69, 0x08), ByteArray(300) { (it % 250 + 3).toByte() })

    @Test fun flacKeepsStreamInfoAndSeekTableOnly() {
        val input = cat(
            ascii("fLaC"),
            block(0, false, streamInfo),
            block(2, false, cat(ascii("appl"), ascii("PhoneModel X"))),
            block(3, false, seekTable),
            block(4, false, cat(le32(9), ascii("reference"), le32(2), le32(18), ascii("TITLE=SECRET-TITLE"), le32(18), ascii("DATE=2026-11-30xxx"))),
            block(6, false, cat(ByteArray(8), ascii("COVERART"))),
            block(1, true, ByteArray(100)),
            flacFrames,
        )
        val (format, out) = run(input)
        assertEquals(PlainAudio.Format.FLAC, format)
        assertArrayEquals(cat(ascii("fLaC"), block(0, false, streamInfo), block(3, true, seekTable), flacFrames), out)
        SECRETS.forEach { assertFalse(it, contains(out, it)) }
    }

    @Test fun flacWithOnlyStreamInfoGetsTheLastBlockFlag() {
        val input = cat(ascii("fLaC"), block(0, false, streamInfo), block(4, true, ascii("TITLE=SECRET-TITLE")), flacFrames)
        assertArrayEquals(cat(ascii("fLaC"), block(0, true, streamInfo), flacFrames), run(input).second)
        // An ID3v2 tag in front of a FLAC stream goes too.
        assertArrayEquals(cat(ascii("fLaC"), block(0, true, streamInfo), flacFrames), run(cat(id3v2(), input)).second)
    }

    @Test fun doubtfulFlacIsRefused() {
        refused(cat(ascii("fLaC"), block(4, false, ascii("TITLE=x")), block(0, true, streamInfo), flacFrames)) // STREAMINFO not first
        refused(cat(ascii("fLaC"), block(0, true, streamInfo), ascii("garbage"), flacFrames))                // no frame sync
        refused(cat(ascii("fLaC"), block(0, false, streamInfo), bytes(4, 0, 1, 0)))                         // block past the end
        refused(cat(ascii("fLaC"), block(0, true, ByteArray(20)), flacFrames))                              // bad STREAMINFO
    }

    // ── WAV ──

    private fun chunk(id: String, body: ByteArray) = cat(ascii(id), le32(body.size.toLong()), body, if (body.size % 2 == 1) bytes(0) else ByteArray(0))
    private val fmt = cat(bytes(1, 0, 2, 0), le32(44_100), le32(176_400), bytes(4, 0, 16, 0))
    private val pcm = ByteArray(1001) { (it % 256).toByte() }
    private fun riff(vararg chunks: ByteArray): ByteArray {
        val body = cat(ascii("WAVE"), *chunks)
        return cat(ascii("RIFF"), le32(body.size.toLong()), body)
    }

    @Test fun wavKeepsFmtAndDataOnly() {
        val input = riff(
            chunk("bext", cat(ascii("PhoneModel X"), ByteArray(20), ascii("2026-11-30"))),
            chunk("fmt ", fmt),
            chunk("LIST", cat(ascii("INFO"), chunk("INAM", ascii("SECRET-TITLE")), chunk("ICMT", ascii("Home Street 5")))),
            chunk("iXML", ascii("<x>SECRET-TITLE</x>")),
            chunk("data", pcm),
            chunk("id3 ", id3v2()),
        )
        val (format, out) = run(input)
        assertEquals(PlainAudio.Format.WAV, format)
        assertArrayEquals(riff(chunk("fmt ", fmt), chunk("data", pcm)), out)
        SECRETS.forEach { assertFalse(it, contains(out, it)) }
    }

    @Test fun doubtfulWavIsRefused() {
        refused(riff(chunk("data", pcm), chunk("fmt ", fmt)))                                          // data before fmt
        refused(riff(chunk("fmt ", cat(bytes(0x55, 0), fmt.copyOfRange(2, 16))), chunk("data", pcm))) // MP3-in-WAV
        val bad = riff(chunk("fmt ", fmt), chunk("data", pcm))
        refused(bad.copyOf(bad.size - 10))                                                               // RIFF size past the end
        refused(riff(chunk("fmt ", fmt)))                                                                // no data
    }

    // ── sniffing and refusal ──

    @Test fun contentDecidesNotTheName() {
        val clean = MediaSniff.Decision("audio", cleanAudio = true)
        assertEquals(clean, decide("file", id3v2()))
        assertEquals(clean, decide("file", frames))
        assertEquals(clean, decide("file", cat(ascii("fLaC"), block(0, true, streamInfo))))
        assertEquals(clean, decide("file", riff(chunk("fmt ", fmt))))
        assertEquals(clean, decide("audio", frames))
        // A JPEG is still a photo, a PDF still a file.
        assertEquals(MediaSniff.Decision("image"), decide("file", bytes(0xFF, 0xD8, 0xFF, 0xE0)))
        assertEquals(MediaSniff.Decision("file"), decide("file", ascii("%PDF-1.7")))
    }

    @Test fun soundThatCannotBeCleanedIsRefused() {
        val refuse = MediaSniff.Decision("audio", refuseAudio = true)
        assertEquals(refuse, decide("audio", cat(ascii("OggS"), ByteArray(40))))
        assertEquals(refuse, decide("file", cat(ascii("OggS"), ByteArray(40))))       // Ogg named anything
        assertEquals(refuse, decide("file", bytes(0xFF, 0xF1, 0x50, 0x80)))            // raw AAC
        assertEquals(refuse, decide("file", cat(ascii("FORM"), le32(0), ascii("AIFF"))))
        assertEquals(refuse, decide("audio", ascii("unknown sound format")))           // named sound, unknown inside
        // The upload path throws the refusal message for every refused sound.
        val uploads = File("src/main/java/io/skwod/app/Uploads.kt").readText()
        assertTrue(uploads.contains("decision.refuseAudio || !(decision.cleanAudio || decision.remuxAudio)"))
        assertTrue(uploads.contains("PlainAudio.clean(staged, clean)"))
    }

    @Test fun cleanedSoundGetsANeutralName() {
        assertEquals("audio-1764633600.mp3", MediaSniff.neutralName("audio", PlainAudio.Format.MP3.extension, 1_764_633_600_000))
        assertEquals("audio-1764633600.flac", MediaSniff.neutralName("audio", PlainAudio.Format.FLAC.extension, 1_764_633_600_000))
        assertEquals("audio-1764633600.wav", MediaSniff.neutralName("audio", PlainAudio.Format.WAV.extension, 1_764_633_600_000))
        val uploads = File("src/main/java/io/skwod/app/Uploads.kt").readText()
        assertTrue(uploads.contains("MediaSniff.neutralName(\"audio\", format.extension)"))
    }
}
