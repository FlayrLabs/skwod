package io.skwod.app

/** Build 54: taking a photo for chat, posts and stories (pure, so the unit tests reach it). */
object CameraRule {
    enum class Step { CAPTURE, ASK }

    /** A captured photo larger than this is not read (a full-size phone photo is a few MB). */
    const val MAX_CAPTURE_BYTES = 40L * 1024 * 1024

    /** The app declares CAMERA, so the system camera opens only once that is granted. */
    fun decide(granted: Boolean): Step = if (granted) Step.CAPTURE else Step.ASK
}

/**
 * Build 54: an animated picture is sent without being re-encoded (that would freeze it), so
 * what it may carry besides its frames is an ALLOWLIST:
 *  - GIF: image descriptors (with their colour tables and data), graphic control (0xF9) and
 *    plain text (0x01) extensions, the NETSCAPE2.0 / ANIMEXTS1.0 looping extensions, and the
 *    trailer — nothing after it. Anything else (a comment, any other application block such as
 *    XMP) refuses the picture.
 *  - WebP: the VP8X, ANIM, ANMF, VP8, VP8L and ALPH chunks are kept (inside an ANMF frame,
 *    only ALPH, VP8 and VP8L sub-chunks); every other chunk (EXIF,
 *    XMP, an ICC profile — whose description is free text — or anything unknown) is dropped and
 *    the file rewritten, with VP8X's flags for them cleared.
 */
object AnimatedImageRules {
    private fun startsWith(d: ByteArray, at: Int, s: String) =
        at >= 0 && at + s.length <= d.size && s.indices.all { d[at + it] == s[it].code.toByte() }

    private val WEBP_KEEP = setOf("VP8X", "ANIM", "VP8 ", "VP8L", "ALPH")   // ANMF: [cleanFrame]

    /** The picture as it may be sent, or null to refuse it. Not a GIF or WebP: unchanged. */
    fun clean(d: ByteArray): ByteArray? = when {
        startsWith(d, 0, "RIFF") && startsWith(d, 8, "WEBP") -> cleanWebp(d)
        startsWith(d, 0, "GIF87a") || startsWith(d, 0, "GIF89a") -> if (gifAllowed(d)) d else null
        else -> d
    }

    /** Would [clean] change or refuse it? */
    fun carriesMetadata(d: ByteArray): Boolean = clean(d)?.contentEquals(d) != true

    private fun le32(d: ByteArray, i: Int): Long = (d[i].toLong() and 0xFF) or ((d[i + 1].toLong() and 0xFF) shl 8) or
        ((d[i + 2].toLong() and 0xFF) shl 16) or ((d[i + 3].toLong() and 0xFF) shl 24)

    private fun cleanWebp(d: ByteArray): ByteArray? {
        if (d.size < 12) return null
        val riffEnd = 8 + le32(d, 4)
        if (riffEnd > d.size || riffEnd < 12) return null
        val out = java.io.ByteArrayOutputStream(d.size)
        var at = 12
        var sawImage = false
        while (at < riffEnd) {
            if (at + 8 > riffEnd) return null
            val id = String(d, at, 4, Charsets.ISO_8859_1)
            val n = le32(d, at + 4)
            val padded = n + (n and 1)
            if (at + 8 + padded > riffEnd) return null
            if (id == "ANMF") {
                // A frame: its 16-byte header, then sub-chunks — themselves an allowlist.
                val frame = cleanFrame(d, at + 8, (at + 8 + n).toInt()) ?: return null
                out.write("ANMF".toByteArray(Charsets.ISO_8859_1))
                out.write(le32bytes(frame.size)); out.write(frame)
                if (frame.size % 2 == 1) out.write(0)
                sawImage = true
            } else if (id in WEBP_KEEP) {
                val start = out.size()
                out.write(d, at, (8 + padded).toInt())
                if (id == "VP8X") {
                    // Clear the ICC (0x20), EXIF (0x08) and XMP (0x04) flags: those chunks are gone.
                    val bytes = out.toByteArray()
                    bytes[start + 8] = (bytes[start + 8].toInt() and 0x20.inv() and 0x08.inv() and 0x04.inv()).toByte()
                    out.reset(); out.write(bytes)
                }
                if (id != "VP8X" && id != "ANIM") sawImage = true
            }
            at += (8 + padded).toInt()
        }
        if (!sawImage) return null
        val body = out.toByteArray()
        val size = 4 + body.size
        return "RIFF".toByteArray() + byteArrayOf(size.toByte(), (size shr 8).toByte(), (size shr 16).toByte(), (size shr 24).toByte()) +
            "WEBP".toByteArray() + body
    }

    private val FRAME_KEEP = setOf("ALPH", "VP8 ", "VP8L")

    private fun le32bytes(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte(), (v shr 16).toByte(), (v shr 24).toByte())

    /** An ANMF payload ([from], [to]) with only its header and ALPH/VP8/VP8L sub-chunks; null if broken or empty. */
    private fun cleanFrame(d: ByteArray, from: Int, to: Int): ByteArray? {
        if (to - from < 16) return null
        val out = java.io.ByteArrayOutputStream(to - from)
        out.write(d, from, 16)
        var at = from + 16
        var image = false
        while (at < to) {
            if (at + 8 > to) return null
            val id = String(d, at, 4, Charsets.ISO_8859_1)
            val n = le32(d, at + 4)
            val padded = n + (n and 1)
            if (at + 8 + padded > to) return null
            if (id in FRAME_KEEP) { out.write(d, at, (8 + padded).toInt()); if (id != "ALPH") image = true }
            at += (8 + padded).toInt()
        }
        return if (image) out.toByteArray() else null
    }

    /** Walks the GIF's blocks (image data is skipped, never scanned). */
    private fun gifAllowed(d: ByteArray): Boolean {
        fun u(i: Int) = d[i].toInt() and 0xFF
        if (d.size < 13) return false
        var at = 13
        if (u(10) and 0x80 != 0) at += 3 * (1 shl ((u(10) and 0x07) + 1))
        fun skipSubBlocks(from: Int): Int {
            var i = from
            while (true) { if (i >= d.size) return -1; val n = u(i); i += 1 + n; if (n == 0) return i }
        }
        while (at < d.size) {
            when (u(at)) {
                0x3B -> return at == d.size - 1                 // the trailer, and nothing after it
                0x21 -> {
                    if (at + 2 > d.size) return false
                    when (u(at + 1)) {
                        0xF9, 0x01 -> {}
                        0xFF -> if (!(at + 14 <= d.size && u(at + 2) == 11 &&
                                (startsWith(d, at + 3, "NETSCAPE2.0") || startsWith(d, at + 3, "ANIMEXTS1.0")))) return false
                        else -> return false                    // a comment, or anything unknown
                    }
                    at = skipSubBlocks(at + 2).also { if (it < 0) return false }
                }
                0x2C -> {
                    if (at + 10 > d.size) return false
                    var i = at + 10
                    if (u(at + 9) and 0x80 != 0) i += 3 * (1 shl ((u(at + 9) and 0x07) + 1))
                    at = skipSubBlocks(i + 1).also { if (it < 0) return false }
                }
                else -> return false
            }
        }
        return false                                            // no trailer
    }
}
