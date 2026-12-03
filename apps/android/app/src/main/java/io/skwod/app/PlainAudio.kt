package io.skwod.app

import java.io.BufferedOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.io.RandomAccessFile

/**
 * Sound files that are not in a container (MP3, FLAC, WAV) leave with their sound only. Their
 * tags (ID3, APE, Lyrics3, Vorbis comments, cover art, LIST/INFO, bext, iXML…) can carry a name,
 * a place, a device or a date. Each format is rewritten from an allowlist, and anything the
 * parser is not sure about is [Refused]: never sent as it is. Other plain sound formats (Ogg,
 * raw AAC, AIFF…) are refused by [MediaSniff.decide]. Pure (no Android), so it is unit tested.
 */
object PlainAudio {
    enum class Format(val mime: String, val extension: String) {
        MP3("audio/mpeg", "mp3"),
        FLAC("audio/flac", "flac"),
        WAV("audio/wav", "wav"),
    }

    class Refused(why: String) : Exception(why)

    private fun refuse(why: String): Nothing = throw Refused(why)

    /**
     * Writes the cleaned copy of [src] to [dst] and returns its format. On any doubt it throws
     * [Refused] and leaves no [dst] behind.
     */
    fun clean(src: File, dst: File): Format {
        return try {
            RandomAccessFile(src, "r").use { f ->
                BufferedOutputStream(dst.outputStream(), 1 shl 16).use { out -> cleanFrom(f, out) }
            }
        } catch (e: Refused) {
            dst.delete(); throw e
        } catch (e: IOException) {
            dst.delete(); throw Refused("unreadable: ${e.message}")
        } catch (e: RuntimeException) {
            dst.delete(); throw Refused("unparsable: ${e.message}")
        }
    }

    private fun cleanFrom(f: RandomAccessFile, out: OutputStream): Format {
        val len = f.length()
        if (len >= 12 && ascii(f, 0, "RIFF") && ascii(f, 8, "WAVE")) { wav(f, out); return Format.WAV }
        // Tags at the start: ID3v2 (any number of them) and APEv2 with a header.
        var start = 0L
        while (true) {
            start = when {
                ascii(f, start, "ID3") -> start + id3v2Length(f, start)
                ascii(f, start, "APETAGEX") -> start + 32 + u32le(f, start + 12)
                else -> break
            }
            if (start > len) refuse("tag runs past the end")
        }
        // Some writers pad after the tag with zeros; nothing else may sit before the sound.
        var zeros = 0
        while (start < len && byteAt(f, start) == 0) {
            start++
            if (++zeros > 65_536) refuse("too much padding before the sound")
        }
        if (len - start >= 4 && ascii(f, start, "fLaC")) { flac(f, start, out); return Format.FLAC }
        if (frameLength(header(f, start, len)) != null) { mp3(f, start, out); return Format.MP3 }
        refuse("not MP3, FLAC or WAV")
    }

    // ── MP3 ────────────────────────────────────────────────────────────────────────────

    private fun mp3(f: RandomAccessFile, start: Long, out: OutputStream) {
        val end = endWithoutTrailingTags(f, start)
        // Every frame from the first to the end must be a valid MPEG audio frame of the same
        // version, layer and rate: a tag hidden between frames, or junk, is refused. Only whole
        // frames are copied.
        var pos = start
        var frames = 0
        var shape = -1
        while (end - pos >= 4) {
            val h = header(f, pos, end)
            val n = frameLength(h) ?: refuse("not an MPEG audio frame at $pos")
            if (shape == -1) shape = shapeOf(h) else if (shapeOf(h) != shape) refuse("the stream changes shape at $pos")
            // A last frame cut short (common at the end of a file) is dropped whole, with
            // whatever its missing length would have covered.
            if (n > end - pos) break
            pos += n
            frames++
        }
        if (frames == 0) refuse("no whole frame")
        // Fewer than 4 bytes left: dropped only if they are the start of a header of this stream.
        if (end - pos in 1..3) {
            f.seek(pos)
            val rest = ByteArray((end - pos).toInt()).also { f.readFully(it) }
            val like = intArrayOf(0xFF, (0xE0 or (shape shr 2 and 0xF shl 1)), (shape and 0x3) shl 2)
            val mask = intArrayOf(0xFF, 0xFE, 0x0C)
            if (rest.indices.any { (rest[it].toInt() and 0xFF and mask[it]) != like[it] }) refuse("bytes after the last frame")
        }
        copy(f, start, pos, out)
    }

    /** Version, layer and sample rate of a frame header: the same in every frame of a stream. */
    private fun shapeOf(h: Int) = (h ushr 10 and 0x3) or (h ushr 17 and 0xF shl 2)

    /** The 32-bit header at [pos], or -1 if fewer than 4 bytes remain before [end]. */
    private fun header(f: RandomAccessFile, pos: Long, end: Long): Int {
        if (end - pos < 4) return -1
        f.seek(pos)
        return f.readInt()
    }

    private val BITRATES = arrayOf(
        // MPEG-1 layer I, II, III
        intArrayOf(0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448),
        intArrayOf(0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384),
        intArrayOf(0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
        // MPEG-2/2.5 layer I, then II and III
        intArrayOf(0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256),
        intArrayOf(0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
    )
    private val RATES = intArrayOf(44_100, 48_000, 32_000)

    /**
     * The length in bytes of the MPEG audio frame whose header is [h], or null if [h] is not a
     * valid header (no sync, reserved version/layer/rate, free or bad bitrate).
     */
    fun frameLength(h: Int): Int? {
        if (h == -1 || (h ushr 21) and 0x7FF != 0x7FF) return null
        val version = (h ushr 19) and 0x3 // 0 = 2.5, 1 = reserved, 2 = 2, 3 = 1
        val layer = (h ushr 17) and 0x3   // 0 = reserved, 1 = III, 2 = II, 3 = I
        val bitrateIndex = (h ushr 12) and 0xF
        val rateIndex = (h ushr 10) and 0x3
        if (version == 1 || layer == 0 || bitrateIndex == 0 || bitrateIndex == 15 || rateIndex == 3) return null
        val mpeg1 = version == 3
        val table = when {
            mpeg1 -> 3 - layer         // I → 0, II → 1, III → 2
            layer == 3 -> 3
            else -> 4
        }
        val bitrate = BITRATES[table][bitrateIndex] * 1000
        val rate = RATES[rateIndex] shr (when (version) { 3 -> 0; 2 -> 1; else -> 2 })
        val padding = (h ushr 9) and 0x1
        return when {
            layer == 3 -> (12 * bitrate / rate + padding) * 4
            layer == 1 && !mpeg1 -> 72 * bitrate / rate + padding
            else -> 144 * bitrate / rate + padding
        }
    }

    /** The end of the sound once ID3v1, APEv2, Lyrics3 and appended ID3v2 tags are taken off the tail. */
    private fun endWithoutTrailingTags(f: RandomAccessFile, start: Long): Long {
        var end = f.length()
        while (true) {
            val before = end
            if (end - start >= 128 && ascii(f, end - 128, "TAG")) end -= 128
            if (end - start >= 32 && ascii(f, end - 32, "APETAGEX")) {
                val size = u32le(f, end - 32 + 12)
                val flags = u32le(f, end - 32 + 20)
                end -= size + (if (flags and 0x8000_0000L != 0L) 32 else 0)
            }
            if (end - start >= 15 && ascii(f, end - 9, "LYRICS200")) {
                val size = digits(f, end - 15, 6)
                end -= 15 + size
                if (end < start || !ascii(f, end, "LYRICSBEGIN")) refuse("bad Lyrics3 tag")
            } else if (end - start >= 9 && ascii(f, end - 9, "LYRICSEND")) {
                var p = end - 9 - 11
                val limit = maxOf(start, end - 9 - 5100)
                while (p >= limit && !ascii(f, p, "LYRICSBEGIN")) p--
                if (p < limit) refuse("bad Lyrics3 tag")
                end = p
            }
            if (end - start >= 10 && ascii(f, end - 10, "3DI")) {
                end -= 10 + syncsafe(f, end - 10 + 6) + 10
            }
            if (end < start) refuse("tags run past the start")
            if (end == before) return end
        }
    }

    // ── FLAC ───────────────────────────────────────────────────────────────────────────

    private fun flac(f: RandomAccessFile, start: Long, out: OutputStream) {
        val len = f.length()
        var pos = start + 4
        var streamInfo: ByteArray? = null
        var seekTable: ByteArray? = null
        var first = true
        while (true) {
            if (len - pos < 4) refuse("metadata runs past the end")
            f.seek(pos)
            val type = f.readUnsignedByte()
            val size = (f.readUnsignedByte() shl 16) or (f.readUnsignedByte() shl 8) or f.readUnsignedByte()
            val last = type and 0x80 != 0
            val kind = type and 0x7F
            if (pos + 4 + size > len) refuse("metadata block runs past the end")
            when {
                first && kind != 0 -> refuse("STREAMINFO is not first")
                kind == 0 -> {
                    if (!first || size != 34) refuse("bad STREAMINFO")
                    streamInfo = ByteArray(size).also { f.readFully(it) }
                }
                kind == 3 && seekTable == null && size % 18 == 0 -> seekTable = ByteArray(size).also { f.readFully(it) }
                kind == 3 -> refuse("bad SEEKTABLE")
                kind == 127 -> refuse("invalid metadata block")
                else -> Unit // PADDING, APPLICATION, VORBIS_COMMENT, CUESHEET, PICTURE…: dropped
            }
            first = false
            pos += 4 + size
            if (last) break
        }
        val end = endWithoutTrailingTags(f, pos)
        if (end - pos < 2) refuse("no audio frames")
        f.seek(pos)
        val sync = f.readUnsignedShort()
        if (sync != 0xFFF8 && sync != 0xFFF9) refuse("no frame sync after the metadata")
        out.write("fLaC".toByteArray(Charsets.ISO_8859_1))
        val blocks = listOfNotNull(0 to streamInfo!!, seekTable?.let { 3 to it })
        blocks.forEachIndexed { i, (kind, body) ->
            out.write((if (i == blocks.lastIndex) 0x80 else 0) or kind)
            out.write(body.size ushr 16 and 0xFF); out.write(body.size ushr 8 and 0xFF); out.write(body.size and 0xFF)
            out.write(body)
        }
        copy(f, pos, end, out)
    }

    // ── WAV ────────────────────────────────────────────────────────────────────────────

    private fun wav(f: RandomAccessFile, out: OutputStream) {
        val len = f.length()
        val riffEnd = 8 + u32le(f, 4)
        if (riffEnd > len || riffEnd < 12) refuse("the RIFF size doesn't match the file")
        var pos = 12L
        var fmt: ByteArray? = null
        var dataAt = -1L
        var dataSize = 0L
        while (pos < riffEnd) {
            if (riffEnd - pos < 8) refuse("chunk header runs past the end")
            val id = String(ByteArray(4).also { f.seek(pos); f.readFully(it) }, Charsets.ISO_8859_1)
            val size = u32le(f, pos + 4)
            if (pos + 8 + size > riffEnd) refuse("chunk '$id' runs past the end")
            when (id) {
                "fmt " -> {
                    if (fmt != null || dataAt >= 0 || size < 16 || size > 64) refuse("bad fmt chunk")
                    fmt = ByteArray(size.toInt()).also { f.seek(pos + 8); f.readFully(it) }
                    val tag = (fmt!![0].toInt() and 0xFF) or ((fmt!![1].toInt() and 0xFF) shl 8)
                    // PCM, IEEE float, extensible: no other chunk (fact…) is needed to play them.
                    if (tag != 1 && tag != 3 && tag != 0xFFFE) refuse("unsupported WAV format $tag")
                }
                "data" -> {
                    if (fmt == null || dataAt >= 0) refuse("bad data chunk")
                    dataAt = pos + 8; dataSize = size
                }
                else -> Unit // LIST/INFO, bext, iXML, id3, cue, smpl…: dropped
            }
            pos += 8 + size + (size and 1)
        }
        if (fmt == null || dataAt < 0) refuse("no fmt or data chunk")
        val fmtBytes = fmt!!
        val fmtPad = fmtBytes.size and 1
        val dataPad = (dataSize and 1).toInt()
        val riffSize = 4L + 8 + fmtBytes.size + fmtPad + 8 + dataSize + dataPad
        if (riffSize > 0xFFFF_FFFFL) refuse("too large")
        out.write("RIFF".toByteArray(Charsets.ISO_8859_1)); writeU32le(out, riffSize)
        out.write("WAVE".toByteArray(Charsets.ISO_8859_1))
        out.write("fmt ".toByteArray(Charsets.ISO_8859_1)); writeU32le(out, fmtBytes.size.toLong())
        out.write(fmtBytes); if (fmtPad == 1) out.write(0)
        out.write("data".toByteArray(Charsets.ISO_8859_1)); writeU32le(out, dataSize)
        copy(f, dataAt, dataAt + dataSize, out); if (dataPad == 1) out.write(0)
    }

    // ── bytes ──────────────────────────────────────────────────────────────────────────

    /** The total length of the ID3v2 tag at [pos] (header, body and footer). */
    private fun id3v2Length(f: RandomAccessFile, pos: Long): Long {
        if (f.length() - pos < 10) refuse("short ID3v2 header")
        f.seek(pos + 3)
        val major = f.readUnsignedByte()
        f.readUnsignedByte()
        val flags = f.readUnsignedByte()
        if (major !in 2..4) refuse("unknown ID3v2 version $major")
        return 10 + syncsafe(f, pos + 6) + (if (major == 4 && flags and 0x10 != 0) 10 else 0)
    }

    private fun syncsafe(f: RandomAccessFile, pos: Long): Long {
        f.seek(pos)
        var v = 0L
        repeat(4) {
            val b = f.readUnsignedByte()
            if (b and 0x80 != 0) refuse("bad ID3v2 size")
            v = (v shl 7) or b.toLong()
        }
        return v
    }

    private fun u32le(f: RandomAccessFile, pos: Long): Long {
        f.seek(pos)
        var v = 0L
        for (i in 0 until 4) v = v or (f.readUnsignedByte().toLong() shl (8 * i))
        return v
    }

    private fun writeU32le(out: OutputStream, v: Long) { for (i in 0 until 4) out.write(((v ushr (8 * i)) and 0xFF).toInt()) }

    private fun digits(f: RandomAccessFile, pos: Long, n: Int): Long {
        f.seek(pos)
        var v = 0L
        repeat(n) {
            val c = f.readUnsignedByte()
            if (c !in '0'.code..'9'.code) refuse("bad Lyrics3 size")
            v = v * 10 + (c - '0'.code)
        }
        return v
    }

    private fun byteAt(f: RandomAccessFile, pos: Long): Int { f.seek(pos); return f.readUnsignedByte() }

    private fun ascii(f: RandomAccessFile, pos: Long, s: String): Boolean {
        if (pos < 0 || f.length() - pos < s.length) return false
        f.seek(pos)
        return s.all { f.readUnsignedByte() == it.code }
    }

    private fun copy(f: RandomAccessFile, from: Long, to: Long, out: OutputStream) {
        val buf = ByteArray(1 shl 16)
        f.seek(from)
        var left = to - from
        while (left > 0) {
            val n = f.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (n < 0) throw IOException("short read")
            out.write(buf, 0, n)
            left -= n
        }
    }
}
