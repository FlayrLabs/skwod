package io.skwod.app

import java.io.File
import java.io.RandomAccessFile

/**
 * Build 54: what a video picked from the library may carry when it leaves. Pure (no Android),
 * so the unit tests run it on real files.
 *
 * The remux ([VideoScrub]) copies only the main video and audio tracks into a new MP4. What it
 * copies is then cleaned here:
 *  - **NAL units are allowlisted** ([cleanNals]) in every video sample and in the codec
 *    configuration: H.264 keeps only slices (1–5), SPS (7), PPS (8), access unit delimiters (9)
 *    and end of sequence/stream (10, 11); HEVC keeps only slices (0–31), VPS/SPS/PPS (32–34),
 *    access unit delimiters (35) and end of sequence/bitstream (36, 37). Everything else — SEI
 *    (H.264 6, HEVC 39/40, where encoders put user data), filler, extensions, Dolby Vision RPU
 *    and enhancement layers (HEVC 62/63), unspecified types — is dropped;
 *  - the sound is kept only if it is AAC ([supportedAudio]); any other codec refuses the video.
 *    Residue: AAC frames are copied as they are, and an AAC raw data block may hold data stream
 *    (DSE) and fill (FIL) elements. Removing them needs a full decode of each frame's spectral
 *    data (the elements are not length-prefixed), so they are not stripped here; encoders on
 *    phones write none or only zero fill;
 *  - any `udta`, `meta` or `uuid` box left in the new file (the platform muxer may write its
 *    own, e.g. the OS version) is turned into a `free` box of the same size with its bytes
 *    zeroed, so no offset moves ([neutralize]);
 *  - the result is read back ([leftover]) and refused if anything is left or anything about it
 *    cannot be read.
 */
object VideoScrubRules {
    /** Codecs whose samples can be cleaned here; any other video is refused. */
    fun supported(mime: String?): Boolean = mime == "video/avc" || mime == "video/hevc"

    /** May a NAL unit with this header byte be sent? (The allowlist above.) */
    fun allowedNal(nalHeaderByte: Int, hevc: Boolean): Boolean =
        if (hevc) ((nalHeaderByte ushr 1) and 0x3F) in 0..37
        else (nalHeaderByte and 0x1F).let { it in 1..5 || it in 7..11 }

    /** Sound codecs that may be sent: AAC only. */
    fun supportedAudio(mime: String?): Boolean = mime == "audio/mp4a-latm"

    /** Start offsets (of the start code) of the NAL units in an Annex-B buffer, or null if it is not one. */
    private fun annexBStarts(b: ByteArray, len: Int): List<Pair<Int, Int>>? {
        // (start-code offset, payload offset)
        val out = ArrayList<Pair<Int, Int>>()
        var i = 0
        while (i + 3 <= len) {
            if (b[i].toInt() == 0 && b[i + 1].toInt() == 0) {
                if (b[i + 2].toInt() == 1) { out.add(i to i + 3); i += 3; continue }
                if (i + 4 <= len && b[i + 2].toInt() == 0 && b[i + 3].toInt() == 1) { out.add(i to i + 4); i += 4; continue }
            }
            i++
        }
        return if (out.isEmpty() || out[0].first != 0) null else out
    }

    /**
     * [data] (first [len] bytes) with only its allowed NAL units ([allowedNal]). Works on Annex-B (start codes) and on
     * 4-byte length-prefixed units. Throws [IllegalArgumentException] for a buffer that is
     * neither — the caller refuses the video then.
     */
    fun cleanNals(data: ByteArray, len: Int = data.size, hevc: Boolean): ByteArray {
        val annexB = annexBStarts(data, len)
        val out = java.io.ByteArrayOutputStream(len)
        if (annexB != null) {
            for ((k, unit) in annexB.withIndex()) {
                val end = if (k + 1 < annexB.size) annexB[k + 1].first else len
                if (unit.second >= end) continue
                if (allowedNal(data[unit.second].toInt() and 0xFF, hevc)) out.write(data, unit.first, end - unit.first)
            }
            return out.toByteArray()
        }
        var i = 0
        while (i < len) {
            require(i + 4 <= len) { "truncated length" }
            val n = ((data[i].toInt() and 0xFF) shl 24) or ((data[i + 1].toInt() and 0xFF) shl 16) or
                ((data[i + 2].toInt() and 0xFF) shl 8) or (data[i + 3].toInt() and 0xFF)
            require(n > 0 && i + 4 + n <= len) { "bad NAL length" }
            if (allowedNal(data[i + 4].toInt() and 0xFF, hevc)) out.write(data, i, 4 + n)
            i += 4 + n
        }
        return out.toByteArray()
    }

    /** Does [data] hold a unit that isn't allowed? */
    fun hasDisallowed(data: ByteArray, hevc: Boolean): Boolean = cleanNals(data, data.size, hevc).size != data.size

    private val CONTAINERS = setOf("moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "mvex")
    private val METADATA = setOf("udta", "meta", "uuid", "ilst", "keys", "XMP_")
    private val TOP_LEVEL_OK = setOf("ftyp", "moov", "mdat", "free", "skip", "wide")

    private class Box(val type: String, val start: Long, val header: Int, val size: Long)

    private fun boxes(f: RandomAccessFile, from: Long, to: Long): List<Box> {
        val out = ArrayList<Box>()
        var at = from
        while (at < to) {
            require(to - at >= 8) { "truncated box" }
            f.seek(at)
            var size = f.readInt().toLong() and 0xFFFFFFFFL
            val typeBytes = ByteArray(4); f.readFully(typeBytes)
            val type = String(typeBytes, Charsets.ISO_8859_1)
            var header = 8
            if (size == 1L) { size = f.readLong(); header = 16 }
            if (size == 0L) size = to - at
            require(size >= header && at + size <= to) { "bad box size" }
            out.add(Box(type, at, header, size))
            at += size
        }
        return out
    }

    /**
     * Turn every metadata box (`udta`, `meta`, `uuid`) at the top level, in `moov` and in each
     * track into a zeroed `free` box of the same size. Returns how many it changed.
     */
    fun neutralize(file: File): Int {
        var changed = 0
        RandomAccessFile(file, "rw").use { f ->
            fun walk(from: Long, to: Long, depth: Int) {
                for (b in boxes(f, from, to)) {
                    when {
                        b.type in METADATA -> {
                            f.seek(b.start + 4); f.write("free".toByteArray(Charsets.ISO_8859_1))
                            f.seek(b.start + b.header)
                            var left = b.size - b.header
                            val zeros = ByteArray(64 * 1024)
                            while (left > 0) { val n = minOf(left, zeros.size.toLong()).toInt(); f.write(zeros, 0, n); left -= n }
                            changed++
                        }
                        b.type in CONTAINERS && depth < 8 -> walk(b.start + b.header, b.start + b.size, depth + 1)
                    }
                }
            }
            walk(0, f.length(), 0)
        }
        return changed
    }

    /**
     * Each track's handler type and first sample entry format (`vide`/`avc1`, `soun`/`mp4a`…),
     * read from the boxes directly. Throws when the file cannot be read as ISO-BMFF.
     */
    fun trackTypes(file: File): List<Pair<String?, String?>> {
        val out = ArrayList<Pair<String?, String?>>()
        RandomAccessFile(file, "r").use { f ->
            fun child(b: Box, type: String) = boxes(f, b.start + b.header, b.start + b.size).firstOrNull { it.type == type }
            val moov = boxes(f, 0, f.length()).firstOrNull { it.type == "moov" } ?: throw IllegalArgumentException("no moov")
            for (trak in boxes(f, moov.start + moov.header, moov.start + moov.size).filter { it.type == "trak" }) {
                val mdia = child(trak, "mdia")
                val handler = mdia?.let { child(it, "hdlr") }?.let { h ->
                    require(h.size >= h.header + 12) { "short hdlr" }
                    f.seek(h.start + h.header + 8); val t = ByteArray(4); f.readFully(t); String(t, Charsets.ISO_8859_1)
                }
                val stsd = mdia?.let { child(it, "minf") }?.let { child(it, "stbl") }?.let { child(it, "stsd") }
                val entry = stsd?.let { d ->
                    require(d.size >= d.header + 16) { "short stsd" }
                    f.seek(d.start + d.header + 8 + 4); val t = ByteArray(4); f.readFully(t); String(t, Charsets.ISO_8859_1)
                }
                out.add(handler to entry)
            }
        }
        return out
    }

    /** Sound only, proven from the boxes: at least one track, every one `soun` with an AAC (`mp4a`) entry. False on any doubt. */
    fun isoAudioOnly(file: File): Boolean = try {
        val t = trackTypes(file)
        t.isNotEmpty() && t.all { it.first == "soun" && it.second == "mp4a" }
    } catch (_: Exception) { false }

    /**
     * What in the file is not plain picture and sound: metadata boxes anywhere in the box tree,
     * unexpected top-level boxes, tracks that are neither video nor sound, more than one of
     * either. Empty for a clean file. Throws when the file cannot be read as MP4 — refuse then.
     */
    fun leftover(file: File, audioOnly: Boolean = false): List<String> {
        val found = ArrayList<String>()
        RandomAccessFile(file, "r").use { f ->
            var video = 0; var audio = 0
            fun handler(trak: Box): String? {
                for (m in boxes(f, trak.start + trak.header, trak.start + trak.size).filter { it.type == "mdia" }) {
                    for (h in boxes(f, m.start + m.header, m.start + m.size).filter { it.type == "hdlr" }) {
                        f.seek(h.start + h.header + 8)   // version/flags, pre_defined
                        val t = ByteArray(4); f.readFully(t)
                        return String(t, Charsets.ISO_8859_1)
                    }
                }
                return null
            }
            fun walk(from: Long, to: Long, path: String, depth: Int) {
                for (b in boxes(f, from, to)) {
                    val here = if (path.isEmpty()) b.type else "$path/${b.type}"
                    if (depth == 0 && b.type !in TOP_LEVEL_OK) found.add(here)
                    if (b.type in METADATA) found.add(here)
                    if (b.type == "trak") when (val h = handler(b)) {
                        "vide" -> video++
                        "soun" -> audio++
                        else -> found.add("$here:${h ?: "unknown"}")
                    }
                    if (b.type in CONTAINERS && depth < 8) walk(b.start + b.header, b.start + b.size, here, depth + 1)
                }
            }
            walk(0, f.length(), "", 0)
            if (audioOnly) {
                if (video != 0) found.add("video-tracks:$video")
                if (audio != 1) found.add("audio-tracks:$audio")
            } else {
                if (video != 1) found.add("video-tracks:$video")
                if (audio > 1) found.add("audio-tracks:$audio")
            }
        }
        return found.distinct()
    }
}
