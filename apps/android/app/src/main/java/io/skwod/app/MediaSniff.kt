package io.skwod.app

/**
 * Build 54 review: what a picked file really is, from its first bytes — not only from the type
 * the picker or its name claims. A video renamed `.bin`, or offered as `application/octet-stream`
 * by a file manager, is still a video and still leaves only as picture and sound ([VideoScrub]);
 * a photo offered as a plain file is still stripped. Pure (no Android), so it is unit tested.
 */
object MediaSniff {
    enum class Sniff {
        /** A picture format: sent as pixels only. */
        IMAGE,
        /** A container that only ever holds video here (FLV, MPEG program stream, AVI, MXF). */
        VIDEO,
        /**
         * A container that may hold video or only sound (any ISO-BMFF / QuickTime file whatever
         * its brand says, Matroska/WebM, ASF, MPEG-TS): look inside ([Tracks]).
         */
        CONTAINER,
        /** Sound not in a container that [PlainAudio] rewrites without its tags: MP3, FLAC, WAV. */
        PLAIN_AUDIO,
        /** Sound (or Ogg) in a format nothing here can clean (Ogg, AIFF, CAF, AC-3…): refused, never sent as it is. */
        UNHANDLED_AUDIO,
        /** None of these. */
        OTHER,
    }

    /** Bytes [decide] needs from the start of the file. */
    const val HEAD_BYTES = 512

    /** HEIF/AVIF still pictures and picture sequences, and camera raw in an ISO box: pictures, not videos. */
    private val IMAGE_BRANDS = setOf("heic", "heix", "heim", "heis", "hevc", "hevx", "hevm", "hevs", "mif1", "msf1", "avif", "avis", "crx ")
    /** First box of a QuickTime file written without `ftyp`. */
    private val QUICKTIME_FIRST = setOf("moov", "mdat", "wide", "free", "skip", "pnot")

    private fun at(b: ByteArray, i: Int, vararg v: Int) = b.size >= i + v.size && v.indices.all { (b[i + it].toInt() and 0xFF) == v[it] }
    private fun ascii(b: ByteArray, i: Int, s: String) = b.size >= i + s.length && s.indices.all { b[i + it].toInt() == s[it].code }

    /**
     * An AC-3 or E-AC-3 frame: the sync word 0B 77 and a bitstream id of at most 16 (AC-3 is
     * ≤ 10, E-AC-3 11–16), so two bytes alone don't make a file sound. Pure.
     */
    private fun ac3(head: ByteArray): Boolean =
        at(head, 0, 0x0B, 0x77) && head.size > 5 && ((head[5].toInt() and 0xFF) ushr 3) <= 16

    fun sniff(head: ByteArray): Sniff = when {
        at(head, 0, 0xFF, 0xD8, 0xFF) -> Sniff.IMAGE                                       // JPEG
        at(head, 0, 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) -> Sniff.IMAGE         // PNG
        ascii(head, 0, "GIF87a") || ascii(head, 0, "GIF89a") -> Sniff.IMAGE
        ascii(head, 0, "RIFF") && ascii(head, 8, "WEBP") -> Sniff.IMAGE
        ascii(head, 0, "II*\u0000") || ascii(head, 0, "MM\u0000*") -> Sniff.IMAGE           // TIFF (and DNG)
        ascii(head, 0, "RIFF") && ascii(head, 8, "AVI ") -> Sniff.VIDEO
        // MXF (SMPTE partition-pack key 06 0E 2B 34 02 05 01 01 0D 01 02): a broadcast container
        // that carries video and production metadata. As a video it is re-written by the scrub,
        // which cannot read it — so it is refused, never sent as it is (0.54 review L7).
        at(head, 0, 0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01, 0x0D, 0x01, 0x02) -> Sniff.VIDEO
        ascii(head, 0, "FLV") && head.size > 3 && head[3].toInt() == 1 -> Sniff.VIDEO
        at(head, 0, 0x00, 0x00, 0x01, 0xBA) || at(head, 0, 0x00, 0x00, 0x01, 0xB3) -> Sniff.VIDEO   // MPEG-PS / ES
        at(head, 0, 0x1A, 0x45, 0xDF, 0xA3) -> Sniff.CONTAINER                              // Matroska / WebM
        at(head, 0, 0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11) -> Sniff.CONTAINER      // ASF (WMV / WMA)
        head.size > 188 && head[0].toInt() == 0x47 && head[188].toInt() == 0x47 -> Sniff.CONTAINER   // MPEG-TS
        ascii(head, 4, "ftyp") && head.size >= 12 -> {
            val brand = String(head, 8, 4, Charsets.ISO_8859_1)
            // A picture brand goes to the picture path, which re-encodes pixels or refuses. Every
            // other brand — an audio one ("M4A ") included, which anyone can write on a video —
            // is a container whose tracks are looked at.
            if (brand in IMAGE_BRANDS) Sniff.IMAGE else Sniff.CONTAINER
        }
        head.size >= 8 && String(head, 4, 4, Charsets.ISO_8859_1) in QUICKTIME_FIRST -> Sniff.CONTAINER
        ascii(head, 0, "RIFF") && ascii(head, 8, "WAVE") -> Sniff.PLAIN_AUDIO
        ascii(head, 0, "ID3") || ascii(head, 0, "fLaC") -> Sniff.PLAIN_AUDIO
        head.size >= 4 && PlainAudio.frameLength(
            ((head[0].toInt() and 0xFF) shl 24) or ((head[1].toInt() and 0xFF) shl 16) or
                ((head[2].toInt() and 0xFF) shl 8) or (head[3].toInt() and 0xFF)) != null -> Sniff.PLAIN_AUDIO   // MPEG audio frame
        at(head, 0, 0xFF) && head.size > 1 && (head[1].toInt() and 0xF6) == 0xF0 -> Sniff.UNHANDLED_AUDIO       // raw AAC (ADTS)
        ascii(head, 0, "caff") || ac3(head) ||                                              // Core Audio (CAF), AC-3 / E-AC-3 (L7)
            ascii(head, 0, "OggS") || ascii(head, 0, "RF64") || ascii(head, 0, "#!AMR") || ascii(head, 0, "MThd") ||
            ascii(head, 0, "wvpk") || ascii(head, 0, "MAC ") || ascii(head, 0, ".snd") ||
            (ascii(head, 0, "FORM") && (ascii(head, 8, "AIFF") || ascii(head, 8, "AIFC"))) -> Sniff.UNHANDLED_AUDIO
        else -> Sniff.OTHER
    }

    /** What a container was found to hold. */
    enum class Tracks {
        /** A video track, or a track that isn't sound. */
        VIDEO,
        /** Sound only — proven, see [tracksFrom]. */
        AUDIO_ONLY,
        /** Nothing readable, no tracks, or a parse error: counted as a video (fail closed). */
        UNKNOWN,
    }

    /**
     * The verdict on a container from what the platform's extractor lists ([mimes]; null when it
     * can't read the file) and, for an ISO-BMFF file, a direct look at its boxes
     * ([isoAudioOnly]: every track a `soun` handler with an AAC sample entry; false on any
     * parse error). Sound only when BOTH say so.
     */
    fun tracksFrom(mimes: List<String>?, iso: Boolean, isoAudioOnly: () -> Boolean): Tracks = when {
        mimes == null || mimes.isEmpty() -> Tracks.UNKNOWN
        mimes.any { !it.startsWith("audio/") } -> Tracks.VIDEO
        iso && !isoAudioOnly() -> Tracks.VIDEO
        else -> Tracks.AUDIO_ONLY
    }

    /**
     * How a picked file is sent: as [kind], and (sound from a container) re-written first
     * ([remuxAudio]), (MP3, FLAC, WAV) rewritten without its tags ([cleanAudio]), or (sound in any
     * other format) refused ([refuseAudio]).
     */
    data class Decision(val kind: String, val remuxAudio: Boolean = false, val cleanAudio: Boolean = false, val refuseAudio: Boolean = false)

    /**
     * The kind a picked file is sent as. [claimedKind] is what its MIME type says
     * ([AttachmentService.kind]). A container is a video unless its tracks prove it is sound only
     * ([Tracks.AUDIO_ONLY]) — and even then it is re-written with that sound alone
     * ([Decision.remuxAudio]), since its boxes may carry a place or a device.
     */
    fun decide(claimedKind: String, sniff: Sniff, tracks: () -> Tracks): Decision = when {
        claimedKind == "video" -> Decision("video")
        sniff == Sniff.VIDEO -> Decision("video")
        sniff == Sniff.IMAGE -> Decision("image")
        sniff == Sniff.CONTAINER -> if (tracks() == Tracks.AUDIO_ONLY) Decision("audio", remuxAudio = true) else Decision("video")
        sniff == Sniff.PLAIN_AUDIO -> Decision("audio", cleanAudio = true)
        sniff == Sniff.UNHANDLED_AUDIO -> Decision("audio", refuseAudio = true)
        // Named as sound but none of the formats above: it can't be cleaned, so it isn't sent.
        claimedKind == "audio" -> Decision("audio", refuseAudio = true)
        else -> Decision(claimedKind)
    }

    /** Is this the start of an ISO-BMFF / QuickTime file? */
    fun isIso(head: ByteArray): Boolean =
        head.size >= 8 && (ascii(head, 4, "ftyp") || String(head, 4, 4, Charsets.ISO_8859_1) in QUICKTIME_FIRST)

    /**
     * A name for what was cleaned, from the send time only: `photo-<seconds>.<ext>`,
     * `video-<seconds>.<ext>`, `audio-<seconds>.<ext>` (as the Apple app names them). A picked
     * name (`IMG_20261130_…`, a recorder's date) is never kept for a cleaned file.
     */
    fun neutralName(kind: String, extension: String, nowMillis: Long = System.currentTimeMillis()): String =
        "${when (kind) { "video" -> "video"; "audio" -> "audio"; else -> "photo" }}-${nowMillis / 1000}.$extension"
}
