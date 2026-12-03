package io.skwod.app

import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import android.media.MediaMuxer
import java.io.File
import java.nio.ByteBuffer

/**
 * Build 54: every video sent (any path, [Uploads.prepare]) is re-written before it is encrypted, so it leaves
 * with its pictures and sound only (see [VideoScrubRules] for what is cleaned and checked).
 *
 * Only the first video track (H.264 or HEVC — anything else is refused) and the first audio
 * track are copied, sample by sample, into a new MP4 written by the platform muxer with no
 * location; timed metadata, text and every other track are dropped. Video samples and the codec
 * configuration keep only allowlisted NAL units on the way; sound must be AAC. The container's metadata boxes are then
 * neutralized and the file read back; anything left, or any error, refuses the video.
 */
object VideoScrub {
    class Refused(message: String) : Exception(message)

    /** Re-write [source] into [out]; throws [Refused] (and leaves no [out]) when it can't be made clean. */
    fun scrub(source: File, out: File) {
        try {
            remux(source, out)
            VideoScrubRules.neutralize(out)
            val left = VideoScrubRules.leftover(out)
            if (left.isNotEmpty()) throw Refused("left: $left")
        } catch (e: Exception) {
            out.delete()
            throw if (e is Refused) e else Refused(e.javaClass.simpleName)
        }
    }

    /**
     * What a container holds ([MediaSniff.tracksFrom]): the extractor's track list and, for an
     * ISO-BMFF file, its boxes read directly. Anything unreadable is [MediaSniff.Tracks.UNKNOWN].
     */
    fun tracks(file: File, iso: Boolean): MediaSniff.Tracks {
        val ex = MediaExtractor()
        val mimes = try {
            ex.setDataSource(file.absolutePath)
            (0 until ex.trackCount).map { ex.getTrackFormat(it).getString(MediaFormat.KEY_MIME) ?: "" }
        } catch (_: Exception) { null } finally { ex.release() }
        return MediaSniff.tracksFrom(mimes, iso) { VideoScrubRules.isoAudioOnly(file) }
    }

    /**
     * Sound from a container: only its (AAC) sound track, copied into a new MP4 with no
     * metadata, checked like a video ([VideoScrubRules.leftover] for sound only). Throws
     * [Refused] (and leaves no [out]) otherwise — the file is then not sent.
     */
    fun scrubAudio(source: File, out: File) {
        try {
            val ex = MediaExtractor()
            var muxer: MediaMuxer? = null
            try {
                ex.setDataSource(source.absolutePath)
                val mimes = (0 until ex.trackCount).map { ex.getTrackFormat(it).getString(MediaFormat.KEY_MIME) }
                val audioIn = mimes.indexOfFirst { it?.startsWith("audio/") == true }
                if (audioIn < 0 || mimes.any { it?.startsWith("audio/") != true }) throw Refused("not sound only")
                val format = ex.getTrackFormat(audioIn)
                if (!VideoScrubRules.supportedAudio(format.getString(MediaFormat.KEY_MIME))) throw Refused("audio codec")
                val m = MediaMuxer(out.absolutePath, MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4).also { muxer = it }
                ex.selectTrack(audioIn)
                val track = m.addTrack(format)
                val buffer = ByteBuffer.allocate(1024 * 1024)
                val info = MediaCodec.BufferInfo()
                m.start()
                while (true) {
                    buffer.clear()
                    val size = ex.readSampleData(buffer, 0)
                    if (size < 0) break
                    info.set(0, size, ex.sampleTime, 0)
                    if (size > 0) m.writeSampleData(track, buffer, info)
                    ex.advance()
                }
                m.stop()
            } finally {
                try { muxer?.release() } catch (_: Exception) {}
                ex.release()
            }
            VideoScrubRules.neutralize(out)
            val left = VideoScrubRules.leftover(out, audioOnly = true)
            if (left.isNotEmpty()) throw Refused("left: $left")
        } catch (e: Exception) {
            out.delete()
            throw if (e is Refused) e else Refused(e.javaClass.simpleName)
        }
    }

    private fun cleanCsd(format: MediaFormat, hevc: Boolean) {
        for (key in listOf("csd-0", "csd-1", "csd-2")) {
            val buf = format.getByteBuffer(key) ?: continue
            val bytes = ByteArray(buf.remaining()); buf.duplicate().get(bytes)
            format.setByteBuffer(key, ByteBuffer.wrap(VideoScrubRules.cleanNals(bytes, bytes.size, hevc)))
        }
    }

    private fun remux(source: File, out: File) {
        val ex = MediaExtractor()
        var muxer: MediaMuxer? = null
        try {
            ex.setDataSource(source.absolutePath)
            var videoIn = -1; var audioIn = -1
            for (i in 0 until ex.trackCount) {
                val mime = ex.getTrackFormat(i).getString(MediaFormat.KEY_MIME) ?: continue
                if (videoIn < 0 && mime.startsWith("video/")) videoIn = i
                if (audioIn < 0 && mime.startsWith("audio/")) audioIn = i
            }
            if (videoIn < 0) throw Refused("no video")
            val videoFormat = ex.getTrackFormat(videoIn)
            val videoMime = videoFormat.getString(MediaFormat.KEY_MIME)
            if (!VideoScrubRules.supported(videoMime)) throw Refused("codec $videoMime")
            val hevc = videoMime == "video/hevc"
            cleanCsd(videoFormat, hevc)
            val m = MediaMuxer(out.absolutePath, MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4).also { muxer = it }
            // No setLocation: the new file names no place.
            if (videoFormat.containsKey(MediaFormat.KEY_ROTATION)) m.setOrientationHint(videoFormat.getInteger(MediaFormat.KEY_ROTATION))
            val map = HashMap<Int, Int>()
            ex.selectTrack(videoIn); map[videoIn] = m.addTrack(videoFormat)
            // Sound: AAC only (anything else refuses the video; see [VideoScrubRules]).
            if (audioIn >= 0 && !VideoScrubRules.supportedAudio(ex.getTrackFormat(audioIn).getString(MediaFormat.KEY_MIME))) {
                throw Refused("audio codec")
            }
            if (audioIn >= 0) { ex.selectTrack(audioIn); map[audioIn] = m.addTrack(ex.getTrackFormat(audioIn)) }
            var cap = maxOf(
                if (videoFormat.containsKey(MediaFormat.KEY_MAX_INPUT_SIZE)) videoFormat.getInteger(MediaFormat.KEY_MAX_INPUT_SIZE) else 0,
                4 * 1024 * 1024)
            var buffer = ByteBuffer.allocate(cap)
            val info = MediaCodec.BufferInfo()
            m.start()
            while (true) {
                val track = ex.sampleTrackIndex
                if (track < 0) break
                buffer.clear()
                var size = try { ex.readSampleData(buffer, 0) } catch (_: IllegalArgumentException) {
                    // Larger than the buffer: grow and read it again.
                    if (cap >= 64 * 1024 * 1024) throw Refused("sample too large")
                    cap *= 2; buffer = ByteBuffer.allocate(cap); continue
                }
                if (size < 0) break
                var data: ByteBuffer = buffer
                if (track == videoIn) {
                    val bytes = ByteArray(size); buffer.position(0); buffer.get(bytes, 0, size)
                    val clean = VideoScrubRules.cleanNals(bytes, size, hevc)
                    data = ByteBuffer.wrap(clean); size = clean.size
                }
                val flags = if (ex.sampleFlags and MediaExtractor.SAMPLE_FLAG_SYNC != 0) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                info.set(0, size, ex.sampleTime, flags)
                if (size > 0) m.writeSampleData(map.getValue(track), data, info)
                ex.advance()
            }
            m.stop()
        } finally {
            try { muxer?.release() } catch (_: Exception) {}
            ex.release()
        }
    }
}
