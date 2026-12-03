package io.skwod.app

import org.junit.Assert.*
import org.junit.Test
import kotlin.math.abs

/** Build 55: song playback, the post's section, photo editing. */
class Build55Test {
    private fun near(a: Float, b: Float, eps: Float = 1e-4f) = assertTrue("$a ≉ $b", abs(a - b) < eps)

    // ---- music ----

    @Test fun aKeptPreviewIsUsedForADayUnderAHashedName() {
        val url = "https://audio-ssl.itunes.apple.com/itunes-assets/a/b/song.m4a"
        val name = MusicPlaybackRules.cacheName(url)
        assertEquals(name, MusicPlaybackRules.cacheName(url))
        assertNotEquals(name, MusicPlaybackRules.cacheName(url + "x"))
        assertFalse(name.contains("itunes") || name.contains("song"))
        assertTrue(name.endsWith(".m4a"))
        val now = 10L * 24 * 3600 * 1000
        assertTrue(MusicPlaybackRules.fresh(now - 1000, now))
        assertFalse(MusicPlaybackRules.fresh(now - MusicPlaybackRules.CACHE_MAX_AGE_MS, now))
    }

    @Test fun evictionDropsStaleThenLeastRecentlyUsed() {
        val now = 100L * 24 * 3600 * 1000
        val files = (1..8).map { "f$it" to now - it * 1000L } + ("old" to now - MusicPlaybackRules.CACHE_MAX_AGE_MS - 1)
        val gone = MusicPlaybackRules.evict(files, now)
        assertEquals(listOf("old", "f7", "f8"), gone)
        assertTrue(MusicPlaybackRules.evict(files.take(3), now).isEmpty())
    }

    @Test fun focusComingBackResumesUnlessHeld() {
        assertEquals(MusicPlaybackRules.FocusAction.PAUSE, MusicPlaybackRules.onFocusChange(false, false, false))
        assertEquals(MusicPlaybackRules.FocusAction.RESUME, MusicPlaybackRules.onFocusChange(true, true, false))
        assertEquals(MusicPlaybackRules.FocusAction.NONE, MusicPlaybackRules.onFocusChange(true, true, true))
        assertEquals(MusicPlaybackRules.FocusAction.NONE, MusicPlaybackRules.onFocusChange(true, false, false))
    }

    @Test fun aPostPlaysItsChosenPartOnce() {
        val clip = MusicClip.chosen(12_000, 10)
        assertEquals(12_000 to 22_000, MusicPlaybackRules.postWindow(clip, 30_000))
        // The preview turned out shorter: the part moves inside it.
        assertEquals(15_000 to 25_000, MusicPlaybackRules.postWindow(MusicClip.chosen(20_000, 10), 25_000))
        // A post from before build 55: the whole preview from its start.
        assertEquals(0 to 29_000, MusicPlaybackRules.postWindow(null, 29_000))
        assertEquals(0 to MusicClip.ASSUMED_PREVIEW_MS, MusicPlaybackRules.postWindow(null, null))
        assertFalse(MusicPlaybackRules.postFinished(21_999, 12_000 to 22_000))
        assertTrue(MusicPlaybackRules.postFinished(22_000, 12_000 to 22_000))
    }

    // ---- filters ----

    @Test fun tenPresetsInOrder() {
        assertEquals(listOf("Normal", "Vivid", "Warm", "Cool", "Bright", "Fade", "Retro", "Matte", "Mono", "Noir"),
            PhotoEdit.Preset.entries.map { it.label })
        assertArrayEquals(PhotoEdit.identity(), PhotoEdit.matrix(PhotoEdit.Preset.NORMAL.params), 1e-6f)
    }

    @Test fun everyFilterButNormalChangesAColour() {
        val (r, g, b) = Triple(0.6f, 0.4f, 0.3f)
        for (p in PhotoEdit.Preset.entries) {
            val out = PhotoEdit.apply(PhotoEdit.matrix(p.params), r, g, b)
            listOf(out.first, out.second, out.third).forEach { assertTrue(p.label, it in 0f..1f) }
            if (p != PhotoEdit.Preset.NORMAL) assertNotEquals(p.label, Triple(r, g, b), out)
        }
    }

    @Test fun monoIsGreyAndWarmIsWarmer() {
        val mono = PhotoEdit.apply(PhotoEdit.matrix(PhotoEdit.Preset.MONO.params), 0.9f, 0.2f, 0.1f)
        near(mono.first, mono.second); near(mono.second, mono.third)
        near(mono.first, 0.2126f * 0.9f + 0.7152f * 0.2f + 0.0722f * 0.1f)
        val warm = PhotoEdit.apply(PhotoEdit.matrix(PhotoEdit.Preset.WARM.params), 0.5f, 0.5f, 0.5f)
        assertTrue(warm.first > warm.third)
        val cool = PhotoEdit.apply(PhotoEdit.matrix(PhotoEdit.Preset.COOL.params), 0.5f, 0.5f, 0.5f)
        assertTrue(cool.third > cool.first)
        // Contrast keeps mid-grey where it is; brightness lifts it.
        near(PhotoEdit.apply(PhotoEdit.contrastMatrix(1.35f), 0.5f, 0.5f, 0.5f).first, 0.5f)
        near(PhotoEdit.apply(PhotoEdit.brightnessMatrix(0.06f), 0.5f, 0.5f, 0.5f).first, 0.56f)
        // Fade lifts black.
        near(PhotoEdit.apply(PhotoEdit.fadeMatrix(0.12f), 0f, 0f, 0f).first, 0.012f)
    }

    @Test fun androidOffsetsAreScaledTo255() {
        val p = PhotoEdit.Preset.BRIGHT.params
        val unit = PhotoEdit.matrix(p); val android = PhotoEdit.androidMatrix(p)
        for (row in 0 until 4) near(android[row * 5 + 4], unit[row * 5 + 4] * 255f, 1e-3f)
        near(android[0], unit[0])
    }

    // ---- crop, rotate, straighten ----

    @Test fun fittedCropsAreLargestAndCentred() {
        val sq = PhotoEdit.fitted(PhotoEdit.Aspect.SQUARE, 4000, 3000)
        near(sq.w, 0.75f); near(sq.h, 1f); near(sq.x, 0.125f); near(sq.y, 0f)
        val portrait = PhotoEdit.fitted(PhotoEdit.Aspect.PORTRAIT, 3000, 4000)
        near(portrait.w * 3000 / (portrait.h * 4000), 0.8f)
        near(portrait.w, 1f); near(portrait.y, (1 - portrait.h) / 2)
        val wide = PhotoEdit.fitted(PhotoEdit.Aspect.WIDE, 3000, 4000)
        near(wide.w, 1f); near(wide.h * 4000, 3000 / (16f / 9f), 0.5f)
        assertEquals(PhotoEdit.CropRect.FULL, PhotoEdit.fitted(PhotoEdit.Aspect.FREE, 10, 20))
    }

    @Test fun cropStaysInsideAndNotTooSmall() {
        val c = PhotoEdit.clamp(PhotoEdit.CropRect(0.9f, -0.2f, 0.5f, 0.01f))
        near(c.w, 0.5f); near(c.h, PhotoEdit.MIN_CROP); near(c.x, 0.5f); near(c.y, 0f)
        val moved = PhotoEdit.moved(PhotoEdit.CropRect(0.1f, 0.1f, 0.5f, 0.5f), 1f, 1f)
        near(moved.x, 0.5f); near(moved.y, 0.5f)
        // A fixed aspect keeps its ratio when the corner is dragged.
        val start = PhotoEdit.fitted(PhotoEdit.Aspect.SQUARE, 4000, 3000).let { it.copy(w = it.w / 2, h = it.h / 2) }
        val bigger = PhotoEdit.resized(start, 0.1f, 0f, PhotoEdit.Aspect.SQUARE, 4000, 3000)
        near(bigger.w * 4000, bigger.h * 3000, 0.5f)
        assertTrue(bigger.x + bigger.w <= 1f + 1e-5f && bigger.y + bigger.h <= 1f + 1e-5f)
        val px = PhotoEdit.pixels(PhotoEdit.CropRect(0.25f, 0.5f, 0.5f, 0.5f), 400, 200)
        assertArrayEquals(intArrayOf(100, 100, 200, 100), px)
    }

    @Test fun quarterTurnsSwapTheSides() {
        assertEquals(3000 to 4000, PhotoEdit.rotatedSize(4000, 3000, 1))
        assertEquals(4000 to 3000, PhotoEdit.rotatedSize(4000, 3000, 2))
        assertEquals(3000 to 4000, PhotoEdit.rotatedSize(4000, 3000, 3))
        assertEquals(3000 to 4000, PhotoEdit.rotatedSize(4000, 3000, -1))
    }

    @Test fun straighteningZoomsJustEnoughToFill() {
        near(PhotoEdit.straightenZoom(4000, 3000, 0f), 1f)
        val a = Math.toRadians(10.0); val c = Math.cos(a).toFloat(); val s = Math.sin(a).toFloat()
        near(PhotoEdit.straightenZoom(4000, 3000, 10f), maxOf((4000 * c + 3000 * s) / 4000, (4000 * s + 3000 * c) / 3000))
        near(PhotoEdit.straightenZoom(4000, 3000, -10f), PhotoEdit.straightenZoom(4000, 3000, 10f))
        // Past the limit it is held at 15°.
        near(PhotoEdit.straightenZoom(100, 100, 40f), PhotoEdit.straightenZoom(100, 100, 15f))
        assertTrue(PhotoEdit.Edit().isIdentity)
        assertFalse(PhotoEdit.Edit(quarterTurns = 1).isIdentity)
    }
}
