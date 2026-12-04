package io.skwod.app

import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin

/**
 * Build 55: the arithmetic of editing a photo before it is sent (posts, stories, chat) — the same
 * numbers as the Apple app's `PhotoEdit`. Pure Kotlin, so it is tested without a device.
 *
 * Filters are colour matrices (4 rows of 5: R, G, B, A and an offset), built from a few named
 * parameters and composed in a fixed order: warmth, saturation, contrast, brightness, fade.
 * Values are 0…1 here; Android's ColorMatrix takes the offset ×255 ([androidMatrix]).
 *
 * Cropping works on a rect in UNIT coordinates of the (rotated) picture, so it does not depend
 * on the resolution it is shown or rendered at.
 */
object PhotoEdit {
    data class Params(
        val warmth: Float = 0f,
        val saturation: Float = 1f,
        val contrast: Float = 1f,
        val brightness: Float = 0f,
        val fade: Float = 0f,
    )

    enum class Preset(val label: String, val params: Params) {
        NORMAL("Normal", Params()),
        VIVID("Vivid", Params(saturation = 1.35f, contrast = 1.10f)),
        WARM("Warm", Params(warmth = 1f, saturation = 1.05f)),
        COOL("Cool", Params(warmth = -1f)),
        BRIGHT("Bright", Params(brightness = 0.06f, contrast = 1.05f, saturation = 1.05f)),
        FADE("Fade", Params(fade = 0.12f, saturation = 0.85f, contrast = 0.90f)),
        RETRO("Retro", Params(warmth = 0.8f, fade = 0.10f, saturation = 0.80f)),
        MATTE("Matte", Params(fade = 0.15f, contrast = 0.95f, saturation = 0.95f)),
        MONO("Mono", Params(saturation = 0f)),
        NOIR("Noir", Params(saturation = 0f, contrast = 1.35f, brightness = -0.03f));

        val isIdentity: Boolean get() = this == NORMAL
    }

    private const val LR = 0.2126f
    private const val LG = 0.7152f
    private const val LB = 0.0722f

    /** A 4×5 matrix as 20 floats, row-major (Android's layout), offsets in 0…1 units. */
    fun identity(): FloatArray = floatArrayOf(1f, 0f, 0f, 0f, 0f, 0f, 1f, 0f, 0f, 0f, 0f, 0f, 1f, 0f, 0f, 0f, 0f, 0f, 1f, 0f)

    private fun diag(r: Float, g: Float, b: Float, offset: Float) =
        floatArrayOf(r, 0f, 0f, 0f, offset, 0f, g, 0f, 0f, offset, 0f, 0f, b, 0f, offset, 0f, 0f, 0f, 1f, 0f)

    fun warmthMatrix(w: Float): FloatArray =
        if (w >= 0) diag(1 + 0.08f * w, 1 + 0.02f * w, 1 - 0.10f * w, 0f)
        else diag(1 + 0.08f * w, 1f, 1 - 0.10f * w, 0f)

    fun saturationMatrix(s: Float): FloatArray {
        val r = (1 - s) * LR; val g = (1 - s) * LG; val b = (1 - s) * LB
        return floatArrayOf(r + s, g, b, 0f, 0f, r, g + s, b, 0f, 0f, r, g, b + s, 0f, 0f, 0f, 0f, 0f, 1f, 0f)
    }

    fun contrastMatrix(c: Float) = diag(c, c, c, (1 - c) * 0.5f)
    fun brightnessMatrix(b: Float) = diag(1f, 1f, 1f, b)
    fun fadeMatrix(f: Float) = diag(1 - f, 1 - f, 1 - f, f * 0.1f)

    /** [second] applied after [first]. */
    fun then(first: FloatArray, second: FloatArray): FloatArray {
        val out = FloatArray(20)
        for (row in 0 until 4) {
            for (col in 0 until 4) {
                var v = 0f
                for (k in 0 until 4) v += second[row * 5 + k] * first[k * 5 + col]
                out[row * 5 + col] = v
            }
            var o = second[row * 5 + 4]
            for (k in 0 until 4) o += second[row * 5 + k] * first[k * 5 + 4]
            out[row * 5 + 4] = o
        }
        return out
    }

    fun matrix(p: Params): FloatArray =
        listOf(warmthMatrix(p.warmth), saturationMatrix(p.saturation), contrastMatrix(p.contrast),
            brightnessMatrix(p.brightness), fadeMatrix(p.fade)).fold(identity()) { acc, m -> then(acc, m) }

    /** The matrix with Android's offset scale (0…255). */
    fun androidMatrix(p: Params): FloatArray = matrix(p).also { for (row in 0 until 4) it[row * 5 + 4] *= 255f }

    /** One pixel (r, g, b in 0…1) through [m], clamped — what a filter does to a colour. */
    fun apply(m: FloatArray, r: Float, g: Float, b: Float): Triple<Float, Float, Float> {
        fun ch(row: Int) = (m[row * 5] * r + m[row * 5 + 1] * g + m[row * 5 + 2] * b + m[row * 5 + 4]).coerceIn(0f, 1f)
        return Triple(ch(0), ch(1), ch(2))
    }

    // ---- crop, rotate, straighten ----

    enum class Aspect(val label: String, val ratio: Float?) {
        FREE("Free", null), SQUARE("1:1", 1f), PORTRAIT("4:5", 4f / 5f), WIDE("16:9", 16f / 9f)
    }

    /** A crop in unit coordinates of the picture as rotated. */
    data class CropRect(val x: Float, val y: Float, val w: Float, val h: Float) {
        companion object { val FULL = CropRect(0f, 0f, 1f, 1f) }
    }

    const val MIN_CROP = 0.1f
    const val MAX_STRAIGHTEN = 15f

    /** The picture's size after [quarterTurns] clockwise quarter turns. */
    fun rotatedSize(w: Int, h: Int, quarterTurns: Int): Pair<Int, Int> =
        if (((quarterTurns % 4) + 4) % 4 % 2 == 1) h to w else w to h

    /** The largest centred crop of [aspect] in a [w]×[h] picture (FREE: all of it). */
    fun fitted(aspect: Aspect, w: Int, h: Int): CropRect {
        val r = aspect.ratio ?: return CropRect.FULL
        if (w <= 0 || h <= 0) return CropRect.FULL
        val pictureRatio = w.toFloat() / h
        return if (pictureRatio > r) {
            val cw = r * h / w
            CropRect((1 - cw) / 2, 0f, cw, 1f)
        } else {
            val ch = (w / r) / h
            CropRect(0f, (1 - ch) / 2, 1f, ch)
        }
    }

    /** Kept inside the picture and no smaller than [MIN_CROP] a side. */
    fun clamp(c: CropRect): CropRect {
        val w = c.w.coerceIn(MIN_CROP, 1f)
        val h = c.h.coerceIn(MIN_CROP, 1f)
        return CropRect(c.x.coerceIn(0f, 1 - w), c.y.coerceIn(0f, 1 - h), w, h)
    }

    /** Moved by (dx, dy) unit, staying inside. */
    fun moved(c: CropRect, dx: Float, dy: Float) = clamp(c.copy(x = c.x + dx, y = c.y + dy))

    /**
     * The bottom-right corner dragged by (dx, dy) unit: a free crop takes both, a fixed one keeps
     * its aspect ([w]×[h] is the rotated picture's size, for the ratio in pixels).
     */
    fun resized(c: CropRect, dx: Float, dy: Float, aspect: Aspect, w: Int, h: Int): CropRect {
        val r = aspect.ratio
        if (r == null) {
            val nw = (c.w + dx).coerceIn(MIN_CROP, 1 - c.x)
            val nh = (c.h + dy).coerceIn(MIN_CROP, 1 - c.y)
            return CropRect(c.x, c.y, nw, nh)
        }
        // Width leads; height follows the ratio, both kept inside.
        val unitRatio = r * h / w   // crop w / crop h in unit coordinates
        var nw = (c.w + dx).coerceIn(MIN_CROP, 1 - c.x)
        var nh = nw / unitRatio
        if (nh > 1 - c.y) { nh = 1 - c.y; nw = nh * unitRatio }
        if (nh < MIN_CROP) { nh = MIN_CROP; nw = nh * unitRatio }
        return CropRect(c.x, c.y, nw, nh)
    }

    /**
     * How much a picture straightened by [degrees] must be enlarged so that it still fills its
     * frame (no empty corners): max((w·cos + h·sin)/w, (w·sin + h·cos)/h).
     */
    fun straightenZoom(w: Int, h: Int, degrees: Float): Float {
        if (w <= 0 || h <= 0) return 1f
        val a = Math.toRadians(abs(degrees.coerceIn(-MAX_STRAIGHTEN, MAX_STRAIGHTEN)).toDouble())
        val c = cos(a).toFloat(); val s = sin(a).toFloat()
        return maxOf((w * c + h * s) / w, (w * s + h * c) / h)
    }

    /** The crop in pixels of a [w]×[h] picture (at least 1×1, inside it). */
    fun pixels(c: CropRect, w: Int, h: Int): IntArray {
        val x = (c.x * w).toInt().coerceIn(0, w - 1)
        val y = (c.y * h).toInt().coerceIn(0, h - 1)
        val cw = (c.w * w).toInt().coerceIn(1, w - x)
        val ch = (c.h * h).toInt().coerceIn(1, h - y)
        return intArrayOf(x, y, cw, ch)
    }

    /**
     * A picture's pixels (row-major, top row first) flipped left to right: what Mirror bakes into
     * the photo that is sent (owner's call, 0.55 hotfix). The left edge becomes the right edge.
     */
    fun mirrored(px: IntArray, w: Int, h: Int): IntArray {
        require(px.size == w * h)
        val out = IntArray(px.size)
        for (y in 0 until h) {
            val row = y * w
            for (x in 0 until w) out[row + (w - 1 - x)] = px[row + x]
        }
        return out
    }

    /** All that was chosen for one photo. */
    data class Edit(
        val preset: Preset = Preset.NORMAL,
        val quarterTurns: Int = 0,
        val straighten: Float = 0f,
        val aspect: Aspect = Aspect.FREE,
        val crop: CropRect = CropRect.FULL,
        /** Flipped left to right, after the quarter turns (so it flips what the screen shows). */
        val mirrored: Boolean = false,
    ) {
        val isIdentity: Boolean get() = preset.isIdentity && quarterTurns % 4 == 0 && !mirrored && straighten == 0f && crop == CropRect.FULL

        /** Mirror (or un-mirror), keeping the crop over the same part of the picture. */
        fun toggledMirror(): Edit = copy(mirrored = !mirrored, crop = crop.copy(x = 1f - crop.x - crop.w))
    }
}
