package io.skwod.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Mirror flips the photo left to right in its pixels. (The EXIF orientation is applied before it,
 * by `SafeImage.decodeUpright` on a Bitmap, which these JVM tests cannot run.)
 */
class PhotoMirrorTest {
    private val R = 1; private val B = 3; private val W = 0

    @Test fun leftEdgeEndsUpAtTheRightEdge() {
        val px = intArrayOf(R, W, W, B,
                            R, W, W, B)
        assertArrayEquals(intArrayOf(B, W, W, R,
                                     B, W, W, R), PhotoEdit.mirrored(px, 4, 2))
        // Twice is the original.
        assertArrayEquals(px, PhotoEdit.mirrored(PhotoEdit.mirrored(px, 4, 2), 4, 2))
    }

    @Test fun mirrorIsAnEditAndKeepsTheCropOverTheSamePart() {
        val e = PhotoEdit.Edit(crop = PhotoEdit.CropRect(0.1f, 0.2f, 0.3f, 0.5f))
        val m = e.toggledMirror()
        assertTrue(m.mirrored)
        assertFalse(m.isIdentity)
        assertEquals(0.6f, m.crop.x, 1e-6f)
        assertEquals(0.3f, m.crop.w, 1e-6f)
        val back = m.toggledMirror()
        assertFalse(back.mirrored)
        assertEquals(0.1f, back.crop.x, 1e-6f)
        assertTrue(PhotoEdit.Edit().isIdentity)
    }
}
