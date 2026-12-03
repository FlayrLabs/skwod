package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MediaPreviewTest {
    @Test fun previewsKeepThePicturesShapeWithinLimits() {
        assertEquals(0.75f, MediaPreview.aspect(3000, 4000), 0.001f)
        assertEquals(0.56f, MediaPreview.aspect(100, 1000), 0.001f)   // very tall: capped
        assertEquals(2.4f, MediaPreview.aspect(5000, 1000), 0.001f)   // panorama: capped
        assertEquals(1f, MediaPreview.aspect(0, 0), 0f)
    }

    @Test fun onlyReasonablySizedPicturesLoadOnTheirOwn() {
        assertTrue(MediaPreview.autoLoads(4L * 1024 * 1024))
        assertFalse(MediaPreview.autoLoads(40L * 1024 * 1024))
        assertFalse(MediaPreview.autoLoads(0))
    }

    @Test fun embeddedPreviewsFitWellInsideOneMessage() {
        // base64 grows by 4/3; the server's message cap is 256 KiB.
        assertTrue(ThumbRule.MAX_BYTES * 4 / 3 < 256 * 1024 / 2)
        assertEquals(960, ThumbRule.STEPS.first().first)
    }
}
