package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VideoShapeTest {
    @Test fun aPortraitPhoneVideoIsShownPortrait() {
        assertEquals(1080 to 1920, VideoShape.displayed(1920, 1080, 90))
        assertEquals(1080 to 1920, VideoShape.displayed(1920, 1080, 270))
        assertEquals(1920 to 1080, VideoShape.displayed(1920, 1080, 0))
        assertEquals(1920 to 1080, VideoShape.displayed(1920, 1080, 180))
    }

    @Test fun aFrameIsTurnedOnlyWhenItsShapeDisagrees() {
        assertTrue(VideoShape.needsTurn(1280, 720, 1080, 1920))    // sideways frame of a portrait video
        assertFalse(VideoShape.needsTurn(720, 1280, 1080, 1920))   // already upright
        assertFalse(VideoShape.needsTurn(1280, 720, 1920, 1080))   // landscape video
        assertFalse(VideoShape.needsTurn(720, 720, 1080, 1920))    // square frame: nothing to tell
    }

    @Test fun theCoverKeepsTheVideosRealShape() {
        assertEquals(1080f / 1920, io.skwod.app.MediaPreview.videoAspect(1080, 1920), 0.001f)  // 9:16 kept (no bars)
        assertEquals(1080f / 2340, io.skwod.app.MediaPreview.videoAspect(1080, 2340), 0.001f)  // tall screen recording kept
        assertEquals(0.45f, io.skwod.app.MediaPreview.videoAspect(500, 2000), 0.001f)          // extreme: trimmed, then cropped
        assertEquals(16f / 9f, io.skwod.app.MediaPreview.videoAspect(0, 0), 0.001f)
    }
}
