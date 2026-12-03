package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VideoTurnTest {
    @Test fun onlyAWideVideoOnAnUprightScreenIsTurned() {
        assertTrue(VideoRules.turnsInFullscreen(1920, 1080, 1080, 2400))
        assertFalse(VideoRules.turnsInFullscreen(1080, 1920, 1080, 2400))
        assertFalse(VideoRules.turnsInFullscreen(1080, 1080, 1080, 2400))
        assertFalse(VideoRules.turnsInFullscreen(1920, 1080, 2400, 1080))   // screen is already sideways
        assertFalse(VideoRules.turnsInFullscreen(0, 0, 1080, 2400))
    }

    @Test fun tiltingTheOtherWayFlipsItAndUnclearTiltsDoNot() {
        assertEquals(90, VideoRules.turnFor(270, 270))   // phone's top to the left
        assertEquals(270, VideoRules.turnFor(90, 90))    // phone's top to the right
        for (t in listOf(-1, 0, 45, 180, 330)) assertEquals(90, VideoRules.turnFor(t, 90))
    }

    @Test fun fitKeepsTheShape() {
        assertEquals(1000 to 500, VideoRules.fit(1920, 960, 1000, 2000))
        assertEquals(250 to 500, VideoRules.fit(540, 1080, 1000, 500))
        assertEquals(300 to 400, VideoRules.fit(0, 0, 300, 400))
    }
}
