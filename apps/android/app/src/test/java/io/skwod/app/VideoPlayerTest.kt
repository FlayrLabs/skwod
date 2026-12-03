package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Test

/** The in-chat video player's time display and seek bar ([VideoRules]). */
class VideoPlayerTest {
    @Test fun theClockReadsLikeAPlayer() {
        assertEquals("0:00", VideoRules.clock(0))
        assertEquals("0:09", VideoRules.clock(9_999))
        assertEquals("1:05", VideoRules.clock(65_000))
        assertEquals("1:02:05", VideoRules.clock(3_725_000))
        assertEquals("0:00", VideoRules.clock(-1))   // MediaPlayer's "unknown"
    }

    @Test fun theSeekBarFollowsThePosition() {
        assertEquals(0.5f, VideoRules.fraction(30_000, 60_000), 0.0001f)
        assertEquals(1f, VideoRules.fraction(70_000, 60_000), 0.0001f)
        assertEquals(0f, VideoRules.fraction(5_000, 0), 0f)   // length not known yet
    }

    @Test fun draggingTheSeekBarLandsAtThatPartOfTheVideo() {
        assertEquals(45_000, VideoRules.seekTarget(0.75f, 60_000))
        assertEquals(60_000, VideoRules.seekTarget(1.4f, 60_000))
        assertEquals(0, VideoRules.seekTarget(0.5f, 0))
    }
}
