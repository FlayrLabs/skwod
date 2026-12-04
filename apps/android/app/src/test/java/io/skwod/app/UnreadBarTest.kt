package io.skwod.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UnreadBarTest {
    @Test fun halfOfARowIsSeen() {
        assertTrue(UnreadRule.inView(0, 100, 0, 1000))
        assertTrue(UnreadRule.inView(950, 100, 0, 1000))
        assertFalse(UnreadRule.inView(960, 100, 0, 1000))
        assertTrue(UnreadRule.inView(-50, 100, 0, 1000))
        assertFalse(UnreadRule.inView(1000, 100, 0, 1000))
        assertFalse(UnreadRule.inView(0, 0, 0, 1000))
    }
    @Test fun aTallRowIsSeenWhenItFillsHalfTheScreen() {
        assertTrue(UnreadRule.inView(-2500, 3000, 0, 1000))
        assertFalse(UnreadRule.inView(-2600, 3000, 0, 1000))
    }
}
