package io.skwod.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EmojiRestartRuleTest {
    @Test fun switchingTheStyleAsksForARestart() {
        assertTrue(EmojiRestartRule.needed(applied = true, wanted = false))
        assertTrue(EmojiRestartRule.needed(applied = false, wanted = true))
    }

    @Test fun noRestartWhenNothingChanged() {
        assertFalse(EmojiRestartRule.needed(applied = true, wanted = true))
        assertFalse(EmojiRestartRule.needed(applied = null, wanted = true))   // not set up yet
    }
}
