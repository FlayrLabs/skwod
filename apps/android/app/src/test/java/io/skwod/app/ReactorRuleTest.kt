package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Test

class ReactorRuleTest {
    private val pills = listOf(ReactionPill("👍", 2, true, listOf("me", "ana")), ReactionPill("🔥", 1, false, listOf("ana")))

    @Test fun allListsEveryReaction() =
        assertEquals(listOf("me" to "👍", "ana" to "👍", "ana" to "🔥"), ReactorRule.rows(pills, ReactorRule.ALL))

    @Test fun oneEmojiTab() = assertEquals(listOf("ana" to "🔥"), ReactorRule.rows(pills, "🔥"))

    @Test fun total() = assertEquals(3, ReactorRule.total(pills))
}

class ChannelNameTest {
    @Test fun cleans() {
        assertEquals("game-night", ChannelName.cleaned("  #game  night "))
        assertEquals(null, ChannelName.cleaned("   "))
    }
    @Test fun newChannelForEveryone() {
        org.junit.Assert.assertTrue(ServerMenu.Item.NEW_CHANNEL in ServerMenu.items(ServerMenu.Ownership.MEMBER))
        org.junit.Assert.assertTrue(ServerMenu.Item.NEW_CHANNEL in ServerMenu.items(ServerMenu.Ownership.OWNER))
    }
}
