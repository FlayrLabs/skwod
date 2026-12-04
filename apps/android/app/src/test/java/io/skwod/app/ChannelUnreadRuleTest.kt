package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Test

class ChannelUnreadRuleTest {
    private fun row(id: String, t: Long, mine: Boolean = false) = UnreadItem(id, t, mine)

    @Test fun neverOpenedCountsOnlyAfterBaseline() =
        assertEquals(2, ChannelUnreadRule.count(listOf(row("a", 5), row("b", 20), row("c", 30)), null, baseline = 10))

    @Test fun afterMarker() =
        assertEquals(1, ChannelUnreadRule.count(listOf(row("a", 5), row("b", 20), row("c", 30)), ReadMarker("b", 20), baseline = 0))

    @Test fun myReplyMeansRead() =
        assertEquals(0, ChannelUnreadRule.count(listOf(row("a", 5), row("b", 20), row("c", 30, mine = true)), ReadMarker("a", 5), baseline = 0))

    @Test fun label() { assertEquals(null, ChannelUnreadRule.label(0)); assertEquals("3", ChannelUnreadRule.label(3)); assertEquals("99+", ChannelUnreadRule.label(120)) }
}
