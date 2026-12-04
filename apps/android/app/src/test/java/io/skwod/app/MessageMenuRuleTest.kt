package io.skwod.app

import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntRect
import androidx.compose.ui.unit.IntSize
import org.junit.Assert.assertEquals
import org.junit.Test

class MessageMenuRuleTest {
    private val window = IntSize(1080, 2000)
    private val menu = IntSize(600, 700)

    @Test fun directlyUnderTheMessage() =
        assertEquals(IntOffset(140, 900), MessageMenuRule.position(IntRect(20, 600, 1060, 900), window, menu, 120, 20))

    @Test fun keptOnScreenSideways() =
        assertEquals(IntOffset(1080 - 600 - 20, 900), MessageMenuRule.position(IntRect(900, 600, 1060, 900), window, menu, 120, 20))

    @Test fun onlyMovedUpWhenItCannotFitBelow() =
        assertEquals(IntOffset(140, 2000 - 20 - 700), MessageMenuRule.position(IntRect(20, 1500, 1060, 1900), window, menu, 120, 20))

    @Test fun heightCountsEveryRow() = assertEquals(44 + 5 * 38 + 8, MessageMenuRule.heightDp(5))
}
