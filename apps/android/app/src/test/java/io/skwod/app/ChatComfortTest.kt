package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Test

/** The pure rules behind the conversation's keyboard follow and pinch-to-zoom text ([ChatComfort]). */
class ChatComfortTest {
    // --- the list follows the keyboard ---

    @Test fun theKeyboardOpeningScrollsForwardByTheHeightItTookAway() {
        // A 2000 px list shrinks to 1200 px when the keyboard opens: the bottom 800 px would be
        // hidden behind the message box, so the list scrolls forward exactly that far.
        assertEquals(800, ChatComfort.followDelta(2000, 1200))
    }

    @Test fun followsEachStepOfTheKeyboardAnimation() {
        val heights = listOf(2000, 1900, 1650, 1300, 1200)
        val total = heights.zipWithNext { a, b -> ChatComfort.followDelta(a, b) }.sum()
        assertEquals(800, total)
    }

    @Test fun theKeyboardClosingNeedsNoScroll() {
        assertEquals(0, ChatComfort.followDelta(1200, 2000))
    }

    @Test fun theFirstLayoutAndAnEmptyListNeverScroll() {
        assertEquals(0, ChatComfort.followDelta(0, 1200))   // nothing measured yet
        assertEquals(0, ChatComfort.followDelta(1200, 0))   // list gone (screen left)
        assertEquals(0, ChatComfort.followDelta(1200, 1200))
    }

    // --- following new messages ---

    @Test fun atTheVeryEndTheNewestIsInView() {
        assertEquals(true, ChatComfort.showsNewest(canScrollForward = false, lastIndex = 40, total = 41, lastOffset = 1800, lastSize = 120, viewportEnd = 1920))
    }

    @Test fun aSmallNudgeUpStillCountsAsReadingTheNewest() {
        // The newest row (120 px) is pushed 40 px below the edge: two thirds still show.
        assertEquals(true, ChatComfort.showsNewest(true, 40, 41, 1840, 120, 1920))
    }

    @Test fun scrollingUpUntilTheNewestIsMostlyGoneMeansReadingHistory() {
        assertEquals(false, ChatComfort.showsNewest(true, 40, 41, 1900, 120, 1920))   // 20 px of 120 show
        assertEquals(false, ChatComfort.showsNewest(true, 30, 41, 1800, 120, 1920))   // newest not on screen at all
    }

    // --- pinch-to-zoom text ---

    @Test fun pinchingOutMakesTheTextBiggerAndInMakesItSmaller() {
        assertEquals(1.5f, ChatComfort.scaled(1f, 1.5f), 0.0001f)
        assertEquals(0.9f, ChatComfort.scaled(1f, 0.9f), 0.0001f)
    }

    @Test fun theTextSizeStaysWithinItsLimits() {
        assertEquals(ChatComfort.MAX_TEXT_SCALE, ChatComfort.scaled(1.9f, 3f), 0.0001f)
        assertEquals(ChatComfort.MIN_TEXT_SCALE, ChatComfort.scaled(0.85f, 0.2f), 0.0001f)
    }

    @Test fun manySmallPinchStepsAddUp() {
        var s = 1f
        repeat(10) { s = ChatComfort.scaled(s, 1.05f) }
        assertEquals(1.6289f, s, 0.001f)
    }

    @Test fun aBrokenOrOutOfRangeStoredSizeReadsAsTheSystemSize() {
        assertEquals(1f, ChatComfort.sanitize(Float.NaN), 0f)
        assertEquals(1f, ChatComfort.sanitize(0.1f), 0f)
        assertEquals(1f, ChatComfort.sanitize(9f), 0f)
        assertEquals(1.3f, ChatComfort.sanitize(1.3f), 0f)
    }
}
