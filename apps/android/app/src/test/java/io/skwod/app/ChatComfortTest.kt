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

    // --- back button / gesture ---

    @Test fun backInAChatGoesToTheMainScreenFirst() {
        assertEquals(BackRule.Step.TO_MAIN, BackRule.next(onChatPage = true, gameOpen = false))
    }

    @Test fun backOnTheMainScreenLeavesTheApp() {
        assertEquals(BackRule.Step.LEAVE_APP, BackRule.next(onChatPage = false, gameOpen = false))
    }

    @Test fun backClosesAnOpenGameBeforeAnythingElse() {
        assertEquals(BackRule.Step.CLOSE_GAME, BackRule.next(onChatPage = true, gameOpen = true))
    }

    // --- background grain ---

    @Test fun theGrainIsFaintAndTheSameEveryLaunch() {
        val a = GrainTile.pixels(); val b = GrainTile.pixels()
        assertEquals(GrainTile.SIZE * GrainTile.SIZE, a.size)
        assertEquals(a.toList(), b.toList())
        assertEquals(true, a.all { (it ushr 24) <= GrainTile.DARK_MAX })   // never more than ~9 % opaque
    }

    @Test fun theCrtLayerStaysReadable() {
        // Over text: scanlines may darken by at most 15 %, the colour stripes far less.
        assertEquals(true, CrtLook.SCANLINE_ALPHA <= 0.15f)
        assertEquals(true, CrtLook.GRILLE_ALPHA <= 0.06f)
        assertEquals(true, CrtLook.VIGNETTE_ALPHA <= 0.5f)
    }

    // --- photo viewer zoom ---

    @Test fun aPhotoZoomsBetweenFitAndSixTimes() {
        assertEquals(2f, ImageZoom.scale(1f, 2f), 0f)
        assertEquals(1f, ImageZoom.scale(1.2f, 0.5f), 0f)      // never smaller than the screen
        assertEquals(ImageZoom.MAX, ImageZoom.scale(5f, 3f), 0f)
    }

    @Test fun aZoomedPhotoCantBeDraggedOffScreen() {
        // 2x on a 1000 px screen: the picture is 2000 px, so it can move 500 px each way.
        assertEquals(500f, ImageZoom.clampPan(900f, 2f, 1000), 0f)
        assertEquals(-500f, ImageZoom.clampPan(-900f, 2f, 1000), 0f)
        assertEquals(120f, ImageZoom.clampPan(120f, 2f, 1000), 0f)
        assertEquals(0f, ImageZoom.clampPan(300f, 1f, 1000), 0f)  // not zoomed: no panning
    }

    // --- pinch-to-zoom text ---

    @Test fun pinchingOutMakesTheTextBiggerAndInMakesItSmaller() {
        // Twice as responsive as the fingers: spreading them 20 % grows the text 44 %.
        assertEquals(1.44f, ChatComfort.scaled(1f, 1.2f), 0.0001f)
        assertEquals(0.81f, ChatComfort.scaled(1f, 0.9f), 0.0001f)
    }

    @Test fun theTextSizeStaysWithinItsLimits() {
        assertEquals(ChatComfort.MAX_TEXT_SCALE, ChatComfort.scaled(2.8f, 3f), 0.0001f)
        assertEquals(ChatComfort.MIN_TEXT_SCALE, ChatComfort.scaled(0.8f, 0.2f), 0.0001f)
    }

    @Test fun manySmallPinchStepsAddUp() {
        var s = 1f
        repeat(5) { s = ChatComfort.scaled(s, 1.05f) }
        assertEquals(1.6289f, s, 0.001f)   // 1.05^10
    }

    @Test fun aBrokenOrOutOfRangeStoredSizeReadsAsTheSystemSize() {
        assertEquals(1f, ChatComfort.sanitize(Float.NaN), 0f)
        assertEquals(1f, ChatComfort.sanitize(0.1f), 0f)
        assertEquals(2.5f, ChatComfort.sanitize(2.5f), 0f)
        assertEquals(1f, ChatComfort.sanitize(9f), 0f)
        assertEquals(1.3f, ChatComfort.sanitize(1.3f), 0f)
    }
}
