package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Test

class ChessSeatsTest {
    @Test fun takenSeatsAreShownAsTheyAre() {
        assertEquals(ChessSeats("me", "x"), ChessSeats.of("me", "x", "me", true))
        assertEquals(ChessSeats("x", "y"), ChessSeats.of("x", "y", "me", null))
        assertEquals(ChessSeats(null, "me"), ChessSeats.of(null, "me", "me", true))
    }
    @Test fun anOpenSeatIsMineUntilSomeoneMoves() {
        assertEquals(ChessSeats("me", null), ChessSeats.of(null, null, "me", true))
        assertEquals(ChessSeats("x", "me"), ChessSeats.of("x", null, "me", false))
    }
    @Test fun blackIsBlack() {
        assertEquals(false, ChessSeats.mine("x", "me", "me"))
        assertEquals(true, ChessSeats.mine("me", "x", "me"))
        assertEquals(null, ChessSeats.mine("x", "y", "me"))
    }
    @Test fun noChannelNoSeats() { assertEquals(ChessSeats(null, null), ChessSeats.of(null, null, null, null)) }
}
