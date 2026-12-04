package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClassicLookTest {
    @Test fun names() {
        assertEquals("Skwod Android", Look.USUAL.label)
        assertEquals("Skwod Classic", Look.CLASSIC.label)
        // The stored name of the Android look is unchanged, so nobody's choice moves.
        assertEquals(Look.USUAL, Look.of("USUAL"))
        assertEquals(Look.USUAL, Look.of(null))
    }
    @Test fun classicIsNot98() {
        val was = Skwod98.look
        try {
            Skwod98.look = Look.CLASSIC
            assertTrue(Skwod98.classic); assertFalse(Skwod98.on)
            Skwod98.look = Look.SKWOD98
            assertFalse(Skwod98.classic); assertTrue(Skwod98.on)
        } finally { Skwod98.look = was }
    }
}
