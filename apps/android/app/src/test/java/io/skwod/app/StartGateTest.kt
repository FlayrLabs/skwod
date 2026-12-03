package io.skwod.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StartGateTest {
    @Test fun aStopBeforeTheStartArrivesWaitsForIt() {
        val g = StartGate(); g.asked()
        assertFalse(g.mayStop()); assertTrue(g.delivered()); assertTrue(g.mayStop())
    }
    @Test fun aNewerStartTakesTheStopBack() {
        val g = StartGate(); g.asked(); g.mayStop(); g.asked()
        assertFalse(g.delivered()); assertFalse(g.delivered())
    }
    @Test fun itIsHeldUntilTheLastStart() {
        val g = StartGate(); g.asked(); g.asked(); assertFalse(g.mayStop())
        assertFalse(g.delivered()); assertTrue(g.delivered())
    }
    @Test fun aRefusedStartHoldsNothing() { val g = StartGate(); g.asked(); g.refused(); assertTrue(g.mayStop()) }
}
