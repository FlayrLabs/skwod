package io.skwod.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateBannerRuleTest {
    @Test fun aSwipedBannerStaysAwayUntilANewerBuild() {
        assertTrue(UpdateBannerRule.shows(5502, 0))
        assertFalse(UpdateBannerRule.shows(5502, 5502))
        assertTrue(UpdateBannerRule.shows(5503, 5502))
    }
}
