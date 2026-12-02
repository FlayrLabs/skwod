package io.skwod.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RecoveryNoticeRuleTest {
    @Test fun theSameChangeIsNotAnnouncedAgainAfterARestart() {
        assertFalse(RecoveryNoticeRule.isNew("1796188090000", 1796188090000))
    }

    @Test fun aNewerChangeIsAnnounced() {
        assertTrue(RecoveryNoticeRule.isNew("1796188090000", 1796189000000))
    }

    @Test fun theFirstChangeEverIsAnnounced() {
        assertTrue(RecoveryNoticeRule.isNew(null, 1796188090000))
        assertTrue(RecoveryNoticeRule.isNew("garbage", 1796188090000))
    }
}
