package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SeenNoticesTest {
    @Test fun readingAChatClearsItsNotificationOnly() {
        val t = SeenNotices.topics("channel:a")
        assertTrue("channel:a" in t); assertFalse("channel:b" in t)
    }
    @Test fun aDirectChatAlsoClearsItsInvitation() = assertTrue("group-invite:x" in SeenNotices.topics("dm:x"))
    @Test fun theListClearsOnlyTheOnesThatNameNoChat() =
        assertEquals(listOf(NotifyPolicy.GENERIC_TOPIC, "push", "rings"), SeenNotices.topics(null))
    @Test fun noIdIsShared() = assertEquals(0, SeenNotices.topics("dm:x").groupBy { it.hashCode() }.count { it.value.size > 1 })
}
