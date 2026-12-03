package io.skwod.app

import android.Manifest
import org.junit.Assert.assertEquals
import org.junit.Test

class RecentMediaTest {
    @Test fun tappingPicksInOrderAndUnpicks() {
        assertEquals(listOf(1, 2), AttachRules.toggle(listOf(1), 2))
        assertEquals(listOf(2), AttachRules.toggle(listOf(1, 2), 1))
        val full = (1..AttachRules.MAX_PICKS).toList()
        assertEquals(full, AttachRules.toggle(full, 99))
        assertEquals(full - 3, AttachRules.toggle(full, 3))
    }

    @Test fun accessFollowsWhatThePhoneAllows() {
        fun at(sdk: Int, vararg g: String) = AttachRules.access(sdk) { it in g }
        assertEquals(AttachRules.Access.NONE, at(35))
        assertEquals(AttachRules.Access.ALL, at(35, Manifest.permission.READ_MEDIA_IMAGES, Manifest.permission.READ_MEDIA_VIDEO))
        assertEquals(AttachRules.Access.SOME, at(35, Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED))
        assertEquals(AttachRules.Access.SOME, at(33, Manifest.permission.READ_MEDIA_IMAGES))
        assertEquals(AttachRules.Access.ALL, at(30, Manifest.permission.READ_EXTERNAL_STORAGE))
        assertEquals(AttachRules.Access.NONE, at(30))
    }
}
