package io.skwod.app

import io.skwod.app.VideoRules.Bar
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ChatPinchVideoBarTest {
    @Test fun fullScreenAlwaysFitsInANarrowVideo() {
        assertEquals(Bar.FULL, VideoRules.barLayout(360f))      // full screen / wide video
        assertEquals(Bar.COMPACT, VideoRules.barLayout(240f))   // landscape video in the chat
        assertEquals(Bar.BUTTONS, VideoRules.barLayout(135f))   // 9:16 portrait video in the chat
        assertEquals(Bar.BUTTONS, VideoRules.barLayout(108f))   // tall screen recording
    }

    @Test fun videosDoNotLoadThemselvesOnMobileData() {
        assertTrue(MediaPreview.videoLoadsOnSight(1_000_000, cached = false, costly = false))
        assertFalse(MediaPreview.videoLoadsOnSight(1_000_000, cached = false, costly = true))
        assertTrue(MediaPreview.videoLoadsOnSight(1_000_000, cached = true, costly = true))
        assertFalse(MediaPreview.videoLoadsOnSight(31L * 1024 * 1024, cached = false, costly = false))
    }

    @Test fun aPinchCountsOnlyWhenItStartsOnTheConversation() {
        val a = floatArrayOf(0f, 100f, 1080f, 2000f)
        assertTrue(ChatPinch.inside(a, 500f, 1000f))
        assertFalse(ChatPinch.inside(a, 500f, 50f))      // the header
        assertFalse(ChatPinch.inside(a, 500f, 2100f))    // the message box
        assertFalse(ChatPinch.inside(null, 500f, 1000f)) // no chat on screen
    }
}

class AvatarScaleTest {
    @org.junit.Test fun thePictureFollowsTheTextSize() {
        org.junit.Assert.assertEquals(34, io.skwod.app.ChatComfort.avatarSize(1f))
        org.junit.Assert.assertEquals(68, io.skwod.app.ChatComfort.avatarSize(2f))
        org.junit.Assert.assertEquals(23, io.skwod.app.ChatComfort.avatarSize(0.7f))
        org.junit.Assert.assertEquals(96, io.skwod.app.ChatComfort.avatarSize(3f))   // capped
    }
}
