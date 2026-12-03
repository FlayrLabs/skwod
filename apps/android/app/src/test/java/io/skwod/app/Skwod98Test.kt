package io.skwod.app

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class Skwod98Test {
    @After fun off() { Skwod98.on = false }
    private fun contrast(a: Color, b: Color): Float {
        val x = a.compositeOver(b).luminance(); val y = b.luminance()
        return (maxOf(x, y) + 0.05f) / (minOf(x, y) + 0.05f)
    }

    @Test fun offIsTheUsualLook() {
        Skwod98.on = false
        assertEquals(Color.White, SkInk); assertEquals(Color(0xFF52D6E8), SkAccent); assertEquals(Color.Black, SkOnAccent)
        assertEquals(Color.White.copy(alpha = 0.4f), inkA(0.4f)); assertEquals(Color(0xFFF87171), skTone(Color(0xFFF87171)))
        assertEquals(Color(0xD9120F22), GlassCardTone); assertEquals(Color(0xF70D0B19), GlassDialogTone)
        assertEquals(Color(0xFF1B1B26), SkPopupOf(Color(0xFF1B1B26)))
    }

    @Test fun textReadsOnGreyAndOnWhite() {
        Skwod98.on = true
        val text = listOf(SkInk, inkA(0.3f), SkAccent, SkLink, SkAccentWash) +
            listOf(0xFFF87171, 0xFFFFA726, 0xFFFACC15, 0xFFFB923C, 0xFF4ADE80).map { skTone(Color(it)) } +
            listOf("online", "idle", "dnd", "offline").map { presenceColor(it) }
        for (bg in listOf(Skwod98.Face, Color.White)) for (c in text) assertTrue("$c on $bg ${contrast(c, bg)}", contrast(c, bg) >= 4.4f)
        assertTrue(contrast(SkOnAccent, SkAccent) >= 4.5f)
    }

    @Test fun itIsNamedSkwod98() = assertEquals("Skwod '98", Skwod98.NAME)
}
