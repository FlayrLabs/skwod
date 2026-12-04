package io.skwod.app

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class Skwod98Test {
    @After fun off() { Skwod98.look = Look.USUAL }
    private fun contrast(a: Color, b: Color): Float {
        val x = a.compositeOver(b).luminance(); val y = b.luminance()
        return (maxOf(x, y) + 0.05f) / (minOf(x, y) + 0.05f)
    }

    @Test fun offIsTheUsualLook() {
        Skwod98.look = Look.USUAL
        assertEquals(Color.White, SkInk); assertEquals(Color(0xFF52D6E8), SkAccent); assertEquals(Color.Black, SkOnAccent)
        assertEquals(Color.White.copy(alpha = 0.4f), inkA(0.4f)); assertEquals(Color(0xFFF87171), skTone(Color(0xFFF87171)))
        assertEquals(Color(0xD9120F22), GlassCardTone); assertEquals(Color(0xF70D0B19), GlassDialogTone)
        assertEquals(Color(0xFF1B1B26), SkPopupOf(Color(0xFF1B1B26)))
    }

    @Test fun textReadsOnGreyAndOnWhite() {
        for (look in listOf(Look.SKWOD98, Look.DARK98)) {
        Skwod98.look = look
        val text = listOf(SkInk, inkA(0.3f), SkAccent, SkLink, SkAccentWash) +
            listOf(0xFFF87171, 0xFFFFA726, 0xFFFACC15, 0xFFFB923C, 0xFF4ADE80).map { skTone(Color(it)) } +
            listOf("online", "idle", "dnd", "offline").map { presenceColor(it) }
        for (bg in listOf(Skwod98.Face, Skwod98.c.page)) for (c in text) assertTrue("$c on $bg ${contrast(c, bg)}", contrast(c, bg) >= 4.4f)
        assertTrue(contrast(SkOnAccent, SkAccent) >= 4.5f)
        assertTrue(contrast(SkButtonInk, Skwod98.Face) >= 4.5f)
        for (bar in listOf(Skwod98.Navy, Skwod98.TitleEnd)) assertTrue("$look title", contrast(Color.White, bar) >= 3.5f)
        }
    }

    @Test fun itIsNamedSkwod98() = assertEquals(listOf("Skwod Android", "Skwod Classic", "Skwod '98", "Skwod '98 Dark"), Look.entries.map { it.label })

    @Test fun darkIsCharcoalNotBlackAndStillTheSameWindows() {
        val d = Skwod98.palette(true)
        for (c in listOf(d.face, d.page, d.desktop)) assertTrue(c.luminance() > 0.02f)
        assertTrue(d.face.luminance() < Skwod98.palette(false).face.luminance())
    }

    @Test fun anUnknownStoredThemeIsTheUsualOne() = assertEquals(Look.USUAL, Look.of("gone"))
}
