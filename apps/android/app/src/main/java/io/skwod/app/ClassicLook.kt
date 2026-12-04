package io.skwod.app

import android.os.Build
import android.view.WindowManager
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindowProvider

/**
 * Skwod Classic (Settings → Appearance → Theme): the iPhone app's default look, as an option next
 * to Skwod Android. Dark only; a near-black base with soft indigo, violet and teal glows in the
 * corners (the iPhone's `SkwodBackground`); frosted panels; white as the only accent; rounded
 * corners; the phone's own font, no monospace titles, scanlines or bevels.
 *
 * Frosted glass: dialogs blur what is behind them on Android 12 and later, where the phone allows
 * cross-window blur ([FrostBehind]); elsewhere the panels are see-through glass without the blur.
 */
object ClassicLook {
    /** The iPhone's base: rgb(0.055, 0.06, 0.085). */
    val Base = Color(0xFF0E0F16)
    // Dark, see-through slate (not white at low alpha): a screen that sets its own alpha on it stays dark.
    val CardGlass = Color(0xA6262838)
    val BarGlass = Color(0x14FFFFFF)
    val DialogGlass = Color(0xC41A1B26)
    val Link = Color(0xFF8AB4FF)
    val DialogShape = RoundedCornerShape(28.dp)
    /** How far the screen behind a dialog is blurred. */
    const val BLUR_DP = 24

    val Colors = darkColorScheme(
        primary = Color.White, onPrimary = Color.Black,
        primaryContainer = Color(0x33FFFFFF), onPrimaryContainer = Color.White,
        secondary = Color(0xFFB8B8B8), onSecondary = Color.Black,
        background = Base, onBackground = Color.White,
        surface = Color(0xFF161824), onSurface = Color.White,
        surfaceVariant = Color(0xA6262838), onSurfaceVariant = Color(0xFFD0D0D8),
        outline = Color(0x40FFFFFF), outlineVariant = Color(0x1FFFFFFF),
        surfaceContainerLowest = Base, surfaceContainerLow = CardGlass,
        surfaceContainer = DialogGlass, surfaceContainerHigh = DialogGlass, surfaceContainerHighest = DialogGlass,
    )

    val Shapes = Shapes(
        extraSmall = RoundedCornerShape(8.dp), small = RoundedCornerShape(10.dp), medium = RoundedCornerShape(14.dp),
        large = RoundedCornerShape(20.dp), extraLarge = RoundedCornerShape(28.dp),
    )

    /** The three glows: (colour, where as a fraction of the screen, radius in dp). From the iPhone's backdrop. */
    val glows = listOf(
        Triple(Color(0.30f, 0.32f, 0.62f, 0.38f), Offset(0f, 0f), 700f),
        Triple(Color(0.42f, 0.26f, 0.58f, 0.26f), Offset(1f, 1f), 760f),
        Triple(Color(0.18f, 0.36f, 0.48f, 0.18f), Offset(1f, 0.5f), 520f),
    )
}

/** The Skwod Classic backdrop. */
@Composable
fun ClassicBackdrop(modifier: Modifier = Modifier) {
    Box(modifier.fillMaxSize().background(ClassicLook.Base).drawBehind {
        for ((color, at, radiusDp) in ClassicLook.glows) {
            val c = Offset(size.width * at.x, size.height * at.y)
            drawRect(Brush.radialGradient(listOf(color, Color.Transparent), center = c, radius = radiusDp * density))
        }
    })
}

/** Call inside a dialog: on Android 12+ the screen behind it is blurred (frosted glass), if the phone allows it. */
@Composable
fun FrostBehind() {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
    val view = LocalView.current
    DisposableEffect(view) {
        val window = (view.parent as? DialogWindowProvider)?.window
        val wm = view.context.getSystemService(WindowManager::class.java)
        if (window != null && wm?.isCrossWindowBlurEnabled == true) {
            window.addFlags(WindowManager.LayoutParams.FLAG_BLUR_BEHIND)
            window.attributes = window.attributes.apply { blurBehindRadius = (ClassicLook.BLUR_DP * view.resources.displayMetrics.density).toInt() }
            window.setDimAmount(0.25f)
        }
        onDispose {}
    }
}

/** A corner: [android] in the Android looks, rounder ([classic]) in Skwod Classic. */
fun skCorner(android: androidx.compose.ui.unit.Dp, classic: androidx.compose.ui.unit.Dp) =
    RoundedCornerShape(if (Skwod98.classic) classic else android)
