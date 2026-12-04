package io.skwod.app

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.abs

// Brand palette — deep-space background, MONOCHROME white accent (matches the iOS "Liquid Glass"
// look: the frosted material carries the depth, not a brand color). `SkAccent` is the app-wide
// accent; `SkAccentWash` a softer neutral for secondary accents.
// Android maintainer: darker and crisper, with a quiet '90s-tech palette taken from the app logo —
// the logo's indigo-black for the base, its cyan as a soft phosphor accent, its blue for depth.
private val Bg = Color(0xFF08070F)
private val SurfaceGlass = Color(0xFF100E1C)
/** Logo cyan, softened (CRT phosphor rather than neon): buttons, links, the send button. */
val SkCyan = Color(0xFF52D6E8)
/** The accent in the look in use: the cyan, or navy in Skwod '98. */
val SkAccent: Color get() = if (Skwod98.on) Skwod98.c.accent else if (Skwod98.classic) Color.White else SkCyan
/** Logo blue: the far end of the accent hairline, and quiet depth in the backdrop. */
/** Accent on a title bar. */
val SkOnTitle: Color get() = if (Skwod98.on || Skwod98.classic) Color.White else SkCyan
val SkAccentBlue = Color(0xFF2F62E8)
/** Links in messages: the accent, so a link never reads as the white text around it. */
val SkLink: Color get() = if (Skwod98.on) Skwod98.c.link else if (Skwod98.classic) ClassicLook.Link else SkCyan
val SkAccentWash: Color get() = if (Skwod98.on) Skwod98.c.quiet else Color(0.72f, 0.72f, 0.72f)

// Frosted-glass surface tones (translucent — the backdrop's glow shows through, like iOS material).
/** Cards / rows floating on the backdrop. */
val GlassCardDark = Color(0xD9120F22)
val GlassCardTone: Color get() = if (Skwod98.on) Skwod98.Face else if (Skwod98.classic) ClassicLook.CardGlass else GlassCardDark
/** Dialogs / popups — denser so text stays crisp, still lets the glow bleed through. */
private val GlassDialogDark = Color(0xF70D0B19)
val GlassDialogTone: Color get() = if (Skwod98.on) Skwod98.Face else if (Skwod98.classic) ClassicLook.DialogGlass else GlassDialogDark

private val SkwodColors = darkColorScheme(
    primary = SkCyan,
    onPrimary = Color.Black,
    background = Bg,
    surface = SurfaceGlass,
    onSurface = Color.White,
    onBackground = Color.White,
    secondary = Color(0.72f, 0.72f, 0.72f),
    // AlertDialogs, menus, and sheets draw from the container roles — glass tones so every popup
    // reads as frosted glass over the backdrop instead of an opaque Material panel.
    surfaceContainer = GlassDialogDark,
    surfaceContainerHigh = GlassDialogDark,
    surfaceContainerHighest = GlassDialogDark,
    surfaceContainerLow = GlassCardDark,
)

private fun scheme98(dark: Boolean) = Skwod98.palette(dark).let { c ->
    (if (dark) darkColorScheme() else lightColorScheme()).copy(
        primary = c.accent, onPrimary = c.onAccent, primaryContainer = c.accent, onPrimaryContainer = c.onAccent,
        secondary = c.quiet, onSecondary = c.onAccent, secondaryContainer = c.accent, onSecondaryContainer = c.onAccent,
        tertiary = c.desktop, background = c.face, onBackground = c.ink, surface = c.face, onSurface = c.ink,
        surfaceVariant = c.inset, onSurfaceVariant = if (dark) c.ink else Color(0xFF202020), surfaceTint = c.face,
        outline = if (dark) Color(0xFFA0A0A0) else Color(0xFF505050), outlineVariant = if (dark) c.light2 else c.shadow, error = c.danger,
        surfaceContainerLowest = c.page, surfaceContainerLow = c.face, surfaceContainer = c.face,
        surfaceContainerHigh = c.face, surfaceContainerHighest = c.inset)
}
private val Day98 = scheme98(false)
private val Dark98 = scheme98(true)

/** Square corners everywhere Material draws a shape (dialogs, menus, cards, fields): '90s windows. */
private val SkwodShapes = Shapes(
    extraSmall = RoundedCornerShape(1.dp),
    small = RoundedCornerShape(2.dp),
    medium = RoundedCornerShape(3.dp),
    large = RoundedCornerShape(4.dp),
    extraLarge = RoundedCornerShape(5.dp),
)

/**
 * The "terminal" face: the system monospace — crisp at every size, so it sits next to the clean
 * message text without the mismatch a pixel font had. Titles and times only.
 */
val PixelFont: androidx.compose.ui.text.font.FontFamily get() = if (Skwod98.classic) androidx.compose.ui.text.font.FontFamily.Default else androidx.compose.ui.text.font.FontFamily.Monospace

/** Message text, labels and buttons stay in the system font; screen and chat titles are monospace. */
private val SkwodType = Typography().let { t ->
    fun mono(s: androidx.compose.ui.text.TextStyle) = s.copy(fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace, letterSpacing = 0.sp)
    t.copy(
        headlineSmall = mono(t.headlineSmall),
        titleLarge = mono(t.titleLarge),
        titleMedium = mono(t.titleMedium),
    )
}

/** A Windows-95-style bevel: light top/left and dark bottom/right edges (raised), or the reverse (pressed in). */
fun Modifier.bevel(raised: Boolean = true, width: androidx.compose.ui.unit.Dp = 1.dp): Modifier = if (Skwod98.on) edge98(raised) else if (Skwod98.classic) this else this.drawBehind {
    val w = width.toPx()
    val light = Color.White.copy(alpha = 0.18f); val dark = Color.Black.copy(alpha = 0.6f)
    val tl = if (raised) light else dark; val br = if (raised) dark else light
    drawRect(tl, size = androidx.compose.ui.geometry.Size(size.width, w))
    drawRect(tl, size = androidx.compose.ui.geometry.Size(w, size.height))
    drawRect(br, topLeft = androidx.compose.ui.geometry.Offset(0f, size.height - w), size = androidx.compose.ui.geometry.Size(size.width, w))
    drawRect(br, topLeft = androidx.compose.ui.geometry.Offset(size.width - w, 0f), size = androidx.compose.ui.geometry.Size(w, size.height))
}

/** An old-OS window title bar in the logo's blue, fading out, with a raised bevel. */
fun Modifier.titleBar(): Modifier = if (Skwod98.on) this.padding(3.dp)
    .background(Brush.horizontalGradient(listOf(Skwod98.Navy, Skwod98.TitleEnd)))
else if (Skwod98.classic) this.background(ClassicLook.BarGlass)
else this
    .background(Brush.horizontalGradient(listOf(SkAccentBlue.copy(alpha = 0.38f), SkAccentBlue.copy(alpha = 0.12f), Color.Transparent)))
    .bevel(raised = true)

@Composable
fun SkwodTheme(content: @Composable () -> Unit) {
    AppSettings.get(androidx.compose.ui.platform.LocalContext.current)   // loads the chosen look
    if (Skwod98.on) MaterialTheme(colorScheme = if (Skwod98.dark) Dark98 else Day98, typography = Type98, shapes = Shapes98, content = content)
    else if (Skwod98.classic) MaterialTheme(colorScheme = ClassicLook.Colors, typography = Typography(), shapes = ClassicLook.Shapes, content = content)
    else MaterialTheme(colorScheme = SkwodColors, typography = SkwodType, shapes = SkwodShapes, content = content)
}

/** The usual dark look, whatever the theme: calls and the photo and story editors. */
@Composable
fun ClassicTheme(content: @Composable () -> Unit) {
    androidx.compose.runtime.CompositionLocalProvider(LocalClassic provides true, LocalContentColor provides Color.White) {
        MaterialTheme(colorScheme = SkwodColors, typography = SkwodType, shapes = SkwodShapes, content = content)
    }
}

private val Shapes98 = RoundedCornerShape(0.dp).let { Shapes(it, it, it, it, it) }
private val Type98 = Typography().let { t ->
    t.copy(headlineSmall = t.headlineSmall.copy(fontWeight = FontWeight.Bold, fontSize = 18.sp),
        titleLarge = t.titleLarge.copy(fontWeight = FontWeight.Bold, fontSize = 18.sp), titleMedium = t.titleMedium.copy(fontWeight = FontWeight.Bold))
}

/**
 * The app-wide frosted-glass backdrop, mirroring iOS `SkwodBackground`: a deep base with indigo /
 * violet radial glows under a soft white sheen. Every screen renders over this, and surfaces above
 * it use translucent washes — the Android take on the Liquid Glass look (no real blur-behind on
 * this API level, so the glass is simulated with translucency over the glows).
 */
@Composable
fun SkwodBackground(modifier: Modifier = Modifier) {
    if (Skwod98.on) { Box(modifier.fillMaxSize().background(Skwod98.Desktop)); return }
    if (Skwod98.classic && !LocalClassic.current) { ClassicBackdrop(modifier); return }
    val crt = AppSettings.get(androidx.compose.ui.platform.LocalContext.current).crtLook
    Box(
        modifier.fillMaxSize().background(Bg)
            .background(
                Brush.radialGradient(
                    colors = listOf(Color(0x262060F0), Color.Transparent),
                    center = androidx.compose.ui.geometry.Offset(0f, 0f), radius = 1500f
                )
            )
            .background(
                Brush.radialGradient(
                    colors = listOf(Color(0x1200C8F0), Color.Transparent),
                    center = androidx.compose.ui.geometry.Offset(1100f, 2200f), radius = 1600f
                )
            )
            .background(
                Brush.verticalGradient(
                    colors = listOf(Color(0x08FFFFFF), Color.Transparent, Color(0x66000000))
                )
            )
            // Fine film grain / dither, tiled from one small generated tile (drawn once, cheap).
            .then(if (crt) Modifier.background(GrainBrush) else Modifier)
            // Faint CRT scanlines: texture you feel more than see.
            .drawBehind {
                if (!crt) return@drawBehind
                val step = 3.dp.toPx()
                var y = 0f
                while (y < size.height) {
                    drawLine(Color(0x11000000), androidx.compose.ui.geometry.Offset(0f, y),
                        androidx.compose.ui.geometry.Offset(size.width, y), strokeWidth = 1f)
                    y += step
                }
            }
    )
}

/** A 1 px hairline in the logo's cyan → blue, under a screen's header. */
@Composable
fun AccentHairline(modifier: Modifier = Modifier) {
    if (Skwod98.on) {
        Column(modifier.fillMaxWidth()) {
            Box(Modifier.fillMaxWidth().height(1.dp).background(Skwod98.c.shadow)); Box(Modifier.fillMaxWidth().height(1.dp).background(Skwod98.c.light))
        }
        return
    }
    if (Skwod98.classic) { Box(modifier.fillMaxWidth().height(1.dp).background(Color.White.copy(alpha = 0.08f))); return }
    Box(modifier.fillMaxWidth().height(1.dp).background(
        Brush.horizontalGradient(listOf(SkAccent.copy(alpha = 0.55f), SkAccentBlue.copy(alpha = 0.35f), Color.Transparent))))
}

/** Wraps screen content over the frosted backdrop — the standard screen container. */
@Composable
fun GlassScreen(content: @Composable BoxScope.() -> Unit) {
    Box(Modifier.fillMaxSize()) {
        SkwodBackground()
        content()
    }
}

/**
 * Deterministic MONOCHROME shade from a string (avatars, server tiles) — a neutral gray whose
 * lightness varies per name, so avatars stay distinguishable without any color. Mirrors iOS
 * `Color.seeded` (djb2 hash → white 0.34–0.75).
 */
fun seededColor(seed: String): Color {
    var h = 5381
    for (b in seed.toByteArray()) h = (h shl 5) + h + b.toInt()
    val shade = 0.34f + ((h % 42 + 42) % 42) / 100f
    return Color(shade, shade, shade)
}

/** A soft rounded "glass" card on the deep background. */
@Composable
fun GlassCard(content: @Composable ColumnScope.() -> Unit) {
    Surface(
        color = GlassCardTone,
        shape = RoundedCornerShape(if (Skwod98.on) 0.dp else if (Skwod98.classic) 16.dp else 8.dp),
        modifier = if (Skwod98.on) Modifier.fillMaxWidth().window98() else Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(16.dp), content = content)
    }
}

/** Title used in screen headers. */
@Composable
fun ScreenTitle(text: String, subtitle: String? = null) {
    Column {
        Text(text, color = SkInk, fontSize = 26.sp, fontWeight = FontWeight.Bold, fontFamily = PixelFont)
        if (subtitle != null) Text(subtitle, color = inkA(0.55f), fontSize = 14.sp)
    }
}

/**
 * The app's (adaptive) squid icon rasterized to an ImageBitmap — the brand logo, used as the home
 * rail tile and the auth header, matching iOS's `SkwodLogoTile` (the one splash of color).
 */
@Composable
fun rememberAppLogo(): androidx.compose.ui.graphics.ImageBitmap {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    return androidx.compose.runtime.remember {
        val d = ctx.packageManager.getApplicationIcon(ctx.packageName)
        val bmp = android.graphics.Bitmap.createBitmap(144, 144, android.graphics.Bitmap.Config.ARGB_8888)
        d.setBounds(0, 0, 144, 144); d.draw(android.graphics.Canvas(bmp))
        bmp.asImageBitmap()
    }
}

/** Presence palette + labels shared by the you-bar and status menus (mirrors iOS PresenceStyle).
 *  Green = available, yellow = away, red = Do Not Disturb only; grey = offline, or not known now
 *  (the dot is always shown). */
fun presenceColor(status: String): Color = when (status) {
    "online" -> skTone(Color(0xFF4ADE80))
    "idle" -> skTone(Color(0xFFFACC15))
    "dnd" -> skTone(Color(0xFFF87171))
    else -> if (Skwod98.on) Skwod98.c.quiet else Color(0xFF8E8E93)
}

fun presenceLabel(status: String): String = when (status) {
    "online" -> "Online"
    "idle" -> "Idle"
    "dnd" -> "Do Not Disturb"
    else -> "Invisible"   // "offline" from your own perspective reads as Invisible (matches iOS)
}

/** A circular monogram avatar. */
@Composable
fun Monogram(name: String, size: Int = 46) {
    Box(
        Modifier.size(size.dp).clip(RoundedCornerShape(50)).background(seededColor(name)),
        contentAlignment = Alignment.Center
    ) {
        Text(name.firstOrNull()?.uppercaseChar()?.toString() ?: "?", color = Color.White, fontWeight = FontWeight.Bold)
    }
}

/** A circular avatar: the E2EE image if we hold one for `key`, else the seeded monogram fallback.
 *  Drop-in replacement for Monogram at profile/member/DM sites. */
@Composable
fun AvatarImage(key: String?, name: String, size: Int = 46) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val model = remember { AppModel.get(ctx) }
    val map by model.avatars.images   // read the state so we recompose when it changes
    val bmp = key?.let { if (map.containsKey(it)) model.avatars.bitmap(it) else null }
    if (bmp != null) {
        androidx.compose.foundation.Image(
            bmp.asImageBitmap(), name,
            Modifier.size(size.dp).clip(RoundedCornerShape(50)),
            contentScale = androidx.compose.ui.layout.ContentScale.Crop
        )
    } else Monogram(name, size)
}

/** A rounded-square avatar for server/skwod rail tiles. */
@Composable
fun AvatarTile(key: String?, name: String, size: Int = 48, corner: Int = 3) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val model = remember { AppModel.get(ctx) }
    val map by model.avatars.images
    val bmp = key?.let { if (map.containsKey(it)) model.avatars.bitmap(it) else null }
    Box(Modifier.size(size.dp).clip(RoundedCornerShape(corner.dp)), contentAlignment = Alignment.Center) {
        if (bmp != null) {
            androidx.compose.foundation.Image(
                bmp.asImageBitmap(), name, Modifier.size(size.dp),
                contentScale = androidx.compose.ui.layout.ContentScale.Crop
            )
        } else {
            Box(Modifier.size(size.dp).background(seededColor(name)), contentAlignment = Alignment.Center) {
                Text(name.firstOrNull()?.uppercaseChar()?.toString() ?: "?", color = Color.White, fontWeight = FontWeight.Bold)
            }
        }
    }
}

/** Grain strength knobs (unit-tested in ChatComfortTest via [GrainTile.pixels]). */
object GrainTile {
    const val SIZE = 96
    /** Per-pixel alpha range, out of 255: light specks and dark specks, both barely there. */
    const val LIGHT_MAX = 26
    const val DARK_MAX = 40
    /** Deterministic (same grain every launch), so it never "crawls" between screens. */
    fun pixels(seed: Long = 0x5C0DL): IntArray {
        val r = java.util.Random(seed)
        return IntArray(SIZE * SIZE) {
            val v = r.nextInt(100)
            when {
                v < 24 -> (r.nextInt(LIGHT_MAX + 1) shl 24) or 0xC8F0FF   // faint cyan-white speck
                v < 58 -> (r.nextInt(DARK_MAX + 1) shl 24)                // faint dark speck
                else -> 0
            }
        }
    }
}

/** The grain as a repeating brush. */
private val GrainBrush: Brush by lazy {
    val bmp = android.graphics.Bitmap.createBitmap(GrainTile.pixels(), GrainTile.SIZE, GrainTile.SIZE, android.graphics.Bitmap.Config.ARGB_8888)
    androidx.compose.ui.graphics.ShaderBrush(androidx.compose.ui.graphics.ImageShader(bmp.asImageBitmap(),
        androidx.compose.ui.graphics.TileMode.Repeated, androidx.compose.ui.graphics.TileMode.Repeated))
}

/** How strong the CRT layer over the whole app is (unit-tested in ChatComfortTest). */
object CrtLook {
    /** Scanline darkness over everything, text included: visible, never in the way of reading. */
    const val SCANLINE_ALPHA = 0.10f
    /** Lines repeat every this many dp. */
    const val SCANLINE_DP = 3
    /** The red / green / blue phosphor stripes. */
    const val GRILLE_ALPHA = 0.035f
    /** How dark the very corners get. */
    const val VIGNETTE_ALPHA = 0.42f
}

/**
 * The analogue-display layer, drawn ON TOP of every screen: scanlines, an RGB phosphor grille and
 * a vignette. Draw-only (touches pass straight through) and built from one small repeating tile.
 */
@androidx.compose.runtime.Composable
fun Modifier.analogScreen(): Modifier {
    // Preferences → "CRT screen effect" off: nothing drawn.
    if (!AppSettings.get(androidx.compose.ui.platform.LocalContext.current).crtLook) return this
    val d = androidx.compose.ui.platform.LocalDensity.current
    val brush = androidx.compose.runtime.remember(d.density) {
        val h = (CrtLook.SCANLINE_DP * d.density).toInt().coerceAtLeast(2)
        val w = 3
        val px = IntArray(w * h) { i ->
            val x = i % w; val y = i / w
            if (y == 0 || (h >= 6 && y == 1)) (((CrtLook.SCANLINE_ALPHA * 255).toInt()) shl 24)          // the dark line
            else {
                val a = (CrtLook.GRILLE_ALPHA * 255).toInt() shl 24
                a or when (x) { 0 -> 0xFF2020; 1 -> 0x20FF20; else -> 0x2040FF }                         // R G B stripes
            }
        }
        val bmp = android.graphics.Bitmap.createBitmap(px, w, h, android.graphics.Bitmap.Config.ARGB_8888)
        androidx.compose.ui.graphics.ShaderBrush(androidx.compose.ui.graphics.ImageShader(bmp.asImageBitmap(),
            androidx.compose.ui.graphics.TileMode.Repeated, androidx.compose.ui.graphics.TileMode.Repeated))
    }
    return this.drawWithContent {
        drawContent()
        drawRect(brush)
        drawRect(Brush.radialGradient(
            0.55f to Color.Transparent, 1f to Color.Black.copy(alpha = CrtLook.VIGNETTE_ALPHA),
            center = center, radius = size.maxDimension * 0.72f))
    }
}
