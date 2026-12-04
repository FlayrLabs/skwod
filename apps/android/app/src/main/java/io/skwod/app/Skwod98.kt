package io.skwod.app

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.IconButtonColors
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.SwitchColors
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties

/**
 * Skwod '98 (Settings → Appearance): grey windows, navy title bars, teal desktop. Off by default,
 * switched live. Screens ask for [SkInk], [SkAccent] and friends, which answer for the look in use;
 * full-screen media and calls keep their dark look in both ([ClassicTheme]).
 */
object Skwod98 {
    /** Which look; set from Settings ([AppSettings.look]). */
    var look by mutableStateOf(Look.USUAL)
    /** Either '98. */
    val on: Boolean get() = look == Look.SKWOD98 || look == Look.DARK98
    /** Skwod Classic: the iPhone app's look ([ClassicLook]). */
    val classic: Boolean get() = look == Look.CLASSIC
    val dark: Boolean get() = look == Look.DARK98
    /** The name of the '98 in use. */
    val NAME: String get() = if (dark) Look.DARK98.label else Look.SKWOD98.label

    /** One set of '98 colours. Dark is the same windows in charcoal, never black. */
    class Palette(val face: Color, val page: Color, val desktop: Color, val titleStart: Color, val titleEnd: Color,
                  val light: Color, val light2: Color, val shadow: Color, val dark: Color, val ink: Color, val disabled: Color,
                  val accent: Color, val onAccent: Color, val link: Color, val quiet: Color, val inset: Color,
                  val danger: Color, val warn: Color, val good: Color)
    private val day = Palette(Color(0xFFC0C0C0), Color.White, Color(0xFF008080), Color(0xFF000080), Color(0xFF1084D0),
        Color.White, Color(0xFFDFDFDF), Color(0xFF808080), Color(0xFF0A0A0A), Color.Black, Color(0xFF808080),
        Color(0xFF000080), Color.White, Color(0xFF0000CC), Color(0xFF404040), Color(0xFFD4D0C8),
        Color(0xFF9B0000), Color(0xFF6B3A00), Color(0xFF004D00))
    private val night = Palette(Color(0xFF454545), Color(0xFF303030), Color(0xFF0F4A4A), Color(0xFF000060), Color(0xFF1A5C96),
        Color(0xFF8A8A8A), Color(0xFF666666), Color(0xFF2A2A2A), Color(0xFF101010), Color(0xFFEDEDED), Color(0xFF9A9A9A),
        Color(0xFF9CC8FF), Color.Black, Color(0xFF9CC8FF), Color(0xFFC4C4C4), Color(0xFF525252),
        Color(0xFFFFB0B0), Color(0xFFFFC870), Color(0xFF8CEBA8))
    val c: Palette get() = if (dark) night else day
    internal fun palette(dark: Boolean) = if (dark) night else day

    val Face: Color get() = c.face
    val Desktop: Color get() = c.desktop
    val Navy: Color get() = c.titleStart
    val TitleEnd: Color get() = c.titleEnd
    val Shadow: Color get() = c.shadow
    /** Faded text: never fainter than this (unit-tested in Skwod98Test). */
    const val MIN_INK = 0.72f
    /** A status colour that reads as text on this look's windows. */
    fun tone(k: Color): Color = when (k) {
        Color(0xFFF87171) -> c.danger
        Color(0xFFFFA726), Color(0xFFFACC15), Color(0xFFFB923C) -> c.warn
        Color(0xFF4ADE80) -> c.good
        else -> k
    }
}

/** Settings → Appearance → Theme. */
enum class Look(val label: String, val detail: String) {
    USUAL("Skwod Android", "The usual dark Android look."),
    CLASSIC("Skwod Classic", "Like the iPhone app: dark frosted glass, soft glows and white accents."),
    SKWOD98("Skwod '98", "Grey windows, navy title bars and a teal desktop."),
    DARK98("Skwod '98 Dark", "Skwod '98 with charcoal windows and a deep teal desktop.");
    companion object { fun of(name: String?): Look = entries.firstOrNull { it.name == name } ?: USUAL }
}

/** Text and icons on an ordinary screen. */
val SkInk: Color get() = if (Skwod98.on) Skwod98.c.ink else Color.White
/** Faded text and icons. */
fun inkA(alpha: Float): Color = if (Skwod98.on) Skwod98.c.ink.copy(alpha = maxOf(alpha, Skwod98.MIN_INK)) else Color.White.copy(alpha = alpha)
/** Text and icons on a button face (grey in either '98). */
val SkButtonInk: Color get() = if (Skwod98.on) Skwod98.c.ink else Color.Black
/** Text and icons on a block of the accent colour. */
val SkOnAccent: Color get() = if (Skwod98.on) Skwod98.c.onAccent else Color.Black
fun skTone(c: Color): Color = if (Skwod98.on) Skwod98.tone(c) else c
/** A floating panel's background. */
fun SkPopupOf(classic: Color): Color = if (Skwod98.on) Skwod98.Face else classic
fun skFace(classic: Color): Color = if (Skwod98.on) Skwod98.Face else classic

/** True inside a screen that keeps its dark look whatever the theme. */
val LocalClassic = staticCompositionLocalOf { false }
private val is98: Boolean @Composable get() = Skwod98.on && !LocalClassic.current

/** The two-pixel '98 edge: raised (buttons, windows) or sunken (fields, lists). */
fun Modifier.edge98(raised: Boolean = true): Modifier = drawBehind { edges98(raised) }

private fun DrawScope.edges98(raised: Boolean) {
    val w = 1.dp.toPx()
    fun ring(inset: Float, tl: Color, br: Color) {
        val r = size.width - inset; val b = size.height - inset
        drawRect(tl, Offset(inset, inset), Size(r - inset, w)); drawRect(tl, Offset(inset, inset), Size(w, b - inset))
        drawRect(br, Offset(inset, b - w), Size(r - inset, w)); drawRect(br, Offset(r - w, inset), Size(w, b - inset))
    }
    val c = Skwod98.c
    if (raised) { ring(0f, c.light, c.dark); ring(w, c.light2, c.shadow) }
    else { ring(0f, c.shadow, c.light); ring(w, c.dark, c.light2) }
}

/** A conversation's white, sunken page; nothing in the usual look. */
fun Modifier.page98(): Modifier = if (Skwod98.on) background(Skwod98.c.page).edge98(raised = false).padding(2.dp) else this

/** The strip at the top of the main window, with the squid and the name. Only in '98. */
@Composable
fun TitleStrip98(modifier: Modifier = Modifier) {
    if (!Skwod98.on) return
    Row(modifier.fillMaxWidth().padding(3.dp)
        .background(Brush.horizontalGradient(listOf(Skwod98.Navy, Skwod98.TitleEnd))).padding(horizontal = 6.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically) {
        androidx.compose.foundation.Image(rememberAppLogo(), null, Modifier.size(18.dp))
        Spacer(Modifier.width(6.dp))
        Text(Look.SKWOD98.label, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
    }
}

// --- Same names as Material's: files that star-import material3 get these. Off: exactly Material's. ---

@Composable
fun Button(onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, shape: Shape = ButtonDefaults.shape,
           colors: ButtonColors = ButtonDefaults.buttonColors(), border: BorderStroke? = null,
           contentPadding: PaddingValues = ButtonDefaults.ContentPadding, content: @Composable RowScope.() -> Unit) {
    if (!is98) { androidx.compose.material3.Button(onClick, modifier, enabled, shape, colors, border = border, contentPadding = contentPadding, content = content); return }
    val press = remember { MutableInteractionSource() }
    val down by press.collectIsPressedAsState()
    CompositionLocalProvider(LocalContentColor provides if (enabled) Skwod98.c.ink else Skwod98.c.disabled,
        LocalTextStyle provides androidx.compose.material3.MaterialTheme.typography.labelLarge) {
        Row(modifier.defaultMinSize(minWidth = 58.dp, minHeight = 44.dp).background(Skwod98.Face).edge98(raised = !down)
            .clickable(press, null, enabled = enabled, role = Role.Button, onClick = onClick).padding(contentPadding),
            horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically, content = content)
    }
}

@Composable
fun OutlinedButton(onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, shape: Shape = ButtonDefaults.outlinedShape,
                   colors: ButtonColors = ButtonDefaults.outlinedButtonColors(), border: BorderStroke? = null,
                   contentPadding: PaddingValues = ButtonDefaults.ContentPadding, content: @Composable RowScope.() -> Unit) {
    if (is98) Button(onClick, modifier, enabled, contentPadding = contentPadding, content = content)
    else androidx.compose.material3.OutlinedButton(onClick, modifier, enabled, shape, colors,
        border = border ?: ButtonDefaults.outlinedButtonBorder(enabled), contentPadding = contentPadding, content = content)
}

@Composable
fun FilledIconButton(onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, shape: Shape = IconButtonDefaults.filledShape,
                     colors: IconButtonColors = IconButtonDefaults.filledIconButtonColors(), content: @Composable () -> Unit) {
    if (!is98) { androidx.compose.material3.FilledIconButton(onClick, modifier, enabled, shape, colors, content = content); return }
    val press = remember { MutableInteractionSource() }
    val down by press.collectIsPressedAsState()
    Box(modifier.defaultMinSize(40.dp, 40.dp).background(Skwod98.Face).edge98(raised = !down)
        .clickable(press, null, enabled = enabled, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center) { Box(Modifier.alpha(if (enabled) 1f else 0.35f)) { content() } }
}

private val LocalDialogRow = staticCompositionLocalOf { false }

/** In '98 a dialog's OK and Cancel are raised boxes; anywhere else a text button stays text. */
@Composable
fun TextButton(onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, shape: Shape = ButtonDefaults.textShape,
               colors: ButtonColors = ButtonDefaults.textButtonColors(), contentPadding: PaddingValues = ButtonDefaults.TextButtonContentPadding,
               content: @Composable RowScope.() -> Unit) {
    if (is98 && LocalDialogRow.current) Button(onClick, modifier, enabled, contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp), content = content)
    else androidx.compose.material3.TextButton(onClick, modifier, enabled, shape, colors, contentPadding = contentPadding, content = content)
}

/** In '98 a switch is a check box. */
@Composable
fun Switch(checked: Boolean, onCheckedChange: ((Boolean) -> Unit)?, modifier: Modifier = Modifier, enabled: Boolean = true,
           colors: SwitchColors = SwitchDefaults.colors()) {
    if (!is98) { androidx.compose.material3.Switch(checked, onCheckedChange, modifier, enabled = enabled, colors = colors); return }
    Box(modifier.size(48.dp).toggleable(checked, enabled = enabled && onCheckedChange != null, role = Role.Switch) { onCheckedChange?.invoke(it) },
        contentAlignment = Alignment.Center) {
        Box(Modifier.size(24.dp).background(Skwod98.c.page).edge98(raised = false), contentAlignment = Alignment.Center) {
            if (checked) Text("✓", color = Skwod98.c.ink, fontSize = 16.sp, fontWeight = FontWeight.Black)
        }
    }
}

@Composable
fun AlertDialog(onDismissRequest: () -> Unit, confirmButton: @Composable () -> Unit, modifier: Modifier = Modifier,
                dismissButton: @Composable (() -> Unit)? = null, icon: @Composable (() -> Unit)? = null,
                title: @Composable (() -> Unit)? = null, text: @Composable (() -> Unit)? = null,
                shape: Shape = androidx.compose.material3.AlertDialogDefaults.shape,
                containerColor: Color = androidx.compose.material3.AlertDialogDefaults.containerColor,
                properties: DialogProperties = DialogProperties()) {
    val m = if (is98) modifier.window98() else modifier
    val glass = Skwod98.classic && !LocalClassic.current
    val bar: @Composable (() -> Unit)? = if (!is98 || title == null) title else ({
        // White on the navy bar, whatever the title draws by default.
        CompositionLocalProvider(LocalContentColor provides Color.White,
            LocalTextStyle provides LocalTextStyle.current.copy(fontSize = 15.sp, fontWeight = FontWeight.Bold)) {
            Box(Modifier.fillMaxWidth().background(Brush.horizontalGradient(listOf(Skwod98.Navy, Skwod98.TitleEnd))).padding(horizontal = 8.dp, vertical = 6.dp)) { title() }
        }
    })
    // Only the bottom row's buttons get the raised box; links in the text stay plain.
    fun boxed(b: @Composable () -> Unit): @Composable () -> Unit = { CompositionLocalProvider(LocalDialogRow provides true, content = b) }
    // Skwod Classic: frosted glass — what is behind the dialog is blurred (Android 12+, where the phone allows it).
    val body: (@Composable () -> Unit)? = if (!glass) text else ({ FrostBehind(); text?.invoke() })
    androidx.compose.material3.AlertDialog(onDismissRequest, boxed(confirmButton), m, dismissButton?.let { boxed(it) }, icon, bar, body,
        if (glass) ClassicLook.DialogShape else shape, if (glass) ClassicLook.DialogGlass else containerColor, properties = properties)
}

/** The raised edge drawn over the content, for panels that paint their own background. */
fun Modifier.window98(): Modifier = drawWithContent { drawContent(); edges98(raised = true) }
