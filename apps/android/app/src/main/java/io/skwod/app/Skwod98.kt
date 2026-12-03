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
    var on by mutableStateOf(false)
    const val NAME = "Skwod '98"
    val Face = Color(0xFFC0C0C0)
    val Desktop = Color(0xFF008080)
    val Navy = Color(0xFF000080)
    val TitleEnd = Color(0xFF1084D0)
    val Shadow = Color(0xFF808080)
    val Dark = Color(0xFF0A0A0A)
    /** Faded text: never fainter than this on grey (unit-tested in Skwod98Test). */
    const val MIN_INK = 0.72f
    /** A bright status colour, darkened enough to read as text on grey; same colour when off. */
    fun tone(c: Color): Color = when (c) {
        Color(0xFFF87171) -> Color(0xFF9B0000)
        Color(0xFFFFA726), Color(0xFFFACC15), Color(0xFFFB923C) -> Color(0xFF6B3A00)
        Color(0xFF4ADE80) -> Color(0xFF004D00)
        else -> c
    }
}

/** Text and icons on an ordinary screen. */
val SkInk: Color get() = if (Skwod98.on) Color.Black else Color.White
/** Faded text and icons. */
fun inkA(alpha: Float): Color = if (Skwod98.on) Color.Black.copy(alpha = maxOf(alpha, Skwod98.MIN_INK)) else Color.White.copy(alpha = alpha)
/** Text and icons on a block of the accent colour. */
val SkOnAccent: Color get() = if (Skwod98.on) Color.White else Color.Black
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
    if (raised) { ring(0f, Color.White, Skwod98.Dark); ring(w, Color(0xFFDFDFDF), Skwod98.Shadow) }
    else { ring(0f, Skwod98.Shadow, Color.White); ring(w, Skwod98.Dark, Color(0xFFDFDFDF)) }
}

/** A conversation's white, sunken page; nothing in the usual look. */
fun Modifier.page98(): Modifier = if (Skwod98.on) background(Color.White).edge98(raised = false).padding(2.dp) else this

/** The strip at the top of the main window, with the squid and the name. Only in '98. */
@Composable
fun TitleStrip98(modifier: Modifier = Modifier) {
    if (!Skwod98.on) return
    Row(modifier.fillMaxWidth().padding(3.dp)
        .background(Brush.horizontalGradient(listOf(Skwod98.Navy, Skwod98.TitleEnd))).padding(horizontal = 6.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically) {
        androidx.compose.foundation.Image(rememberAppLogo(), null, Modifier.size(18.dp))
        Spacer(Modifier.width(6.dp))
        Text(Skwod98.NAME, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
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
    CompositionLocalProvider(LocalContentColor provides if (enabled) Color.Black else Skwod98.Shadow,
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

/** In '98 a switch is a check box. */
@Composable
fun Switch(checked: Boolean, onCheckedChange: ((Boolean) -> Unit)?, modifier: Modifier = Modifier, enabled: Boolean = true,
           colors: SwitchColors = SwitchDefaults.colors()) {
    if (!is98) { androidx.compose.material3.Switch(checked, onCheckedChange, modifier, enabled = enabled, colors = colors); return }
    Box(modifier.size(48.dp).toggleable(checked, enabled = enabled && onCheckedChange != null, role = Role.Switch) { onCheckedChange?.invoke(it) },
        contentAlignment = Alignment.Center) {
        Box(Modifier.size(24.dp).background(Color.White).edge98(raised = false), contentAlignment = Alignment.Center) {
            if (checked) Text("✓", color = Color.Black, fontSize = 16.sp, fontWeight = FontWeight.Black)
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
    val bar: @Composable (() -> Unit)? = if (!is98 || title == null) title else ({
        // White on the navy bar, whatever the title draws by default.
        CompositionLocalProvider(LocalContentColor provides Color.White,
            LocalTextStyle provides LocalTextStyle.current.copy(fontSize = 15.sp, fontWeight = FontWeight.Bold)) {
            Box(Modifier.fillMaxWidth().background(Brush.horizontalGradient(listOf(Skwod98.Navy, Skwod98.TitleEnd))).padding(horizontal = 8.dp, vertical = 6.dp)) { title() }
        }
    })
    androidx.compose.material3.AlertDialog(onDismissRequest, confirmButton, m, dismissButton, icon, bar, text, shape, containerColor, properties = properties)
}

/** The raised edge drawn over the content, for panels that paint their own background. */
fun Modifier.window98(): Modifier = drawWithContent { drawContent(); edges98(raised = true) }
