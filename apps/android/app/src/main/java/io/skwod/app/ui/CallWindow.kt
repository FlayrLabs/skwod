package io.skwod.app

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider

/**
 * The call's own window: exactly the display, drawn behind the system bars. Its content keeps clear
 * of them with [callInsets]. (A plain full-size dialog is laid out as tall as the display but sits
 * inside the bars, which cut the bottom row of buttons off.)
 */
@Composable
fun CallWindow(onDismiss: () -> Unit, content: @Composable () -> Unit) {
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        val view = LocalView.current
        DisposableEffect(view) {
            (view.parent as? DialogWindowProvider)?.window?.let { w ->
                w.setLayout(android.view.ViewGroup.LayoutParams.MATCH_PARENT, android.view.ViewGroup.LayoutParams.MATCH_PARENT)
                w.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(0xFF0A0A12.toInt()))
                androidx.core.view.WindowCompat.setDecorFitsSystemWindows(w, false)
                // A dialog's window is otherwise placed below the status bar while its content is laid
                // out as tall as the whole display: the bottom hung off the screen by that much.
                w.attributes = w.attributes.apply {
                    if (android.os.Build.VERSION.SDK_INT >= 30) { fitInsetsTypes = 0; fitInsetsSides = 0 }
                    if (android.os.Build.VERSION.SDK_INT >= 28) layoutInDisplayCutoutMode =
                        if (android.os.Build.VERSION.SDK_INT >= 30) android.view.WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
                        else android.view.WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
                }
                if (android.os.Build.VERSION.SDK_INT < 30) @Suppress("DEPRECATION") w.addFlags(android.view.WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN)
            }
            onDispose {}
        }
        // Minimized: the window stays (the call keeps running) but can't be seen, touched or focused,
        // so the app underneath works normally; back and taps go to it.
        val minimized = CallState.minimized.value
        DisposableEffect(view, minimized) {
            (view.parent as? DialogWindowProvider)?.window?.let { w ->
                val flags = android.view.WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or android.view.WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                if (minimized) { w.addFlags(flags); w.decorView.visibility = android.view.View.INVISIBLE }
                else { w.clearFlags(flags); w.decorView.visibility = android.view.View.VISIBLE }
            }
            onDispose {}
        }
        ClassicTheme(content)
    }
}

/** Clear of the status bar, the navigation bar or gesture strip, and the camera cutout. */
@Composable
fun Modifier.callInsets(): Modifier = windowInsetsPadding(WindowInsets.safeDrawing)

/** "In a call · tap to return": shown over the app while a call is minimized ([CallState.minimized]). */
@Composable
fun CallBar(modifier: Modifier = Modifier) {
    if (!CallState.active.value || !CallState.minimized.value) return
    androidx.compose.foundation.layout.Row(
        modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 4.dp)
            .background(Color(0xFF15803D), androidx.compose.foundation.shape.RoundedCornerShape(if (Skwod98.on) 0.dp else 14.dp))
            .clickable(onClickLabel = "Return to the call") { CallState.minimized.value = false }
            .padding(start = 14.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically) {
        androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.Filled.Call, null, tint = Color.White, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        androidx.compose.material3.Text("In a call · tap to return", color = Color.White, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
        androidx.compose.material3.IconButton(onClick = { CallState.requestHangup() }) {
            androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.Filled.CallEnd, "Hang up", tint = Color.White)
        }
    }
}
