package io.skwod.app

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
        ClassicTheme(content)
    }
}

/** Clear of the status bar, the navigation bar or gesture strip, and the camera cutout. */
@Composable
fun Modifier.callInsets(): Modifier = windowInsetsPadding(WindowInsets.safeDrawing)
