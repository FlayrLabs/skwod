package io.skwod.app

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/**
 * Copy a link or code ([SecureClipboard]: flagged sensitive, cleared after a minute) and show it:
 * the button reads "Copied" with a checkmark for about two seconds ([CopyFeedback]), with a light
 * haptic. No toast of our own — Android 13+ shows the system's, and the button says it anyway.
 * [compact]: an icon only (rows); otherwise "Copy" / "Copied".
 */
@Composable
fun CopyButton(value: String, compact: Boolean = false, modifier: Modifier = Modifier) {
    val ctx = LocalContext.current
    val haptic = LocalHapticFeedback.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(CopyFeedback.SHOWN_MS); copied = false } }
    val onClick = {
        SecureClipboard.copy(ctx, value)
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        copied = true
    }
    val icon = if (copied) Icons.Filled.Check else Icons.Filled.ContentCopy
    val tint = if (copied) skTone(Color(0xFF4ADE80)) else SkInk
    if (compact) {
        IconButton(onClick = onClick, modifier = modifier) { Icon(icon, if (copied) "Copied" else "Copy", tint = tint) }
    } else {
        OutlinedButton(onClick = onClick, modifier = modifier, shape = RoundedCornerShape(50)) {
            Icon(icon, null, tint = tint, modifier = Modifier.size(16.dp)); Spacer(Modifier.width(6.dp))
            Text(if (copied) "Copied" else "Copy", color = tint)
        }
    }
}

/** The dialog form of [CopyButton]: a text button whose [label] reads "Copied" for a moment. */
@Composable
fun CopyTextButton(value: String, label: String = "Copy") {
    val ctx = LocalContext.current
    val haptic = LocalHapticFeedback.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(CopyFeedback.SHOWN_MS); copied = false } }
    androidx.compose.material3.TextButton(onClick = {
        SecureClipboard.copy(ctx, value)
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        copied = true
    }) {
        if (copied) { Icon(Icons.Filled.Check, null, modifier = Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)) }
        Text(if (copied) "Copied" else label)
    }
}
