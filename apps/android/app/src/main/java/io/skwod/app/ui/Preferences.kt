package io.skwod.app

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog

/**
 * Preferences (Android maintainer's menu): how the app looks on this phone.
 * Opened from the you-bar menu → "Preferences".
 */
@Composable
fun PreferencesDialog(onClose: () -> Unit) {
    val ctx = LocalContext.current
    val settings = AppSettings.get(ctx)
    Dialog(onDismissRequest = onClose) {
        Surface(color = GlassDialogTone, shape = RoundedCornerShape(6.dp)) {
            Column(Modifier.padding(20.dp)) {
                Text("Preferences", color = Color.White, style = MaterialTheme.typography.titleLarge)
                AccentHairline(Modifier.padding(top = 8.dp, bottom = 12.dp))

                PreferenceSwitch(
                    title = "Blob emoji",
                    detail = "Show emoji as Google's classic blobs. Only on this phone — everyone else sees their own emoji. Emoji newer than 2022 stay in the phone's style.",
                    checked = settings.blobEmoji,
                    onChange = { settings.blobEmoji = it },
                )
                if (EmojiRestartRule.needed(EmojiStyle.applied, settings.blobEmoji)) {
                    Row(Modifier.fillMaxWidth().padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Restart Skwod to switch emoji.", color = Color.White.copy(alpha = 0.6f),
                            style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                        TextButton(onClick = { EmojiStyle.restartApp(ctx) }) { Text("Restart now", color = SkAccent) }
                    }
                }
                HorizontalDivider(Modifier.padding(vertical = 10.dp), color = Color.White.copy(alpha = 0.08f))
                PreferenceSwitch(
                    title = "CRT screen effect",
                    detail = "Scanlines, phosphor stripes, a soft vignette and grain, like an old analogue display.",
                    checked = settings.crtLook,
                    onChange = { settings.crtLook = it },
                )
                // Only on a phone that can use it (an FCM build, a gateway, Google Play services).
                if (FcmPush.available(ctx)) {
                    HorizontalDivider(Modifier.padding(vertical = 10.dp), color = Color.White.copy(alpha = 0.08f))
                    var push by remember { mutableStateOf(settings.fcmPush) }
                    PreferenceSwitch(
                        title = "Push through Google (FCM)",
                        detail = "Google sees when your phone is woken, never the content or the sender. Off: Skwod stays connected itself, with its notification.",
                        checked = push,
                        onChange = { v ->
                            push = v; settings.fcmPush = v
                            AppModel.get(ctx).launchIO { if (v) FcmPush.ensure(ctx) else FcmPush.disable(ctx) }
                        },
                    )
                }
                HorizontalDivider(Modifier.padding(vertical = 10.dp), color = Color.White.copy(alpha = 0.08f))
                Text("\"Skwod connected\" notification", color = Color.White, style = MaterialTheme.typography.bodyLarge)
                Text("Android makes Skwod show it to stay connected in the background (that's how messages and calls reach you). You can hide it: turn off this one category, and Skwod keeps working.",
                    color = Color.White.copy(alpha = 0.55f), style = MaterialTheme.typography.bodySmall)
                TextButton(onClick = { openChannelSettings(ctx, Notifications.CHANNEL_CONNECTION) }) { Text("Hide it…", color = SkAccent) }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth()) {
                    Spacer(Modifier.weight(1f))
                    TextButton(onClick = onClose) { Text("Done", color = SkAccent) }
                }
            }
        }
    }
}

@Composable
private fun PreferenceSwitch(title: String, detail: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, color = Color.White, style = MaterialTheme.typography.bodyLarge)
            Text(detail, color = Color.White.copy(alpha = 0.55f), style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = onChange,
            colors = SwitchDefaults.colors(checkedTrackColor = SkAccentBlue, checkedThumbColor = SkAccent))
    }
}

/** Android's settings page for one of Skwod's notification categories. */
private fun openChannelSettings(ctx: android.content.Context, channel: String) {
    val i = android.content.Intent(android.provider.Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
        .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, ctx.packageName)
        .putExtra(android.provider.Settings.EXTRA_CHANNEL_ID, channel)
        .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
    try { ctx.startActivity(i) } catch (_: Exception) {
        try { ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
            .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, ctx.packageName).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)) } catch (_: Exception) {}
    }
}
