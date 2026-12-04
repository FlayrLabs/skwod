package io.skwod.app

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.launch

/**
 * App settings: the cog at the bottom left of the main sidebar. Everything about THIS APP on this
 * phone lives here (notifications, look, privacy, connection, app updates). Profile keeps what is
 * about you and your Skwods (photo, Skwods, encryption and devices, sign out); a Skwod's own
 * settings stay in its menu. Android maintainer's layout (apps/android/AGENTS.md).
 */
@Composable
fun AppSettingsScreen(onClose: () -> Unit) {
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(color = GlassDialogTone, modifier = Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().systemBarsPadding().imePadding()) {
                Row(Modifier.fillMaxWidth().titleBar(), verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onClose) { Icon(Icons.Filled.ArrowBack, "Back", tint = Color.White) }
                    Text("Settings", color = Color.White, style = MaterialTheme.typography.titleLarge)
                }
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 18.dp, vertical = 8.dp)) {
                    Section("Notifications") { PushSetting(); NotificationSettings() }
                    Section("Appearance") { AppearanceSettings() }
                    Section("Privacy") { PrivacySettings() }
                    Section("Connection") { ConnectionSettings() }
                    Section("App updates") { AppUpdateSettings() }
                    Section("About") { AboutSettings() }
                    Spacer(Modifier.height(24.dp))
                }
            }
        }
    }
}

@Composable
private fun Section(title: String, content: @Composable () -> Unit) {
    Text(title.uppercase(), color = SkAccent, fontFamily = PixelFont, style = MaterialTheme.typography.labelLarge,
        modifier = Modifier.padding(top = 18.dp))
    AccentHairline(Modifier.padding(top = 4.dp, bottom = 6.dp))
    content()
}

/** Push through Google: only on a build and phone that can use it (an FCM build, a gateway, Play services). */
@Composable
private fun PushSetting() {
    val ctx = LocalContext.current
    if (!FcmPush.available(ctx)) return
    val settings = AppSettings.get(ctx)
    SettingRow("Push through Google (FCM)",
        "Google sees when your phone is woken, never the content or the sender. Off: Skwod stays connected itself, with its notification.",
        settings.fcmPush) { v ->
        settings.fcmPush = v
        AppModel.get(ctx).launchIO { if (v) FcmPush.ensure(ctx) else FcmPush.disable(ctx) }
    }
}

/** Emoji style, the CRT effect and link previews. */
@Composable
private fun AppearanceSettings() {
    val ctx = LocalContext.current
    val settings = AppSettings.get(ctx)
    EmojiStyleRow(settings)
    if (EmojiRestartRule.needed(EmojiStyle.applied, settings.blobEmoji)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("Restart Skwod to switch emoji.", color = inkA(0.6f),
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
            TextButton(onClick = { EmojiStyle.restartApp(ctx) }) { Text("Restart now", color = SkAccent) }
        }
    }
    ThemeRow(settings)
    SongAppRow(settings)
    SettingRow("CRT screen effect",
        "Scanlines, phosphor stripes, a soft vignette and grain, like an old analogue display.",
        settings.crtLook) { settings.crtLook = it }
    SettingRow("Link previews",
        "When your message has a link, you can tap “Add preview”: only then does this phone load the page's title and picture, and send them inside your encrypted message, so the people you send it to never contact that site. The site sees this phone's internet address. Off: no “Add preview”, and nothing is loaded.",
        settings.linkPreviews) { settings.linkPreviews = it }
}

/** Settings → Appearance → Theme ([Look]). */
@Composable
private fun ThemeRow(settings: AppSettings) {
    var open by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Theme", color = SkInk)
            Text(settings.look.detail + " Calls, videos and photo editing are always dark.",
                color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
        }
        Box {
            TextButton(onClick = { open = true }) { Text("${settings.look.label} ▾", color = SkAccent) }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                for (l in Look.entries) DropdownMenuItem(
                    text = { Text(l.label + if (l == settings.look) "  ✓" else "") },
                    onClick = { open = false; settings.look = l })
            }
        }
    }
}

/** Once, after the first server joined: where should shared songs open? */
@Composable
fun SongPromptOnce() {
    val settings = AppSettings.get(LocalContext.current)
    if (settings.songPrompt.value != SongPrompt.DUE) return
    AlertDialog(
        onDismissRequest = { settings.songPromptDismissed() },
        title = { Text("Spotify or Apple Music?") },
        text = { Text("When someone shares a song, which app should open it? You can change this any time in Settings (the cog at the bottom left) → Appearance.") },
        confirmButton = {
            TextButton(onClick = { settings.songApp = SongApp.APPLE }) { Text(SongApp.APPLE.label) }
            TextButton(onClick = { settings.songApp = SongApp.SPOTIFY }) { Text(SongApp.SPOTIFY.label) }
        },
        dismissButton = { TextButton(onClick = { settings.songPromptDismissed() }) { Text("Not now") } },
    )
}

/** Settings → Appearance → Songs: the app a song shared in a chat opens in. */
@Composable
private fun SongAppRow(settings: AppSettings) {
    var open by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Songs open in", color = SkInk)
            Text(if (settings.songApp == SongApp.SPOTIFY) "When you tap a song, its title and artist are looked up at ListenBrainz (a free music database) to find it on Spotify. Not found: Spotify's search opens."
                else "Songs shared in chats open in Apple Music.",
                color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
        }
        Box {
            TextButton(onClick = { open = true }) { Text("${settings.songApp.label} ▾", color = SkAccent) }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                for (a in SongApp.entries) DropdownMenuItem(
                    text = { Text(a.label + if (a == settings.songApp) "  ✓" else "") },
                    onClick = { open = false; settings.songApp = a })
            }
        }
    }
}

/**
 * Settings → Appearance → Emoji: Squid (outline) faces with blobs for everything else, Blob, or the
 * phone's own. Only on this phone; everyone else sees their own emoji.
 */
@Composable
private fun EmojiStyleRow(settings: AppSettings) {
    var open by remember { mutableStateOf(false) }
    val choice = settings.emojiChoice
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Emoji", color = SkInk)
            Text(when (choice) {
                EmojiChoice.SQUID -> "Faces are drawn as the Skwod squid; every other emoji is a classic blob."
                EmojiChoice.BLOB -> "Google's classic blobs. Emoji newer than 2022 stay in the phone's style."
                EmojiChoice.PHONE -> "Your phone's own emoji."
            } + " Only on this phone — everyone else sees their own emoji.",
                color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
        }
        Box {
            TextButton(onClick = { open = true }) { Text("${choice.label} ▾", color = SkAccent) }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                for (c in EmojiChoice.entries) DropdownMenuItem(
                    text = { Text(c.label + if (c == choice) "  ✓" else "") },
                    onClick = { open = false; settings.emojiChoice = c })
            }
        }
    }
}

/** Android app updates: the daily check, and checking / installing now. Never server updates. */
@Composable
private fun AppUpdateSettings() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    UpdateSettingRow()
    val info = Updater.available
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Skwod app ${BuildConfig.VERSION_NAME}", color = SkInk)
            Text("Android app build ${BuildConfig.VERSION_CODE}. App updates only — your Skwod server updates separately.",
                color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
        }
        TextButton(
            onClick = {
                if (info != null) Updater.startInstall(ctx)
                else scope.launch { Updater.check(manual = true) }
            },
            enabled = Updater.phase !is Updater.Phase.Checking && Updater.phase !is Updater.Phase.Downloading && Updater.phase != Updater.Phase.Installing,
        ) {
            Text(when {
                Updater.phase is Updater.Phase.Downloading -> "Downloading… ${(Updater.phase as Updater.Phase.Downloading).pct}%"
                Updater.phase == Updater.Phase.Installing -> "Opening installer…"
                info != null -> "Update to ${info.version}"
                Updater.phase is Updater.Phase.Checking -> "Checking…"
                Updater.lastCheckManual -> "Up to date"
                else -> "Check now"
            }, color = SkAccent)
        }
    }
    (Updater.phase as? Updater.Phase.Failed)?.let {
        Text(it.msg, color = skTone(Color(0xFFF87171)), style = MaterialTheme.typography.labelSmall)
    }
}

@Composable
private fun AboutSettings() {
    var showLicenses by remember { mutableStateOf(false) }
    TextButton(onClick = { showLicenses = true }) { Text("Licenses & acknowledgements", color = SkAccent) }
    if (showLicenses) LicensesDialog { showLicenses = false }
    Text("Where your data lives", color = SkInk, modifier = Modifier.padding(top = 6.dp))
    Text("Everything on this device — your keys, messages, and cached files — is stored in Skwod's private " +
        "app storage, encrypted at rest. No other app can read it, and it never leaves the device except as " +
        "end-to-end-encrypted ciphertext to your host.",
        color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
    Text("${if (Skwod98.on) Skwod98.NAME else "Skwod"} ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
        color = inkA(0.4f), style = MaterialTheme.typography.labelSmall,
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp), textAlign = TextAlign.Center)
}
