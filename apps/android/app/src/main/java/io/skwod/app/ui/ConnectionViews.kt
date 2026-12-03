package io.skwod.app

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat

/**
 * The always-visible connection indicator: a coloured dot + a few words; tap for the one-sentence
 * explanation. Deliberately free of jargon — "directly" vs "through a relay" is the whole story.
 */
@Composable
fun ConnectionPill(modifier: Modifier = Modifier, compact: Boolean = false) {
    val model = AppModel.get(LocalContext.current)
    if (model.current == null) return
    P2PManager.quality.value            // observe: recompose when the path changes
    val q = model.connection
    var showDetail by remember { mutableStateOf(false) }
    ConnectionPillFace(q.title, q.color, modifier, compact) { showDetail = true }
    if (showDetail) {
        AlertDialog(
            onDismissRequest = { showDetail = false },
            confirmButton = { TextButton(onClick = { showDetail = false }) { Text("OK") } },
            title = { Text(q.title, color = if (Skwod98.on) Color.White else q.color) },
            text = {
                Column {
                    Text(q.detail)
                    if (q.rtt > 0) {
                        Spacer(Modifier.height(8.dp))
                        Text("Response time: ${q.rtt} ms", style = MaterialTheme.typography.labelSmall, color = inkA(0.6f))
                    }
                }
            }
        )
    }
}

/** The bubble itself, tight around its words (the text's own line height, not the paragraph one). */
@Composable
internal fun ConnectionPillFace(title: String, dot: Color, modifier: Modifier = Modifier, compact: Boolean = false, onClick: () -> Unit) {
    Row(modifier.clip(RoundedCornerShape(50)).background(SkInk.copy(alpha = 0.07f))
        .clickable(onClick = onClick).padding(horizontal = if (compact) 6.dp else 7.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(6.dp).clip(CircleShape).background(skTone(dot)))
        if (!compact) {
            Spacer(Modifier.width(5.dp))
            Text(title, color = inkA(0.75f), fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.sp, fontWeight = FontWeight.Medium, maxLines = 1)
        }
    }
}

/** The header the conversation screens draw at their top (16 dp of padding and a 48 dp row). */
internal val SCREEN_HEADER = 64.dp

/** Whether the [ConnectionBanner] is up. */
@Composable
internal fun connectionStripShowing(model: AppModel): Boolean {
    P2PManager.quality.value
    return model.current != null && !model.connection.isUsable
}

/** Relays are off and there is no direct way to the host: what would help, at the user's tap. */
@Composable
private fun DirectOnlyNotice(model: AppModel, modifier: Modifier) {
    var asking by remember { mutableStateOf(false) }
    Surface(color = SkPopupOf(Color(0xFF1B1B26)), shape = RoundedCornerShape(18.dp), modifier = modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 9.dp)) {
            Text(DirectOnlyRule.text(model.current?.displayName ?: "your host"), color = SkInk, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Row {
                TextButton(onClick = { asking = true }) { Text("Turn on", color = SkAccent, fontWeight = FontWeight.SemiBold) }
                TextButton(onClick = { model.retryConnection() }) { Text("Retry", color = SkAccent, fontWeight = FontWeight.SemiBold) }
            }
        }
    }
    if (asking) AlertDialog(onDismissRequest = { asking = false }, title = { Text("Allow relays?") }, text = { Text(DirectOnlyRule.WHAT_A_RELAY_SEES) },
        confirmButton = { TextButton(onClick = { asking = false; model.useRelayWhenNeeded() }) { Text("Turn on") } },
        dismissButton = { TextButton(onClick = { asking = false }) { Text("Cancel") } })
}

/**
 * A strip across the top of the app while the active skwod can't be reached — so a message that
 * isn't sending is never a mystery. Hidden whenever the connection is usable.
 */
@Composable
fun ConnectionBanner(modifier: Modifier = Modifier) {
    val model = AppModel.get(LocalContext.current)
    if (!connectionStripShowing(model)) return
    val q = model.connection
    if (model.cannotReachDirectly) { DirectOnlyNotice(model, modifier); return }
    Surface(color = SkPopupOf(Color(0xFF1B1B26)), shape = RoundedCornerShape(50), modifier = modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
        Row(Modifier.padding(horizontal = 14.dp, vertical = 9.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(9.dp).clip(CircleShape).background(q.color))
            Spacer(Modifier.width(8.dp))
            Column {
                Text(q.title, color = SkInk, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                if (q == ConnectionQuality.Offline) {
                    Text("Their computer may be off or asleep. Skwod keeps trying.", color = inkA(0.6f), fontSize = 11.sp)
                }
            }
            if (q == ConnectionQuality.Offline) {
                Spacer(Modifier.width(8.dp))
                TextButton(onClick = { model.retryConnection() }) { Text("Retry", color = SkAccent, fontWeight = FontWeight.SemiBold) }
            }
        }
    }
}

@Composable
internal fun SettingRow(title: String, detail: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, color = SkInk)
            Text(detail, color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
        }
        Spacer(Modifier.width(10.dp))
        Switch(checked = checked, onCheckedChange = onChange,
            colors = androidx.compose.material3.SwitchDefaults.colors(checkedTrackColor = SkAccentBlue, checkedThumbColor = SkAccent))
    }
}

/** Settings → the automatic daily update check ([Updater.autoCheck]). On by default. */
@Composable
fun UpdateSettingRow() {
    val ctx = LocalContext.current
    val model = AppModel.get(ctx)
    val settings = model.settings
    SettingRow("Check for updates automatically",
        "Skwod asks GitHub, where Android app releases are published, whether a new app version is out (once a day, and when you open the app after an hour). A new one shows as a banner inside Skwod, never as a phone notification. GitHub sees your IP address and nothing else. Installing always takes your tap.",
        settings.autoUpdateCheck) { v ->
        settings.autoUpdateCheck = v
        if (v) model.launchIO { Updater.autoCheck(ctx.applicationContext) }
    }
}

/** Settings (cog) → Notifications: staying connected, battery, the connection notification, previews, sounds. */
@Composable
fun NotificationSettings() {
    val ctx = LocalContext.current
    val model = AppModel.get(ctx)
    val settings = model.settings
    var explainBattery by remember { mutableStateOf(false) }
    var exempt by remember { mutableStateOf(ConnectionService.isBatteryExempt(ctx)) }
    val notifPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    val lifecycleOwner = androidx.compose.ui.platform.LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val obs = androidx.lifecycle.LifecycleEventObserver { _, e ->
            if (e == androidx.lifecycle.Lifecycle.Event.ON_RESUME) exempt = ConnectionService.isBatteryExempt(ctx)
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    SettingRow("Stay connected for notifications",
        // With push through Google in use the first sentence would be false ([FcmPush]).
        if (FcmPush.active(ctx)) "Skwod wakes your phone through Google's push service. Google sees when your phone is woken — never what was said, by whom, or which Skwod. Without it, Skwod keeps a connection to your Skwod open, shown as a small silent notification."
        else "Skwod uses no Google push service. To notify you about new messages and calls it keeps a connection to your Skwod open, shown as a small silent notification.",
        settings.keepConnected) { v ->
        settings.keepConnected = v
        if (v && Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        ConnectionService.sync(ctx)
    }
    if (settings.keepConnected) {
        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Battery optimization", color = SkInk)
                Text(if (exempt) "Skwod may stay connected while the phone sleeps."
                    else "Android pauses Skwod's connection when the phone sleeps, so messages and calls can arrive late.",
                    color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
            }
            if (!exempt) TextButton(onClick = { explainBattery = true }) { Text("Fix", color = SkAccent) }
        }
        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("\"Skwod connected\" notification", color = SkInk)
                Text("Android makes Skwod show it to stay connected in the background. You can hide it: turn off this one category, and messages and calls still arrive.",
                    color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
            }
            TextButton(onClick = { openNotificationSettings(ctx, Notifications.CHANNEL_CONNECTION) }) { Text("Hide it…", color = SkAccent) }
        }
    }
    SettingRow("Hide message content",
        "Notifications say “New message” instead of showing who wrote what.",
        settings.hideMessageContent) { settings.hideMessageContent = it }
    SettingRow("Sound for new messages",
        "A short sound when a message arrives in a chat you're not looking at. Never under Do Not Disturb.",
        settings.soundReceived) { settings.soundReceived = it }
    SettingRow("Sound when a message is sent",
        "A soft sound once your message has been delivered to the skwod.",
        settings.soundSent) { settings.soundSent = it }
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Android notification settings", color = SkInk)
            Text("Sounds, vibration, pop-ups and badges for each kind of Skwod notification.",
                color = inkA(0.55f), style = MaterialTheme.typography.labelSmall)
        }
        TextButton(onClick = { openNotificationSettings(ctx, null) }) { Text("Open", color = SkAccent) }
    }

    if (explainBattery) {
        AlertDialog(
            onDismissRequest = { explainBattery = false },
            confirmButton = {
                TextButton(onClick = { explainBattery = false; settings.batteryAsked = true; ConnectionService.requestBatteryExemption(ctx) }) { Text("Continue") }
            },
            dismissButton = { TextButton(onClick = { explainBattery = false; settings.batteryAsked = true }) { Text("Not now") } },
            title = { Text("Let Skwod stay connected?") },
            text = {
                Text("Skwod doesn't use Google's push service, so nobody but your own Skwod knows when you get a message. The price is that the app has to keep its own connection open.\n\nWhen the phone sleeps, Android cuts that connection unless Skwod is exempt from battery optimization. Android will ask you to allow it next. Without it, notifications and calls can arrive late — you can change this any time in Android's settings.")
            }
        )
    }
}

/** Settings (cog) → Privacy: app lock, typing indicators, screen privacy, story music. */
@Composable
fun PrivacySettings() {
    val ctx = LocalContext.current
    val settings = AppModel.get(ctx).settings
    AppLockSetting()
    SettingRow("Send typing indicators",
        "Others in a chat see when you're typing, and you see when they are. The host can see when you're typing in a chat, just as it sees when you send.",
        settings.typingIndicators) { settings.typingIndicators = it }
    SettingRow("Hide Skwod in recent apps",
        "The app switcher shows a blank card instead of your chats.",
        settings.recentsPrivacy) { v -> settings.recentsPrivacy = v; ScreenPrivacy.apply(ctx) }
    SettingRow("Block screenshots and screen recording",
        "Also blocks casting Skwod to another screen.",
        settings.screenSecurity) { v -> settings.screenSecurity = v; ScreenPrivacy.apply(ctx) }
    SettingRow("Play story music only when I tap",
        "A story's song is fetched for you by this Skwod's host, never straight from Apple — Apple doesn't see you, but the host sees which song you played and when. Off: it starts when you open the story. On: nothing is fetched until you tap the song.",
        settings.storyMusicTapToPlay) { v -> settings.storyMusicTapToPlay = v }
}

/** Settings (cog) → Connection: how we're connected, and relays for p2p skwods. */
@Composable
fun ConnectionSettings() {
    val model = AppModel.get(LocalContext.current)
    val settings = model.settings
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Text("Connection", color = SkInk, modifier = Modifier.weight(1f))
        ConnectionPill()
    }
    SettingRow("Allow relays",
        "When no direct route to your host exists, a relay passes the (still encrypted) traffic along. Off = direct connections only; joining may fail behind some routers.",
        settings.publicFallback) { v ->
        settings.publicFallback = v
        // Sessions were dialed with the old choice: drop them and dial again.
        // Retire, unbind, dial, bind, release — in that order ([AppModel.redial]).
        model.launchIO { model.redial() }
    }
}

/** Android's notification settings for Skwod: one category ([channel]), or all of them. */
fun openNotificationSettings(ctx: android.content.Context, channel: String?) {
    val app = android.content.Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
        .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, ctx.packageName)
        .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
    val i = if (channel == null) app else android.content.Intent(android.provider.Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
        .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, ctx.packageName)
        .putExtra(android.provider.Settings.EXTRA_CHANNEL_ID, channel)
        .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
    try { ctx.startActivity(i) } catch (_: Exception) { try { ctx.startActivity(app) } catch (_: Exception) {} }
}

/** One-time, polite prompt after sign-in: explain the background connection before asking. */
@Composable
fun BatteryPromptOnce() {
    val ctx = LocalContext.current
    val settings = AppSettings.get(ctx)
    var show by remember { mutableStateOf(settings.keepConnected && !settings.batteryAsked && !ConnectionService.isBatteryExempt(ctx)) }
    // Push through Google carries the wakes: there is no connection to keep awake, nothing to ask.
    if (!show || FcmPush.active(ctx)) return
    AlertDialog(
        onDismissRequest = { show = false; settings.batteryAsked = true },
        confirmButton = {
            TextButton(onClick = { show = false; settings.batteryAsked = true; ConnectionService.requestBatteryExemption(ctx) }) { Text("Continue") }
        },
        dismissButton = { TextButton(onClick = { show = false; settings.batteryAsked = true }) { Text("Not now") } },
        title = { Text("Notifications on time") },
        text = {
            Text("When Google's push service isn't in use, Skwod keeps a quiet connection to your Skwod open (you'll see a small “Skwod” notification) and notifies you itself.\n\nAndroid pauses that connection when the phone sleeps unless Skwod is exempt from battery optimization. Allow it on the next screen to get messages and calls on time. You can change this later in Settings (the cog at the bottom left) → Notifications.")
        }
    )
}

/** In-app prompt while a call is ringing (the notification covers the backgrounded case). */
@Composable
fun IncomingCallDialog(call: IncomingCall, onAnswer: () -> Unit, onDecline: () -> Unit) {
    AlertDialog(
        onDismissRequest = {},
        confirmButton = {
            Button(onClick = onAnswer, colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF22C55E))) {
                Icon(Icons.Filled.Call, null); Spacer(Modifier.width(6.dp)); Text("Answer")
            }
        },
        dismissButton = {
            Button(onClick = onDecline, colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFEF4444))) {
                Icon(Icons.Filled.CallEnd, null); Spacer(Modifier.width(6.dp)); Text("Decline")
            }
        },
        title = { Text("Incoming call") },
        text = { Text("${call.callerName} started an end-to-end encrypted call.") }
    )
}
