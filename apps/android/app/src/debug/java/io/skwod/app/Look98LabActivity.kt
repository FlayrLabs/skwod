package io.skwod.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/** DEBUG BUILDS ONLY: real pieces of the app in either look (`--ez on true --es screen chat|settings|dialog|parts`). */
class Look98LabActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        AppSettings.get(this).look98 = intent.getBooleanExtra("on", true)
        val screen = intent.getStringExtra("screen") ?: "chat"
        // --ez notices true: three chats notify; the "lab" chat is then opened with --ez openchat true.
        if (intent.getBooleanExtra("notices", false)) for (t in listOf("dm:lab", "dm:other", "messages"))
            Notifications.message(this, t, t, "hello", NotifyPolicy.Text.FIXED)
        if (intent.getBooleanExtra("openchat", false)) AppModel.get(this).chat.let { c ->
            window.decorView.postDelayed({ c.selection = SidebarItem.Dm(DMConversation("lab", "lab", "lab", "lab")) }, 5000) }
        if (intent.getBooleanExtra("later", false)) window.decorView.postDelayed({ for (t in listOf("dm:lab", "dm:other"))
            Notifications.message(this, t, t, "hello", NotifyPolicy.Text.FIXED) }, 12000)
        val acts = MessageActions({}, {}, {}, null, {})
        setContent { SkwodTheme { GlassScreen {
            Surface(Modifier.fillMaxSize().analogScreen().windowInsetsPadding(WindowInsets.systemBars),
                color = if (Skwod98.on) Skwod98.Face else Color.Transparent) {
                when (screen) {
                    "main" -> MainScreen {}
                    "youbar" -> Column(Modifier.padding(start = 68.dp, top = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        for (n in listOf("meandherin", "A very long user name here")) for (t in listOf("Connected", "Connected directly", "Connected through a relay"))
                            Surface(color = GlassCardTone, modifier = Modifier.padding(horizontal = 10.dp).fillMaxWidth()) {
                                YouBarRow(null, n, "online") { ConnectionPillFace(t, Color(0xFF4ADE80)) {} } }
                        Surface(color = GlassCardTone, modifier = Modifier.padding(horizontal = 10.dp).fillMaxWidth()) {   // the old bubble
                            Row(Modifier.padding(horizontal = 14.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                                Monogram("m", 36); Spacer(Modifier.width(10.dp)); Column { Text("meandherin (before)", color = SkInk); Text("Online", color = SkInk, style = MaterialTheme.typography.labelSmall) }
                                Spacer(Modifier.weight(1f))
                                Row(Modifier.padding(0.dp).then(Modifier.windowInsetsPadding(WindowInsets(0))).let { it }, verticalAlignment = Alignment.CenterVertically) {
                                    Surface(color = SkInk.copy(alpha = 0.07f), shape = androidx.compose.foundation.shape.RoundedCornerShape(50)) {
                                        Row(Modifier.padding(horizontal = 10.dp, vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                                            Spacer(Modifier.width(14.dp)); Text("Connected", color = SkInk, fontSize = androidx.compose.ui.unit.TextUnit(11f, androidx.compose.ui.unit.TextUnitType.Sp), maxLines = 1) } } }
                            } }
                    }
                    "settings" -> AppSettingsScreen {}
                    "dialog" -> AlertDialog(onDismissRequest = {}, title = { Text("Sign out of Home?") },
                        text = { Text("Your messages and keys stay on this device, locked.") },
                        confirmButton = { TextButton({}) { Text("Sign out", color = skTone(Color(0xFFF87171))) } }, dismissButton = { TextButton({}) { Text("Cancel") } })
                    "parts" -> Column(Modifier.fillMaxSize()) {
                        TitleStrip98()
                        Column(Modifier.fillMaxWidth().weight(1f).page98().padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            ScreenTitle("Home", "Three channels")
                            GlassCard { Text("A card", color = SkInk); Text("Faded line", color = inkA(0.5f)) }
                            for (s in listOf("online", "idle", "dnd", "offline")) Text(presenceLabel(s), color = presenceColor(s))
                            Button({}) { Text("Update") }
                            Button({}, enabled = false) { Text("Disabled") }
                            OutlinedTextField("typed", {}, label = { Text("Server name") })
                            SettingRow("On", "detail", true) {}
                            SettingRow("Off", "detail", false) {}
                            OutlinedButton({}) { Text("Outlined") }
                        }
                    }
                    else -> Column(Modifier.fillMaxSize().padding(2.dp)) {
                        Row(Modifier.fillMaxWidth().titleBar().padding(end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                            IconButton({}) { Icon(Icons.Filled.ArrowBack, "Back", tint = Color.White) }
                            Text("#general", color = Color.White, style = MaterialTheme.typography.titleMedium)
                            Spacer(Modifier.weight(1f))
                            IconButton({}) { Icon(Icons.Filled.PersonAdd, "Invite", tint = SkCyan) }
                        }
                        AccentHairline(Modifier.padding(top = 2.dp, bottom = 6.dp))
                        LazyColumn(Modifier.weight(1f).fillMaxWidth().page98()) {
                            item { MessageRow("Squid", "Did you try the new look yet?", false, System.currentTimeMillis() / 1000, false, "a", actions = acts) }
                            item { MessageRow("You", "Booting Skwod '98 **now** `C:\\>` https://example.com", true, System.currentTimeMillis() / 1000, false, "b", reactions = listOf(ReactionPill("🔥", 2, true), ReactionPill("👍", 1, false)), actions = acts) }
                            item { MessageRow("Squid", "mentioning you", false, System.currentTimeMillis() / 1000, false, "a", isEdited = true, replyPreview = "Booting Skwod '98", mentionsMe = true, actions = acts) }
                            item { MessageRow("Squid", "", false, System.currentTimeMillis() / 1000, true, "a", isDeleted = true) }
                        }
                        Row(Modifier.fillMaxWidth().padding(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            SlimMessageField("", {}, "Message #general", Modifier.weight(1f)); Spacer(Modifier.width(6.dp))
                            FilledIconButton({}, Modifier.size(ChatComfort.SEND_BUTTON), shape = androidx.compose.foundation.shape.RoundedCornerShape(8.dp)) { Icon(Icons.Filled.ArrowUpward, "Send", tint = Color.Black) }
                        }
                    }
                }
            }
        } } }
    }
}
