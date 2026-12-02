package io.skwod.app

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Brush
import androidx.compose.material.icons.filled.GridOn
import androidx.compose.material.icons.filled.People
import androidx.compose.material.icons.filled.SportsEsports
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.IconButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddCircle
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * DEBUG BUILDS ONLY — the soundboard test lab. Two people on one screen, joined by a fake network
 * (~250 ms each way): on the left "Sam", who presses sounds; on the right "Alex", who sees
 * the real speaker. Same [SoundboardState], [SoundboardSpeaker] and
 * [SoundboardOverlay] as the app; only the link is a loopback instead of the channel.
 *
 *   adb shell am start -n com.skwod.app/io.skwod.app.SoundboardLabActivity
 *
 * Logs "SBLAB heard <sound>" for every sound Alex hears (to put the audio under a recording).
 */
class SoundboardLabActivity : ComponentActivity() {
    private class Bus {
        val sides = HashMap<String, (SoundboardEvent) -> Unit>()
        val scope = CoroutineScope(Dispatchers.Main)
    }
    private class LabLink(private val bus: Bus, private val me: String) : SoundboardLink {
        override fun send(msg: SoundboardMsg) {
            bus.scope.launch {
                delay(250)
                val e = SoundboardEvent(me, System.currentTimeMillis(), msg)
                for ((who, deliver) in bus.sides) if (who != me) deliver(e)
            }
        }
        override suspend fun listen(onEvent: (SoundboardEvent) -> Unit) {
            bus.sides[me] = onEvent
            try { awaitCancellation() } finally { bus.sides.remove(me) }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Full screen, so each phone's screen can be cut out of a recording cleanly.
        androidx.core.view.WindowCompat.setDecorFitsSystemWindows(window, false)
        androidx.core.view.WindowInsetsControllerCompat(window, window.decorView).apply {
            hide(androidx.core.view.WindowInsetsCompat.Type.systemBars())
            systemBarsBehavior = androidx.core.view.WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        }
        SoundboardPlayer.onPlayed = { Log.i("SBLAB", "heard $it") }
        val bus = Bus()
        val names = mapOf("sam" to "Sam", "alex" to "Alex")
        // One conversation both phones are in (the lab's stand-in for the channel).
        val chat = androidx.compose.runtime.mutableStateListOf(
            LabLine("1", "sam", "who's on tonight"), LabLine("2", "alex", "me in 10"),
            LabLine("3", "sam", "ok hold on"), LabLine("4", "sam", "i found the soundboard 😂"))
        setContent {
            SkwodTheme {
                // Two phone-sized screens (360 dp wide, like a real phone), side by side.
                Row(Modifier.fillMaxSize().background(Color.Black), horizontalArrangement = Arrangement.spacedBy(PHONE_GAP, Alignment.CenterHorizontally)) {
                    for (me in listOf("sam", "alex")) LabPhone(Modifier.width(PHONE_W)) {
                        val sb = rememberSoundboard(remember { LabLink(bus, me) }, me, onScreen = true, hearOwn = me != "sam")
                        var menu by remember { mutableStateOf(false) }
                        // The channel's top bar, with the games menu (chess, whiteboard, soundboard).
                        Row(Modifier.fillMaxWidth().titleBar().padding(start = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text("# general", color = Color.White, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                            Icon(Icons.Filled.People, null, tint = Color.White.copy(alpha = 0.8f), modifier = Modifier.padding(10.dp))
                            Box {
                                IconButton(onClick = { menu = true }) { Icon(Icons.Filled.SportsEsports, "Games", tint = Color.White.copy(alpha = 0.8f)) }
                                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }, offset = androidx.compose.ui.unit.DpOffset((-118).dp, 0.dp)) {
                                    DropdownMenuItem(text = { Text("Play chess") }, onClick = { menu = false }, leadingIcon = { Icon(Icons.Filled.GridOn, null) })
                                    DropdownMenuItem(text = { Text("Whiteboard") }, onClick = { menu = false }, leadingIcon = { Icon(Icons.Filled.Brush, null) })
                                    DropdownMenuItem(text = { Text("Soundboard") }, onClick = { menu = false; sb.panelOpen = true }, leadingIcon = { Icon(Icons.Filled.GraphicEq, null) })
                                }
                            }
                        }
                        Box(Modifier.weight(1f).fillMaxWidth()) {
                            LabChat(Modifier.fillMaxSize(), chat, mine = me, names = names)
                            if (sb.panelOpen) SoundboardOverlay(sb,
                                recent = chat.takeLast(3).map { SoundboardChatLine(it.id, names[it.who] ?: it.who, it.text, it.who == me) },
                                nameOf = { names[it] ?: it }, onClose = { sb.panelOpen = false }, modifier = Modifier.fillMaxSize())
                            SoundboardSpeaker(sb, nameOf = { names[it] ?: it }, Modifier.align(Alignment.TopEnd).padding(10.dp))
                        }
                        LabComposer { text -> chat.add(LabLine("${chat.size + 1}", me, text)) }
                    }
                }
            }
        }
    }
}

private data class LabLine(val id: String, val who: String, val text: String)

private val PHONE_W = 360.dp
private val PHONE_GAP = 140.dp

@Composable
private fun LabPhone(modifier: Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.fillMaxHeight().background(Color(0xFF110C22))) {
        // A phone's status bar, drawn (the real one is hidden).
        Row(Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("9:41", color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
            Text("▂▄▆ ᯤ ▮", color = Color.White, fontSize = 11.sp)
        }
        content()
    }
}

@Composable
private fun LabChat(modifier: Modifier, chat: List<LabLine>, mine: String, names: Map<String, String>) {
    Column(modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        for (l in chat) Column {
            Text(if (l.who == mine) "You" else names[l.who] ?: l.who, color = if (l.who == mine) SkAccent else Color.White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Text(l.text, color = Color.White.copy(alpha = 0.9f), fontSize = 14.sp)
        }
    }
}

/**
 * The lab's message box. It takes key presses straight from adb (`input text`), without the
 * on-screen keyboard, which on this one shared screen would cover both phones.
 */
@Composable
private fun LabComposer(onSend: (String) -> Unit) {
    var draft by remember { mutableStateOf("") }
    var focused by remember { mutableStateOf(false) }
    val focus = remember { androidx.compose.ui.focus.FocusRequester() }
    fun send() { if (draft.isNotBlank()) { onSend(draft.trim()); draft = "" } }
    Row(Modifier.fillMaxWidth().padding(6.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Filled.AddCircle, null, tint = SkAccent, modifier = Modifier.padding(6.dp))
        Box(Modifier.weight(1f).background(Color.White.copy(alpha = if (focused) 0.1f else 0.06f)).padding(9.dp)
            .focusRequester(focus).onFocusChanged { focused = it.isFocused }
            .onKeyEvent { e ->
                if (e.type != KeyEventType.KeyDown) return@onKeyEvent false
                when (e.key) {
                    Key.Enter -> send()
                    Key.Backspace -> draft = draft.dropLast(1)
                    else -> e.nativeKeyEvent.unicodeChar.takeIf { it > 0 }?.let { draft += it.toChar() } ?: return@onKeyEvent false
                }
                true
            }
            .focusable().clickable { focus.requestFocus() }) {
            if (draft.isEmpty() && !focused) Text("Message #general…", color = Color.White.copy(alpha = 0.4f), fontSize = 13.sp)
            else Text(draft + if (focused) "▏" else "", color = Color.White, fontSize = 13.sp)
        }
        Icon(Icons.AutoMirrored.Filled.Send, "Send", tint = SkAccent, modifier = Modifier.clickable { send() }.padding(8.dp))
    }
}
