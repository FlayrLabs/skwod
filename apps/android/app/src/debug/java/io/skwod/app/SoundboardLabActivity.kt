package io.skwod.app

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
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
 * (~250 ms each way): on the left the simulated other person ("Tony"), who presses sounds; on the
 * right YOUR screen, with the real speaker. Same [SoundboardState], [SoundboardSpeaker] and
 * [SoundboardPanel] as the app; only the link is a loopback instead of the channel.
 *
 *   adb shell am start -n com.skwod.app/io.skwod.app.SoundboardLabActivity
 *
 * Logs "SBLAB heard <sound>" for every sound YOUR side hears (to put the audio under a recording).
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
        SoundboardPlayer.onPlayed = { Log.i("SBLAB", "heard $it") }
        val bus = Bus()
        val names = mapOf("tony" to "Tony", "you" to "You")
        setContent {
            SkwodTheme {
                Row(Modifier.fillMaxSize().background(Color(0xFF07050F)).systemBarsPadding().padding(8.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    // Tony's phone: he only presses (his own sounds aren't part of what you hear).
                    LabPhone("TONY'S PHONE (simulated)", Modifier.weight(1f)) {
                        val sb = rememberSoundboard(remember { LabLink(bus, "tony") }, "tony", onScreen = true, hearOwn = false)
                        sb.panelOpen = true
                        LabChat(Modifier.weight(1f), mine = "tony")
                        SoundboardPanel(sb, nameOf = { names[it] ?: it })
                        LabComposer(soundboardOn = true)
                    }
                    LabPhone("YOUR PHONE", Modifier.weight(1f)) {
                        val sb = rememberSoundboard(remember { LabLink(bus, "you") }, "you", onScreen = true)
                        Box(Modifier.weight(1f).fillMaxWidth()) {
                            LabChat(Modifier.fillMaxSize(), mine = "you")
                            SoundboardSpeaker(sb, nameOf = { names[it] ?: it }, Modifier.align(Alignment.TopEnd).padding(10.dp))
                        }
                        LabComposer(soundboardOn = false)
                    }
                }
            }
        }
    }
}

@Composable
private fun LabPhone(title: String, modifier: Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.fillMaxHeight().bevel().background(Color(0xFF110C22))) {
        Text(title, color = SkAccent, fontFamily = PixelFont, fontSize = 12.sp, modifier = Modifier.padding(8.dp))
        Text("# general", color = Color.White, fontWeight = FontWeight.SemiBold, modifier = Modifier.fillMaxWidth().titleBar().padding(8.dp))
        content()
    }
}

@Composable
private fun LabChat(modifier: Modifier, mine: String) {
    val lines = listOf("tony" to "yo who's on tonight", "you" to "me in 10", "tony" to "ok hold on", "tony" to "i found the soundboard 😂")
    Column(modifier.padding(horizontal = 10.dp, vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        for ((who, text) in lines) Column {
            Text(if (who == mine) "You" else if (who == "tony") "Tony" else "You", color = if (who == mine) SkAccent else Color.White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Text(text, color = Color.White.copy(alpha = 0.9f), fontSize = 14.sp)
        }
    }
}

@Composable
private fun LabComposer(soundboardOn: Boolean) {
    Row(Modifier.fillMaxWidth().padding(6.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Filled.AddCircle, null, tint = SkAccent, modifier = Modifier.padding(6.dp))
        Icon(Icons.Filled.GraphicEq, null, tint = if (soundboardOn) SkAccent else SkAccent.copy(alpha = 0.6f), modifier = Modifier.padding(6.dp))
        Text("Message #general…", color = Color.White.copy(alpha = 0.4f), fontSize = 13.sp,
            modifier = Modifier.weight(1f).background(Color.White.copy(alpha = 0.06f)).padding(8.dp))
    }
}
