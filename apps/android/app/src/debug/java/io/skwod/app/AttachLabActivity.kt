package io.skwod.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color

/** DEBUG BUILDS ONLY: the + panel with a message box, sending nowhere. */
class AttachLabActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            SkwodTheme {
                var open by remember { mutableStateOf(false) }
                var picks by remember { mutableStateOf<List<RecentItem>>(emptyList()) }
                var draft by remember { mutableStateOf("") }
                Column(Modifier.fillMaxSize().systemBarsPadding().imePadding()) {
                    Box(Modifier.weight(1f)) { Text("picked ${picks.size}", color = Color.White) }
                    PickedStrip(picks) { picks = it }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        TextButton(onClick = { open = !open }) { Text(if (open) "x" else "+") }
                        SlimMessageField(draft, { draft = it }, "Message", Modifier.weight(1f))
                    }
                    if (open) AttachPanel(picks, { picks = it }, { open = false }, {}, {}, {}, {})
                }
            }
        }
    }
}
