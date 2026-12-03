package io.skwod.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.boundsInRoot
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

/** DEBUG BUILDS ONLY: the call window with stand-in controls; `--ez old true` shows the old window. */
class CallLabActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val old = intent.getBooleanExtra("old", false)
        setContent { SkwodTheme {
            if (old) Dialog({}, DialogProperties(usePlatformDefaultWidth = false)) { Body(Modifier) }
            else CallWindow({}) { Body(Modifier.callInsets()) }
        } }
    }

    @Composable private fun Body(insets: Modifier) {
        Box(Modifier.fillMaxSize().background(Color(0xFF0A0A12))) {
            Column(Modifier.fillMaxSize().then(insets).padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Spacer(Modifier.height(8.dp)); Text("Call \u00b7 General", color = Color.White)
                Box(Modifier.weight(1f).fillMaxWidth().background(Color.DarkGray))
                Spacer(Modifier.height(12.dp))
                Row(Modifier.onGloballyPositioned { android.util.Log.d("CALLLAB", "controls ${it.boundsInRoot()}") }, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                    repeat(3) { Box(Modifier.size(56.dp).background(Color.White, CircleShape)) }
                    Box(Modifier.size(56.dp).background(Color.Red, CircleShape))
                }
                Spacer(Modifier.height(8.dp))
            }
        }
    }
}
