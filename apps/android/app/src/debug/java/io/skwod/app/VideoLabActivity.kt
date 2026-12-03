package io.skwod.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import java.io.File

/** DEBUG BUILDS ONLY: the video player on files/lab.mp4, inline and full screen. */
class VideoLabActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val file = File(filesDir, "lab.mp4")
        setContent {
            SkwodTheme {
                var full by remember { mutableStateOf(false) }
                val session = remember { VideoSession() }
                if (full) FullscreenVideo(file, session) { full = false }
                else Box(Modifier.padding(top = 80.dp).fillMaxWidth().aspectRatio(16f / 9f)) {
                    VideoWithControls(file, session, fullscreen = false, onToggleFullscreen = { full = true }, modifier = Modifier.matchParentSize())
                }
            }
        }
    }
}
