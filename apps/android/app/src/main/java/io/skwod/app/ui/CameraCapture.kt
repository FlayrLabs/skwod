package io.skwod.app

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Take a full-size photo with the system camera and hand back its bytes (the caller strips and
 * encrypts them like any picked photo). The app declares CAMERA (for calls and QR codes), and
 * with that declared the system camera may only be launched once the permission is granted, so
 * it is asked for first. The capture goes to a private cache file that is deleted as soon as it
 * has been read. (The thumbnail-only `TakePicturePreview` it replaces sent ~200 px photos.)
 */
@Composable
fun rememberCameraCapture(onCapture: (ByteArray) -> Unit): () -> Unit {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var pendingPath by rememberSaveable { mutableStateOf<String?>(null) }
    val take = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { saved ->
        val file = pendingPath?.let(::File) ?: return@rememberLauncherForActivityResult
        pendingPath = null
        scope.launch {
            val bytes = withContext(Dispatchers.IO) {
                try { if (saved && file.length() in 1..CameraRule.MAX_CAPTURE_BYTES) file.readBytes() else null }
                catch (_: Exception) { null } finally { file.delete() }
            }
            if (bytes != null) onCapture(bytes)
        }
    }
    fun launch() {
        val file = captureFile(ctx)
        pendingPath = file.absolutePath
        val uri: Uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", file)
        try { take.launch(uri) } catch (_: Exception) {
            file.delete(); pendingPath = null
            Toast.makeText(ctx, "No camera app is available.", Toast.LENGTH_SHORT).show()
        }
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launch()
        else Toast.makeText(ctx, "Allow Skwod to use the camera in Settings to take a photo.", Toast.LENGTH_LONG).show()
    }
    return remember(ctx) {
        {
            val granted = ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
            when (CameraRule.decide(granted)) {
                CameraRule.Step.CAPTURE -> launch()
                CameraRule.Step.ASK -> ask.launch(Manifest.permission.CAMERA)
            }
        }
    }
}

private fun captureFile(ctx: Context): File {
    val dir = File(ctx.cacheDir, "skwod-capture").apply { mkdirs() }
    // Nothing from an earlier capture is kept.
    dir.listFiles()?.forEach { it.delete() }
    return File(dir, "capture-${System.nanoTime()}.jpg")
}
