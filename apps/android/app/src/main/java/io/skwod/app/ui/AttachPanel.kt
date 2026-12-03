package io.skwod.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.MusicNote
import androidx.compose.material.icons.filled.PhotoCamera
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The + panel under the message box, where the keyboard was: Camera / Gallery / Files / Song on
 * top, then the phone's newest photos and videos. Tapping them picks them (numbered, in order);
 * they go with the message when Send is pressed. Without the photo permission the buttons still
 * work (the gallery is Android's own picker, which needs none).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AttachPanel(picks: List<RecentItem>, onPicks: (List<RecentItem>) -> Unit, onClose: () -> Unit,
                onCamera: (() -> Unit)?, onGallery: () -> Unit, onFile: () -> Unit, onSong: (() -> Unit)?) {
    val ctx = LocalContext.current
    val focus = LocalFocusManager.current
    val close by rememberUpdatedState(onClose)
    BackHandler { onClose() }

    // The panel takes the keyboard's place; tapping the message box swaps back (picks are kept).
    LaunchedEffect(Unit) { focus.clearFocus() }
    val ime by rememberUpdatedState(WindowInsets.isImeVisible)
    LaunchedEffect(Unit) {
        var hiddenSeen = false
        snapshotFlow { ime }.collect { up -> if (!up) hiddenSeen = true else if (hiddenSeen) close() }
    }

    var access by remember { mutableStateOf(RecentMedia.access(ctx)) }
    var turn by remember { mutableIntStateOf(0) }
    var refused by remember { mutableStateOf(false) }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val o = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) { access = RecentMedia.access(ctx); turn++ } }
        owner.lifecycle.addObserver(o)
        onDispose { owner.lifecycle.removeObserver(o) }
    }
    // A screenshot or download saved while the panel is open shows up at once.
    DisposableEffect(access) {
        val watcher = object : android.database.ContentObserver(android.os.Handler(android.os.Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) { turn++ }
        }
        if (access != AttachRules.Access.NONE) try {
            ctx.contentResolver.registerContentObserver(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, true, watcher)
            ctx.contentResolver.registerContentObserver(MediaStore.Video.Media.EXTERNAL_CONTENT_URI, true, watcher)
        } catch (_: Exception) {}
        onDispose { ctx.contentResolver.unregisterContentObserver(watcher) }
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        access = RecentMedia.access(ctx); turn++
        refused = access == AttachRules.Access.NONE
    }
    val items by produceState<List<RecentItem>?>(null, access, turn) {
        value = if (access == AttachRules.Access.NONE) emptyList() else withContext(Dispatchers.IO) { RecentMedia.load(ctx) }
    }
    val thumbs = remember { android.util.LruCache<Long, ImageBitmap>(120) }

    val height = (LocalConfiguration.current.screenHeightDp * 0.45f).dp
    Column(Modifier.fillMaxWidth().height(height).padding(top = 4.dp)) {
        AccentHairline()
        Row(Modifier.fillMaxWidth().padding(6.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            onCamera?.let { PanelButton("Camera", Icons.Filled.PhotoCamera, Modifier.weight(1f), it) }
            PanelButton("Gallery", Icons.Filled.Image, Modifier.weight(1f), onGallery)
            PanelButton("Files", Icons.Filled.AttachFile, Modifier.weight(1f), onFile)
            onSong?.let { PanelButton("Song", Icons.Filled.MusicNote, Modifier.weight(1f), it) }
        }
        if (access == AttachRules.Access.NONE) {
            Column(Modifier.fillMaxSize().padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                Text("See your recent photos and videos here. They stay on your phone until you send one.",
                    color = Color.White.copy(alpha = 0.7f), fontSize = 13.sp, textAlign = TextAlign.Center)
                TextButton(onClick = {
                    // Refused for good: Android no longer asks, so this opens the app's settings page.
                    if (refused) ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}")))
                    else ask.launch(AttachRules.permissions(Build.VERSION.SDK_INT))
                }) { Text(if (refused) "Open phone settings" else "Show recent photos", color = SkAccent) }
            }
            return@Column
        }
        if (access == AttachRules.Access.SOME) Row(Modifier.fillMaxWidth().padding(horizontal = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Skwod can only see the photos you chose.", color = Color.White.copy(alpha = 0.6f), fontSize = 12.sp, modifier = Modifier.weight(1f))
            TextButton(onClick = { ask.launch(AttachRules.permissions(Build.VERSION.SDK_INT)) }) { Text("Choose more", color = SkAccent, fontSize = 12.sp) }
        }
        val list = items ?: return@Column
        if (list.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { Text("No photos or videos yet.", color = Color.White.copy(alpha = 0.5f), fontSize = 13.sp) }
            return@Column
        }
        LazyVerticalGrid(GridCells.Fixed(3), Modifier.fillMaxSize().padding(horizontal = 2.dp),
            horizontalArrangement = Arrangement.spacedBy(2.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            items(list, key = { it.uri.toString() }) { item ->
                val at = picks.indexOfFirst { it.uri == item.uri }
                Box(Modifier.aspectRatio(1f).clickable { onPicks(AttachRules.toggle(picks, item)) }) {
                    RecentThumb(item, thumbs, Modifier.fillMaxSize())
                    if (item.video) Row(Modifier.align(Alignment.BottomEnd).padding(4.dp).background(Color.Black.copy(alpha = 0.6f)).padding(horizontal = 4.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.PlayArrow, "Video", tint = Color.White, modifier = Modifier.size(12.dp))
                        Text(VideoRules.clock(item.durationMs.toInt()), color = Color.White, fontSize = 10.sp)
                    }
                    if (at >= 0) {
                        Box(Modifier.fillMaxSize().background(Color.Black.copy(alpha = 0.35f)).border(3.dp, SkAccent))
                        Box(Modifier.align(Alignment.TopEnd).padding(6.dp).size(22.dp).background(SkAccent, CircleShape), contentAlignment = Alignment.Center) {
                            Text("${at + 1}", color = Color.Black, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PanelButton(label: String, icon: ImageVector, modifier: Modifier, onClick: () -> Unit) {
    Column(modifier.background(Color.White.copy(alpha = 0.06f)).bevel().clickable(onClick = onClick).padding(vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
        Icon(icon, null, tint = SkAccent, modifier = Modifier.size(20.dp))
        Text(label, color = Color.White, fontSize = 11.sp)
    }
}

@Composable
private fun RecentThumb(item: RecentItem, cache: android.util.LruCache<Long, ImageBitmap>, modifier: Modifier) {
    val ctx = LocalContext.current
    val bmp by produceState(cache.get(item.id), item.uri) {
        if (value == null) value = withContext(Dispatchers.IO) { RecentMedia.thumb(ctx, item)?.asImageBitmap() }?.also { cache.put(item.id, it) }
    }
    Box(modifier.background(Color.White.copy(alpha = 0.06f))) {
        bmp?.let { Image(it, if (item.video) "Video" else "Photo", Modifier.fillMaxSize(), contentScale = ContentScale.Crop) }
    }
}

/** What is picked, above the message box: each with a × to take it off again. */
@Composable
fun PickedStrip(picks: List<RecentItem>, side: Dp = 64.dp, onPicks: (List<RecentItem>) -> Unit) {
    if (picks.isEmpty()) return
    val cache = remember { android.util.LruCache<Long, ImageBitmap>(AttachRules.MAX_PICKS) }
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 6.dp, vertical = 4.dp)) {
        for (item in picks) androidx.compose.runtime.key(item.uri) {
            Box(Modifier.size(side)) {
                RecentThumb(item, cache, Modifier.fillMaxSize())
                if (item.video) Icon(Icons.Filled.PlayArrow, "Video", tint = Color.White, modifier = Modifier.align(Alignment.Center).size(24.dp))
                Box(Modifier.align(Alignment.TopEnd).clickable { onPicks(picks - item) }.padding(3.dp)
                    .size(20.dp).background(Color.Black.copy(alpha = 0.7f), CircleShape), contentAlignment = Alignment.Center) {
                    Icon(Icons.Filled.Close, "Remove", tint = Color.White, modifier = Modifier.size(14.dp))
                }
            }
            Spacer(Modifier.width(6.dp))
        }
    }
}
