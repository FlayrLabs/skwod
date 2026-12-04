package io.skwod.app

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.graphics.Matrix
import android.graphics.Paint
import androidx.compose.foundation.Canvas as DrawCanvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Flip
import androidx.compose.material.icons.filled.RotateRight
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

/**
 * Build 55: turning an edit ([PhotoEdit.Edit]) into pixels. Everything starts from the picture
 * decoded UPRIGHT (its EXIF orientation applied, then forgotten) and ends as a fresh JPEG made
 * from pixels only — an edit never adds metadata, and the send paths strip again anyway.
 */
object PhotoRender {
    /** Longest edge an edit is rendered at (the send path's own limit is larger). */
    const val EDGE = 3072
    const val PREVIEW_EDGE = 1280

    fun scaled(src: Bitmap, maxEdge: Int): Bitmap {
        val long = maxOf(src.width, src.height)
        if (long <= maxEdge) return src
        val s = maxEdge.toFloat() / long
        return Bitmap.createScaledBitmap(src, (src.width * s).toInt().coerceAtLeast(1), (src.height * s).toInt().coerceAtLeast(1), true)
    }

    /** Flipped left to right, in the pixels themselves ([PhotoEdit.mirrored]). */
    fun mirror(src: Bitmap): Bitmap {
        val w = src.width; val h = src.height
        val px = IntArray(w * h)
        src.getPixels(px, 0, w, 0, 0, w, h)
        return Bitmap.createBitmap(PhotoEdit.mirrored(px, w, h), w, h, Bitmap.Config.ARGB_8888)
    }

    /** Quarter turns, mirror, then straightening (enlarged so no corner is empty). */
    fun geometry(src: Bitmap, edit: PhotoEdit.Edit): Bitmap {
        val q = ((edit.quarterTurns % 4) + 4) % 4
        val rotated = if (q == 0) src else Bitmap.createBitmap(src, 0, 0, src.width, src.height, Matrix().apply { postRotate(90f * q) }, true)
        val turned = if (edit.mirrored) mirror(rotated) else rotated
        if (edit.straighten == 0f) return turned
        val w = turned.width; val h = turned.height
        val out = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val zoom = PhotoEdit.straightenZoom(w, h, edit.straighten)
        val m = Matrix().apply {
            postTranslate(-w / 2f, -h / 2f); postRotate(edit.straighten); postScale(zoom, zoom); postTranslate(w / 2f, h / 2f)
        }
        Canvas(out).drawBitmap(turned, m, Paint(Paint.FILTER_BITMAP_FLAG or Paint.ANTI_ALIAS_FLAG))
        return out
    }

    fun crop(src: Bitmap, c: PhotoEdit.CropRect): Bitmap {
        if (c == PhotoEdit.CropRect.FULL) return src
        val (x, y, w, h) = PhotoEdit.pixels(c, src.width, src.height).let { listOf(it[0], it[1], it[2], it[3]) }
        return Bitmap.createBitmap(src, x, y, w, h)
    }

    fun filter(src: Bitmap, preset: PhotoEdit.Preset): Bitmap {
        if (preset.isIdentity) return src
        val out = Bitmap.createBitmap(src.width, src.height, Bitmap.Config.ARGB_8888)
        val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { colorFilter = ColorMatrixColorFilter(ColorMatrix(PhotoEdit.androidMatrix(preset.params))) }
        Canvas(out).drawBitmap(src, 0f, 0f, paint)
        return out
    }

    fun render(src: Bitmap, edit: PhotoEdit.Edit): Bitmap = filter(crop(geometry(src, edit), edit.crop), edit.preset)

    fun jpeg(bmp: Bitmap, quality: Int = 92): ByteArray =
        ByteArrayOutputStream().also { bmp.compress(Bitmap.CompressFormat.JPEG, quality, it) }.toByteArray()

    /** The edited photo as JPEG bytes, or null when [data] is not a picture. */
    fun apply(data: ByteArray, edit: PhotoEdit.Edit): ByteArray? {
        val base = SafeImage.decodeUpright(data, EDGE) ?: return null
        return jpeg(render(base, edit))
    }
}

/**
 * Build 55: edit a photo before it goes out — filters, crop (free, 1:1, 4:5, 16:9), a quarter
 * turn and straightening. Used for photos in chat (Done sends) and from the post/story editor.
 */
@Composable
fun PhotoEditorScreen(
    source: ByteArray,
    startOnCrop: Boolean = false,
    doneLabel: String = "Done",
    onCancel: () -> Unit,
    onDone: (ByteArray) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var edit by remember { mutableStateOf(PhotoEdit.Edit()) }
    var cropTab by remember { mutableStateOf(startOnCrop) }
    var working by remember { mutableStateOf(false) }
    val base by produceState<Bitmap?>(null, source) {
        value = withContext(Dispatchers.Default) { SafeImage.decodeUpright(source, PhotoRender.PREVIEW_EDGE) }
    }
    val geo by produceState<Bitmap?>(null, base, edit.quarterTurns, edit.mirrored, edit.straighten) {
        val b = base
        value = if (b == null) null else withContext(Dispatchers.Default) { PhotoRender.geometry(b, edit) }
    }
    val shown by produceState<Bitmap?>(null, geo, edit.preset, edit.crop, cropTab) {
        val g = geo
        value = if (g == null) null else withContext(Dispatchers.Default) {
            PhotoRender.filter(if (cropTab) g else PhotoRender.crop(g, edit.crop), edit.preset)
        }
    }

    Column(Modifier.fillMaxSize().background(Color.Black)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = onCancel) { Text("Cancel", color = Color.White) }
            Spacer(Modifier.weight(1f))
            TextButton(onClick = { edit = PhotoEdit.Edit() }, enabled = !edit.isIdentity) {
                Text("Reset", color = Color.White.copy(alpha = if (edit.isIdentity) 0.35f else 0.8f))
            }
            Button(onClick = {
                if (working) return@Button
                working = true
                scope.launch {
                    val out = withContext(Dispatchers.Default) { PhotoRender.apply(source, edit) }
                    working = false
                    if (out != null) onDone(out)
                }
            }, enabled = !working && base != null, colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Color.Black),
                modifier = Modifier.testTag("photo-edit-done")) {
                Text(if (working) "…" else doneLabel, fontWeight = FontWeight.SemiBold)
            }
        }
        Box(Modifier.weight(1f).fillMaxWidth().padding(12.dp), contentAlignment = Alignment.Center) {
            val bmp = shown
            if (bmp == null) CircularProgressIndicator(color = Color.White)
            else if (!cropTab) Image(bmp.asImageBitmap(), "Photo", Modifier.fillMaxSize(), contentScale = ContentScale.Fit)
            else CropFrame(bmp, edit) { edit = it }
        }
        // Tabs.
        Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), horizontalArrangement = Arrangement.Center) {
            EditorTab("Filters", !cropTab) { cropTab = false }
            Spacer(Modifier.width(8.dp))
            EditorTab("Crop", cropTab) { cropTab = true }
        }
        if (!cropTab) {
            val g = geo
            val thumb = remember(g, edit.crop) { g?.let { PhotoRender.scaled(PhotoRender.crop(it, edit.crop), 160) } }
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp, vertical = 10.dp)) {
                PhotoEdit.Preset.entries.forEach { p ->
                    val preview = remember(thumb, p) { thumb?.let { PhotoRender.filter(it, p) } }
                    val on = edit.preset == p
                    Column(horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.padding(end = 10.dp).clip(RoundedCornerShape(3.dp)).clickable { edit = edit.copy(preset = p) }
                            .padding(4.dp).testTag("photo-filter-${p.label}")) {
                        Box(Modifier.size(62.dp).clip(RoundedCornerShape(2.dp)).background(Color.White.copy(alpha = 0.08f))
                            .border(2.dp, if (on) Color.White else Color.Transparent, RoundedCornerShape(2.dp))) {
                            preview?.let { Image(it.asImageBitmap(), p.label, Modifier.fillMaxSize(), contentScale = ContentScale.Crop) }
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(p.label, color = if (on) Color.White else Color.White.copy(alpha = 0.6f),
                            style = MaterialTheme.typography.labelMedium, fontWeight = if (on) FontWeight.SemiBold else FontWeight.Medium)
                    }
                }
            }
        } else {
            Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PhotoEdit.Aspect.entries.forEach { a ->
                        val on = edit.aspect == a
                        Text(a.label, color = if (on) Color.Black else Color.White, style = MaterialTheme.typography.labelLarge,
                            modifier = Modifier.padding(end = 8.dp).clip(RoundedCornerShape(50))
                                .background(if (on) Color.White else Color.White.copy(alpha = 0.12f))
                                .clickable {
                                    val g = geo
                                    edit = edit.copy(aspect = a, crop = if (g == null) PhotoEdit.CropRect.FULL else PhotoEdit.fitted(a, g.width, g.height))
                                }
                                .padding(horizontal = 14.dp, vertical = 7.dp).testTag("photo-aspect-${a.label}"))
                    }
                    Spacer(Modifier.weight(1f))
                    IconButton(onClick = {
                        // A turn changes the picture's shape: the crop starts again for it.
                        // Mirror comes after the turns: while mirrored, a clockwise turn on screen
                        // is a counter-clockwise one underneath.
                        val turns = edit.quarterTurns + if (edit.mirrored) 3 else 1
                        val g = base
                        val (w, h) = if (g == null) 1 to 1 else PhotoEdit.rotatedSize(g.width, g.height, turns)
                        edit = edit.copy(quarterTurns = turns % 4, crop = PhotoEdit.fitted(edit.aspect, w, h))
                    }, modifier = Modifier.testTag("photo-rotate")) { Icon(Icons.Filled.RotateRight, "Rotate 90°", tint = Color.White) }
                    IconButton(onClick = { edit = edit.toggledMirror() }, modifier = Modifier.testTag("photo-mirror")) {
                        Icon(Icons.Filled.Flip, "Mirror", tint = if (edit.mirrored) SkAccent else Color.White)
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Straighten", color = Color.White.copy(alpha = 0.7f), style = MaterialTheme.typography.labelMedium)
                    Slider(value = edit.straighten, onValueChange = { edit = edit.copy(straighten = (it * 2).toInt() / 2f) },
                        valueRange = -PhotoEdit.MAX_STRAIGHTEN..PhotoEdit.MAX_STRAIGHTEN,
                        colors = SliderDefaults.colors(thumbColor = Color.White, activeTrackColor = Color.White.copy(alpha = 0.7f)),
                        modifier = Modifier.weight(1f).padding(horizontal = 10.dp))
                    Text("${edit.straighten}°", color = Color.White.copy(alpha = 0.7f), style = MaterialTheme.typography.labelMedium)
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun EditorTab(label: String, on: Boolean, onClick: () -> Unit) {
    Text(label, color = if (on) Color.White else Color.White.copy(alpha = 0.5f), style = MaterialTheme.typography.titleSmall,
        modifier = Modifier.clip(RoundedCornerShape(50)).background(if (on) Color.White.copy(alpha = 0.14f) else Color.Transparent)
            .clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 6.dp))
}

/** The picture with the crop frame on it: drag inside to move it, drag the corner to size it. */
@Composable
private fun CropFrame(bmp: Bitmap, edit: PhotoEdit.Edit, onChange: (PhotoEdit.Edit) -> Unit) {
    val current by rememberUpdatedState(edit)
    var boxSize by remember { mutableStateOf(Size(1f, 1f)) }
    Box(Modifier.aspectRatio(bmp.width.toFloat() / bmp.height).onSizeChanged { boxSize = Size(it.width.toFloat(), it.height.toFloat()) }) {
        Image(bmp.asImageBitmap(), "Photo", Modifier.fillMaxSize(), contentScale = ContentScale.FillBounds)
        DrawCanvas(Modifier.fillMaxSize().testTag("photo-crop-frame").pointerInput(bmp.width, bmp.height) {
            var corner = false
            detectDragGestures(onDragStart = { at ->
                val c = current.crop
                val cx = (c.x + c.w) * boxSize.width; val cy = (c.y + c.h) * boxSize.height
                corner = (at - Offset(cx, cy)).getDistance() < 48.dp.toPx()
            }) { change, drag ->
                change.consume()
                val dx = drag.x / boxSize.width; val dy = drag.y / boxSize.height
                val c = current.crop
                onChange(current.copy(crop = if (corner) PhotoEdit.resized(c, dx, dy, current.aspect, bmp.width, bmp.height) else PhotoEdit.moved(c, dx, dy)))
            }
        }) {
            val c = edit.crop
            val l = c.x * this.size.width; val t = c.y * this.size.height
            val r = (c.x + c.w) * this.size.width; val b = (c.y + c.h) * this.size.height
            val veil = Color.Black.copy(alpha = 0.55f)
            drawRect(veil, Offset(0f, 0f), Size(this.size.width, t))
            drawRect(veil, Offset(0f, b), Size(this.size.width, this.size.height - b))
            drawRect(veil, Offset(0f, t), Size(l, b - t))
            drawRect(veil, Offset(r, t), Size(this.size.width - r, b - t))
            drawRect(Color.White, Offset(l, t), Size(r - l, b - t), style = Stroke(2.dp.toPx()))
            // Thirds.
            for (i in 1..2) {
                val x = l + (r - l) * i / 3f; val y = t + (b - t) * i / 3f
                drawLine(Color.White.copy(alpha = 0.35f), Offset(x, t), Offset(x, b))
                drawLine(Color.White.copy(alpha = 0.35f), Offset(l, y), Offset(r, y))
            }
            drawCircle(Color.White, 7.dp.toPx(), Offset(r, b))
        }
    }
}

/**
 * A picked file, as bytes to edit — only a still picture this app can re-encode, within the
 * in-memory bound; anything else (a video, a GIF, a document, a huge file) is null and goes out
 * the usual way.
 */
suspend fun editablePhoto(ctx: android.content.Context, uri: android.net.Uri): ByteArray? = withContext(Dispatchers.IO) {
    try {
        val mime = ctx.contentResolver.getType(uri)?.lowercase() ?: return@withContext null
        if (!mime.startsWith("image/") || mime == "image/gif") return@withContext null
        val limit = 30L * 1024 * 1024
        val data = ctx.contentResolver.openInputStream(uri)?.use { input ->
            val out = ByteArrayOutputStream(); val buf = ByteArray(64 * 1024); var total = 0L
            while (true) {
                val n = input.read(buf); if (n < 0) break
                total += n; if (total > limit) return@use null
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } ?: return@withContext null
        if (SafeImage.sendAsIs(data) || SafeImage.size(data) == null) null else data
    } catch (_: Exception) { null }
}
