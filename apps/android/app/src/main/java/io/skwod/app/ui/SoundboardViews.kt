package io.skwod.app

import android.content.Context
import android.media.AudioAttributes
import android.media.SoundPool
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.VolumeOff
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Headphones
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** How soundboard messages travel: a channel's hidden game lane, or (the debug lab) a loopback. */
interface SoundboardLink {
    /** Fire and forget: never waits, never throws. */
    fun send(msg: SoundboardMsg)
    /** Calls [onEvent] for every NEW message from now on, until cancelled. */
    suspend fun listen(onEvent: (SoundboardEvent) -> Unit)
}

/** The real one: hidden, encrypted, quiet messages on the channel's game lane ([GameSync]). */
class ChannelSoundboardLink(private val model: AppModel, private val channelId: String) : SoundboardLink {
    private val home = model.chat.spacesWorkspaceId

    override fun send(msg: SoundboardMsg) {
        model.launchJob {
            val c = Compose.sender(model.bound, home)?.client ?: return@launchJob
            try { c.queueChannelMessage(channelId, GAME_TAG + msg.toJson(), null, emptyList(), emptyList()) } catch (_: Exception) { return@launchJob }
            Outbox.kick(model)
        }
    }

    override suspend fun listen(onEvent: (SoundboardEvent) -> Unit) {
        val me = model.current?.userId ?: return
        val seen = HashSet<String>(); var first = true
        model.realtime.refreshLoop(30_000, match = { it.topic == "channel:$channelId" && it.event == "message" }) {
            val rows = withContext(Dispatchers.IO) { try { model.client?.fetchAuxMessages(channelId, me) } catch (_: Exception) { null } } ?: return@refreshLoop
            for (m in rows.sortedBy { it.createdAt }) {
                if (!seen.add(m.messageId) || first) continue   // what was there before we opened is history, not a press
                val body = m.content ?: continue
                if (!body.startsWith(GAME_TAG)) continue
                val msg = SoundboardMsg.fromJson(body.substring(GAME_TAG.length)) ?: continue
                val who = m.authorId?.takeUnless { it == "__me__" } ?: me
                withContext(Dispatchers.Main) { onEvent(SoundboardEvent(who, m.createdAt, msg)) }
            }
            first = false
        }
    }
}

/** Plays the pack (media volume, mixes with music). */
object SoundboardPlayer {
    private var pool: SoundPool? = null
    private val ids = HashMap<String, Int>()

    @Synchronized private fun load(ctx: Context): SoundPool = pool ?: SoundPool.Builder().setMaxStreams(6)
        .setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_GAME)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build()).build().also { p ->
            for (s in Soundboard.pack) ids[s.id] = p.load(ctx.applicationContext, s.raw, 1)
            pool = p
        }

    fun warm(ctx: Context) { try { load(ctx) } catch (_: Exception) {} }

    /** Hook for the debug lab's recording (it notes what was heard, and when). */
    @Volatile var onPlayed: ((String) -> Unit)? = null

    fun play(ctx: Context, s: Soundboard.Sound) {
        try { ids[s.id]?.let { load(ctx).play(it, 1f, 1f, 1, 0, 1f) } } catch (_: Exception) {}
        onPlayed?.invoke(s.id)
    }
}

/** One conversation's soundboard: what I press, what I hear, who listens. Lives as long as the screen. */
class SoundboardState(private val ctx: Context, val link: SoundboardLink, val me: String, private val hearOwn: Boolean = true) {
    var book by mutableStateOf(SoundboardBook()); private set
    var unmuted by mutableStateOf(false); private set
    var panelOpen by mutableStateOf(false)
    /** Ticks while something is moving, for the speaker's shake and fade. */
    var now by mutableLongStateOf(System.currentTimeMillis()); private set
    private var lastPress = 0L
    private var lastHeartbeat = 0L

    fun tick() { now = System.currentTimeMillis() }

    fun press(s: Soundboard.Sound) {
        val t = System.currentTimeMillis()
        if (hearOwn) SoundboardPlayer.play(ctx, s)            // I always hear my own
        if (t - lastPress < Soundboard.MIN_GAP_MS) return
        lastPress = t
        link.send(SoundboardMsg.Play(s.id))
    }

    fun setListening(on: Boolean) {
        if (on == unmuted) return
        unmuted = on
        lastHeartbeat = System.currentTimeMillis()
        link.send(SoundboardMsg.Listen(on))
    }

    /** While listening, say so now and then (a listener whose app was killed drops off by itself). */
    fun heartbeat() {
        val t = System.currentTimeMillis()
        if (unmuted && t - lastHeartbeat >= Soundboard.HEARTBEAT_MS) { lastHeartbeat = t; link.send(SoundboardMsg.Listen(true)) }
    }

    fun take(e: SoundboardEvent) {
        val (next, sound) = book.take(e, me, System.currentTimeMillis(), unmuted)
        book = next; tick()
        sound?.let { SoundboardPlayer.play(ctx, it) }
    }
}

/**
 * A soundboard for one conversation. Listening switches off when the conversation stops being on
 * screen: app in the background, screen locked ([Lifecycle.Event.ON_STOP]), conversation left
 * (disposed) or not [onScreen].
 */
@Composable
fun rememberSoundboard(link: SoundboardLink, me: String, onScreen: Boolean, hearOwn: Boolean = true): SoundboardState {
    val ctx = LocalContext.current
    val state = remember(link) { SoundboardState(ctx, link, me, hearOwn) }
    LaunchedEffect(link) { SoundboardPlayer.warm(ctx); link.listen { state.take(it) } }
    LaunchedEffect(state.unmuted) { while (state.unmuted) { delay(5_000); state.heartbeat() } }
    if (!SpeakerRule.keepListening(state.unmuted, onScreen)) state.setListening(false)
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner, state) {
        val obs = LifecycleEventObserver { _, ev -> if (ev == Lifecycle.Event.ON_STOP) state.setListening(false) }
        owner.lifecycle.addObserver(obs)
        onDispose { owner.lifecycle.removeObserver(obs); state.setListening(false) }
    }
    return state
}

/**
 * The listener's speaker: faint, shaking while sounds play, muted until tapped. Hidden when nobody
 * is pressing; it lingers [Soundboard.SHOW_MS] after the last sound so there's time to reach it.
 * While listening it stays (faint) so it can always be muted again.
 */
@Composable
fun SoundboardSpeaker(sb: SoundboardState, nameOf: (String) -> String, modifier: Modifier = Modifier) {
    val shown = SpeakerRule.shown(sb.now, sb.book.lastPlayAt, sb.unmuted)
    LaunchedEffect(shown, sb.book.lastPlayAt) { while (SpeakerRule.shown(System.currentTimeMillis(), sb.book.lastPlayAt, sb.unmuted)) { sb.tick(); delay(40) } ; sb.tick() }
    if (!shown) return
    val alpha = SpeakerRule.alpha(sb.now, sb.book.lastPlayAt, sb.unmuted)
    if (alpha <= 0.01f) return
    val shake = SpeakerRule.shaking(sb.now, sb.book.lastPlayAt)
    val phase = (sb.now % 120) / 120f * 2 * Math.PI
    Column(modifier.graphicsLayer { this.alpha = alpha }, horizontalAlignment = Alignment.CenterHorizontally) {
        Box(
            Modifier.size(58.dp)
                .graphicsLayer {
                    if (shake) { rotationZ = (kotlin.math.sin(phase) * 9).toFloat(); translationX = (kotlin.math.cos(phase * 2) * 4).toFloat() }
                }
                .clip(CircleShape).background(Color(0xFF0B0820).copy(alpha = 0.75f))
                .border(1.5.dp, if (sb.unmuted) SkAccent else Color.White.copy(alpha = 0.7f), CircleShape)
                .clickable { sb.setListening(!sb.unmuted) },
            contentAlignment = Alignment.Center,
        ) {
            Icon(if (sb.unmuted) Icons.AutoMirrored.Filled.VolumeUp else Icons.AutoMirrored.Filled.VolumeOff,
                if (sb.unmuted) "Mute soundboard" else "Listen to the soundboard",
                tint = if (sb.unmuted) SkAccent else Color.White, modifier = Modifier.size(30.dp))
        }
        Spacer(Modifier.height(3.dp))
        val who = sb.book.lastPlayBy?.let(nameOf)
        Text(if (sb.unmuted) "listening · tap to mute" else (who?.let { "$it · tap to hear" } ?: "tap to hear"),
            color = Color.White, fontSize = 10.sp, fontFamily = PixelFont, textAlign = TextAlign.Center,
            modifier = Modifier.background(Color(0xFF0B0820).copy(alpha = 0.6f)).padding(horizontal = 4.dp, vertical = 1.dp))
    }
}

/** One line of the conversation, as the soundboard's incoming strip shows it. */
data class SoundboardChatLine(val id: String, val who: String, val text: String, val mine: Boolean)

/**
 * The soundboard, opened from the games menu at the top of a conversation: it covers the messages
 * with big pads, but the newest messages still come in at the top, so nothing is missed while
 * pressing. Who is listening is shown above the pads. The message box below stays usable.
 */
@Composable
fun SoundboardOverlay(sb: SoundboardState, recent: List<SoundboardChatLine>, nameOf: (String) -> String, onClose: () -> Unit, modifier: Modifier = Modifier) {
    LaunchedEffect(Unit) { while (true) { sb.tick(); delay(5_000) } }
    // Messages that arrive while it's open are marked for a few seconds.
    val openedWith = remember { recent.map { it.id }.toSet() }
    Column(modifier.background(Color(0xFF0B0820).copy(alpha = 0.97f)).padding(horizontal = 10.dp, vertical = 8.dp)) {
        Text("INCOMING", color = Color.White.copy(alpha = 0.4f), fontFamily = PixelFont, fontSize = 10.sp)
        Column(Modifier.fillMaxWidth().animateContentSize().padding(top = 2.dp, bottom = 6.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            for (line in recent.takeLast(3)) {
                val fresh = line.id !in openedWith && !line.mine
                Row(Modifier.fillMaxWidth().background(if (fresh) SkAccent.copy(alpha = 0.16f) else Color.White.copy(alpha = 0.04f))
                    .padding(horizontal = 8.dp, vertical = 5.dp)) {
                    Text(if (line.mine) "You" else line.who, color = if (line.mine) SkAccent else Color.White, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                    Spacer(Modifier.width(6.dp))
                    Text(line.text, color = Color.White.copy(alpha = 0.85f), fontSize = 12.sp, maxLines = 2)
                }
            }
        }
        AccentHairline(Modifier.padding(vertical = 4.dp))
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(bottom = 6.dp)) {
            Text("SOUNDBOARD", color = SkAccent, fontFamily = PixelFont, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.weight(1f))
            Icon(Icons.Filled.Close, "Close the soundboard", tint = Color.White.copy(alpha = 0.6f),
                modifier = Modifier.size(22.dp).clickable { onClose() })
        }
        val listeners = sb.book.listeners(sb.now).map(nameOf)
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(bottom = 8.dp)) {
            Icon(Icons.Filled.Headphones, null, tint = if (listeners.isEmpty()) Color.White.copy(alpha = 0.35f) else SkAccent, modifier = Modifier.size(15.dp))
            Spacer(Modifier.width(5.dp))
            Text(SpeakerRule.listenersLine(listeners) ?: "Nobody's listening yet. They see a muted speaker.",
                color = if (listeners.isEmpty()) Color.White.copy(alpha = 0.45f) else SkAccent, fontSize = 12.sp, maxLines = 1)
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            for (rowSounds in Soundboard.pack.chunked(2)) {
                Row(Modifier.weight(1f).fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (s in rowSounds) {
                        Column(
                            Modifier.weight(1f).fillMaxHeight().bevel().background(Color.White.copy(alpha = 0.07f), RoundedCornerShape(2.dp))
                                .clickable { sb.press(s) },
                            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center,
                        ) {
                            Text(s.emoji, fontSize = 30.sp)
                            Text(s.label, color = Color.White.copy(alpha = 0.85f), fontSize = 13.sp)
                        }
                    }
                }
            }
        }
    }
}
