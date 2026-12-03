package io.skwod.app

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Build 55: in a channel or a group, a member whose new security key is on hold FOR THIS USER
 * gets a small note by their name; tapping it offers what the direct conversation's banner
 * offers. Everyone else chats as usual.
 */
@Composable
fun KeyHoldNote(name: String, onClick: () -> Unit) {
    Row(Modifier.padding(start = 44.dp, top = 2.dp).clickable(onClick = onClick).testTag("key-held-note"), verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Filled.GppMaybe, null, tint = Color(0xFFFFA726), modifier = Modifier.size(13.dp))
        Spacer(Modifier.width(4.dp))
        Text(IdentityHold.channelNote(name), color = Color(0xFFFFA726).copy(alpha = 0.9f), fontSize = 11.sp)
    }
}

/**
 * Of [userIds], the ones whose key change is on hold here — each with the fingerprint of the key
 * set its note is drawn for ([IdentityHold.shownFor]). The decision is made for exactly that,
 * never for whatever is listed at the tap. Bounded; off the main thread.
 */
suspend fun keyHeldMembers(model: AppModel, userIds: Collection<String>, me: String?): Map<String, String> {
    val c = model.client ?: return emptyMap()
    return withContext(Dispatchers.IO) {
        val out = LinkedHashMap<String, String>()
        for (uid in userIds.filter { it.isNotEmpty() && it != me }.distinct().take(64)) {
            val st = try { c.contactStatus(uid) } catch (_: Exception) { null } ?: continue
            if (st.sendsHeld) out[uid] = st.acceptFingerprint
        }
        out
    }
}

/**
 * The decision behind a note: the banner's words; Verify (the safety number), Accept new key
 * (asks once) and Block this key — each for exactly the set shown (`acceptFingerprint`).
 */
@Composable
fun KeyHoldDialog(model: AppModel, userId: String, name: String, shown: String?, onDone: () -> Unit) {
    val scope = rememberCoroutineScope()
    var confirm by remember { mutableStateOf(false) }
    var verify by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    // What the note was drawn for, frozen when the dialog opened: a later read never replaces it.
    val frozen = remember(userId) { shown }
    // The held key was replaced while this was open: what it was drawn for is gone. Close; the
    // note is drawn again from the next read.
    val openedAt = remember(userId) { model.keyChangeRevision[userId] ?: 0 }
    if ((model.keyChangeRevision[userId] ?: 0) != openedAt) { LaunchedEffect(Unit) { onDone() } }
    fun decide(accept: Boolean) {
        val c = model.client ?: return
        // The set the note was drawn for — never re-read here. If it changed since, the core
        // refuses, nothing is trusted, and the note is drawn again for what is listed now.
        val drawn = frozen ?: return
        scope.launch {
            problem = try {
                withContext(Dispatchers.IO) {
                    if (accept) c.acceptIdentityChange(userId, "", drawn) else c.rejectIdentityChange(userId, drawn)
                }
                null
            } catch (_: uniffi.skwod_core.CoreException.IdentityChanged) {
                "Their devices changed again while you were deciding. Tap the note and decide again."
            } catch (e: Exception) {
                model.routeIfDeviceError(e); "Check your connection and try again."
            }
            Outbox.flush(model)
            if (problem == null) onDone()
        }
    }
    when {
        verify -> SafetyNumberDialog(name, userId, onChanged = { Outbox.kick(model) }, onClose = { verify = false; onDone() })
        confirm -> AlertDialog(onDismissRequest = { confirm = false },
            title = { Text(IdentityHold.acceptConfirmTitle(name)) },
            text = { Text(IdentityHold.acceptConfirmMessage(name)) },
            confirmButton = { TextButton(onClick = { confirm = false; decide(true) }) { Text(IdentityHold.ACCEPT) } },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } })
        else -> AlertDialog(onDismissRequest = onDone,
            title = { Text(IdentityHold.title(name)) },
            text = { Text(problem ?: IdentityHold.body(name)) },
            confirmButton = {
                Row {
                    TextButton(onClick = { verify = true }) { Text(IdentityHold.VERIFY) }
                    TextButton(onClick = { confirm = true }) { Text(IdentityHold.ACCEPT) }
                }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = { decide(false) }) { Text(IdentityHold.BLOCK, color = Color.White.copy(alpha = 0.6f)) }
                    TextButton(onClick = onDone) { Text("Cancel") }
                }
            })
    }
}
