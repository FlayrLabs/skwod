package io.skwod.app

import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.launch
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.MaterialTheme
import androidx.compose.material.icons.filled.Add
import androidx.compose.foundation.layout.padding

/**
 * The long-press menu of a server (rail tile, overview row). What it offers is [ServerMenu.items]:
 * mute, invite, and — for the owner — icon and permissions, then Delete server; for everyone
 * else, Leave server. Both end with a confirmation; Delete is spelled out.
 */
@Composable
fun ServerActionsMenu(
    expanded: Boolean, group: ServerGroup, onDismiss: () -> Unit,
    onInvite: () -> Unit, onIcon: () -> Unit, onPermissions: () -> Unit,
) {
    val ctx = LocalContext.current
    val model = AppModel.get(ctx)
    val scope = rememberCoroutineScope()
    // The core's PINNED owner decides ([ServerMenu.ownership]); the host's owner_id is only a
    // hint, used when nothing is pinned — and then every choice carries a warning.
    var pinnedOwner by remember(group.serverId) { mutableStateOf<String?>(null) }
    LaunchedEffect(group.serverId, expanded) { if (expanded) pinnedOwner = model.pinnedServerOwner(group.serverId) }
    // Owner, Manage Invites or Administrator ([InviteRule]): the standing invite link to copy.
    var mayInvite by remember(group.serverId) { mutableStateOf(false) }
    LaunchedEffect(group.serverId, expanded) { if (expanded) mayInvite = model.mayCreateInvites(group.serverId) == true }
    val ownership = ServerMenu.ownership(pinnedOwner, model.session?.userId)
    val hostSaysOwner = ServerList.hostSaysOwner(model.serverOwners, group.serverId, model.session?.userId)
    val isOwner = ownership == ServerMenu.Ownership.OWNER
    var muting by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf(false) }
    var renameText by remember { mutableStateOf("") }
    var newChannel by remember { mutableStateOf(false) }
    var channelText by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf<ServerMenu.Item?>(null) }
    var busy by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    val keys = ServerMenu.muteKeys(group.channels.map { it.channelId })
    model.muteRevision.intValue
    val muted = keys.isNotEmpty() && keys.all { model.muteHolds(it) }

    DropdownMenu(expanded = expanded, onDismissRequest = onDismiss) {
        for (item in ServerMenu.items(ownership, hostSaysOwner)) when (item) {
            ServerMenu.Item.MUTE -> DropdownMenuItem(text = { Text(if (muted) "Unmute server" else "Mute server…") },
                onClick = { onDismiss(); if (muted) keys.forEach { model.unmute(it) } else muting = true },
                leadingIcon = { Icon(if (muted) Icons.Filled.Notifications else Icons.Filled.NotificationsOff, null) })
            ServerMenu.Item.INVITE -> DropdownMenuItem(text = { Text("Invite people") }, onClick = { onDismiss(); onInvite() },
                leadingIcon = { Icon(Icons.Filled.PersonAdd, null) })
            ServerMenu.Item.NEW_CHANNEL -> DropdownMenuItem(text = { Text("New channel") }, onClick = { onDismiss(); channelText = ""; problem = null; newChannel = true },
                leadingIcon = { Icon(Icons.Filled.Add, null) })
            // Everyone keeps the Skwod link (it lets nobody in); members who may invite also get the
            // server's standing invite link as its own item (the maintainer's call: never swapped).
            ServerMenu.Item.COPY_LINK -> {
                if (mayInvite) DropdownMenuItem(text = { Text(InviteRule.COPY_INVITE_LINK) }, onClick = {
                    onDismiss()
                    scope.launch {
                        val link = model.standingInvite(group.serverId)?.code?.let { model.inviteLinkFor(it) }
                        if (link == null) {
                            android.widget.Toast.makeText(ctx, StandingInvite.FAILED, android.widget.Toast.LENGTH_SHORT).show()
                            return@launch
                        }
                        SecureClipboard.copy(ctx, link)
                        if (!CopyFeedback.systemConfirms(android.os.Build.VERSION.SDK_INT))
                            android.widget.Toast.makeText(ctx, "Copied", android.widget.Toast.LENGTH_SHORT).show()
                    }
                }, leadingIcon = { Icon(Icons.Filled.Link, null) })
                model.skwodLink()?.let { link ->
                DropdownMenuItem(text = { Text(InviteRule.COPY_LINK) }, onClick = {
                    onDismiss()
                    SecureClipboard.copy(ctx, link)
                    // The menu is gone, so nothing on screen can say "Copied": Android 13+ shows its
                    // own confirmation; older releases get a short toast.
                    if (!CopyFeedback.systemConfirms(android.os.Build.VERSION.SDK_INT))
                        android.widget.Toast.makeText(ctx, "Copied", android.widget.Toast.LENGTH_SHORT).show()
                }, leadingIcon = { Icon(Icons.Filled.Link, null) })
                }
            }
            ServerMenu.Item.RENAME -> DropdownMenuItem(text = { Text("Rename server…") }, onClick = { onDismiss(); renameText = group.name; renaming = true },
                leadingIcon = { Icon(Icons.Filled.Edit, null) })
            ServerMenu.Item.ICON -> DropdownMenuItem(text = { Text("Change server icon") }, onClick = { onDismiss(); onIcon() },
                leadingIcon = { Icon(Icons.Filled.Image, null) })
            ServerMenu.Item.PERMISSIONS -> DropdownMenuItem(text = { Text("Manage permissions") }, onClick = { onDismiss(); onPermissions() },
                leadingIcon = { Icon(Icons.Filled.Shield, null) })
            ServerMenu.Item.LEAVE -> DropdownMenuItem(text = { Text("Leave server", color = skTone(Color(0xFFF87171))) },
                onClick = { onDismiss(); confirm = item }, leadingIcon = { Icon(Icons.Filled.Logout, null, tint = skTone(Color(0xFFF87171))) })
            ServerMenu.Item.DELETE -> DropdownMenuItem(text = { Text("Delete server", color = skTone(Color(0xFFF87171))) },
                onClick = { onDismiss(); confirm = item }, leadingIcon = { Icon(Icons.Filled.DeleteForever, null, tint = skTone(Color(0xFFF87171))) })
        }
    }

    if (newChannel) AlertDialog(
        onDismissRequest = { if (!busy) newChannel = false },
        title = { Text("New channel in ${group.name}") },
        text = {
            Column {
                OutlinedTextField(channelText, { channelText = it.take(ChannelName.MAX) }, singleLine = true, enabled = !busy,
                    placeholder = { Text("channel-name") }, prefix = { Text("#") })
                problem?.let { Text(it, color = skTone(Color(0xFFF87171)), style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(top = 6.dp)) }
            }
        },
        confirmButton = { TextButton(enabled = !busy && ChannelName.cleaned(channelText) != null, onClick = {
            busy = true; problem = null
            scope.launch {
                problem = model.createChannel(group.serverId, group.name, channelText)
                busy = false
                if (problem == null) newChannel = false
            }
        }) { Text(if (busy) "Creating…" else "Create") } },
        dismissButton = { TextButton(enabled = !busy, onClick = { newChannel = false }) { Text("Cancel") } })

    if (muting) AlertDialog(
        onDismissRequest = { muting = false },
        title = { Text("Mute ${group.name}") },
        text = {
            Column {
                MuteList.Duration.values().forEach { d ->
                    TextButton(onClick = { keys.forEach { model.mute(it, d) }; muting = false }) { Text(d.label) }
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = { muting = false }) { Text("Cancel") } },
    )

    // Rename for everyone: sealed under the server's key; every member's sidebar picks it up.
    if (renaming) AlertDialog(
        onDismissRequest = { if (!busy) { renaming = false; problem = null } },
        title = { Text("Rename ${group.name}") },
        text = {
            Column {
                OutlinedTextField(renameText, { renameText = it.take(ServerName.MAX + 20) }, singleLine = true, label = { Text("Server name") })
                Text("Everyone in the server sees the new name. It's end-to-end encrypted, like the old one.")
                problem?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy, onClick = {
                busy = true; problem = null
                scope.launch {
                    val err = model.renameServer(group.serverId, renameText)
                    busy = false
                    if (err == null) renaming = false else problem = err
                }
            }) { Text(if (busy) "…" else "Save") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = { renaming = false; problem = null }) { Text("Cancel") } },
    )

    confirm?.let { what ->
        val deleting = what == ServerMenu.Item.DELETE
        AlertDialog(
            onDismissRequest = { if (!busy) { confirm = null; problem = null } },
            title = { Text(if (deleting) "Delete ${group.name} for everyone?" else "Leave ${group.name}?") },
            text = {
                Column {
                    Text(if (deleting) "Deletes the server, every channel and every message in it, for every member. This can't be undone."
                         else "You stop getting its messages, and this device forgets its keys. To come back you need a new invite.")
                    if (ServerMenu.warns(ownership)) Text("Skwod couldn't confirm who owns this server on this device — only the host says so. " +
                        (if (deleting) "If you are not its owner, the host will refuse." else "If you own it, the host will refuse; delete it instead."),
                        color = skTone(Color(0xFFFFA726)))
                    problem?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(enabled = !busy, onClick = {
                    busy = true; problem = null
                    scope.launch {
                        val err = if (deleting) model.deleteServer(group.serverId) else model.leaveServer(group.serverId)
                        busy = false
                        if (err == null) confirm = null else problem = err
                    }
                }) { Text(if (busy) "…" else if (deleting) "Delete server" else "Leave", color = skTone(Color(0xFFF87171))) }
            },
            dismissButton = { TextButton(enabled = !busy, onClick = { confirm = null; problem = null }) { Text("Cancel") } },
        )
    }
}

/**
 * The long-press menu of a skwod (host) entry ([SkwodMenu.items]): a skwod that is not open only
 * opens (or logs in); the open one can be muted, its devices shown, signed out of, or removed
 * from this device — the same dialogs as in Profile.
 */
@Composable
fun SkwodActionsMenu(
    expanded: Boolean, w: Workspace, onDismiss: () -> Unit,
    onOpen: () -> Unit, onSignOut: () -> Unit, onRemoved: () -> Unit,
) {
    val model = AppModel.get(LocalContext.current)
    var muting by remember { mutableStateOf(false) }
    var forgetting by remember { mutableStateOf(false) }
    var devices by remember { mutableStateOf(false) }
    var erase by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf(false) }
    DropdownMenu(expanded = expanded, onDismissRequest = onDismiss) {
        val items = SkwodMenu.items(isOpen = w.localId == model.current?.localId, signedOut = w.isSignedOut,
            duplicate = WorkspaceLabel.hasTwin(w, model.workspaces), instanceOwner = model.isInstanceOwner)
        for (item in items) when (item) {
            SkwodMenu.Item.OPEN -> DropdownMenuItem(text = { Text("Open ${w.displayName}") }, onClick = { onDismiss(); onOpen() },
                leadingIcon = { Icon(Icons.Filled.SwapHoriz, null) })
            SkwodMenu.Item.LOG_IN -> DropdownMenuItem(text = { Text("Log in again") }, onClick = { onDismiss(); onOpen() },
                leadingIcon = { Icon(Icons.Filled.Login, null) })
            SkwodMenu.Item.MUTE -> MuteMenuItem(model, MuteList.SKWOD, onPick = { muting = true }, onDone = onDismiss)
            SkwodMenu.Item.DEVICES -> DropdownMenuItem(text = { Text("Devices & security") }, onClick = { onDismiss(); devices = true },
                leadingIcon = { Icon(Icons.Filled.Devices, null) })
            SkwodMenu.Item.SIGN_OUT -> DropdownMenuItem(text = { Text("Sign out of this Skwod") }, onClick = { onDismiss(); onSignOut() },
                leadingIcon = { Icon(Icons.Filled.Logout, null) })
            SkwodMenu.Item.RENAME -> DropdownMenuItem(text = { Text("Rename on host") }, onClick = { onDismiss(); renaming = true },
                leadingIcon = { Icon(Icons.Filled.Edit, null) })
            SkwodMenu.Item.REMOVE_DUPLICATE -> DropdownMenuItem(text = { Text("Remove this duplicate") },
                onClick = { onDismiss(); model.removeDuplicate(w.localId) },
                leadingIcon = { Icon(Icons.Filled.ContentCopy, null) })
            SkwodMenu.Item.FORGET_SIGNED_OUT -> DropdownMenuItem(text = { Text("Remove from this phone", color = skTone(Color(0xFFF87171))) },
                onClick = { onDismiss(); forgetting = true }, leadingIcon = { Icon(Icons.Filled.PhonelinkErase, null, tint = skTone(Color(0xFFF87171))) })
            SkwodMenu.Item.REMOVE_FROM_DEVICE -> DropdownMenuItem(text = { Text("Remove from this device", color = skTone(Color(0xFFF87171))) },
                onClick = { onDismiss(); erase = true }, leadingIcon = { Icon(Icons.Filled.PhonelinkErase, null, tint = skTone(Color(0xFFF87171))) })
        }
    }
    if (muting) MuteDialog(model, MuteList.SKWOD) { muting = false }
    if (forgetting) {
        val scope = rememberCoroutineScope()
        AlertDialog(onDismissRequest = { forgetting = false },
            title = { Text("Remove ${w.displayName} from this phone?") },
            text = { Text("You're signed out of it. This phone forgets it: its messages and keys here are deleted. Your account on it isn't touched, and nothing is sent to it. Your other Skwods stay as they are.") },
            confirmButton = { TextButton(onClick = { forgetting = false; scope.launch { model.forgetSignedOut(w.localId) } }) { Text("Remove", color = skTone(Color(0xFFF87171))) } },
            dismissButton = { TextButton(onClick = { forgetting = false }) { Text("Cancel") } })
    }
    if (devices) DevicesDialog { devices = false }
    if (erase) EraseDeviceDialog(onClose = { erase = false }, onErased = { erase = false; onRemoved() })
    if (renaming) RenameOnHostDialog(initial = w.instanceName ?: "", onClose = { renaming = false })
}

/** The instance owner names the skwod on its host; every member sees it beside the host key. */
@Composable
private fun RenameOnHostDialog(initial: String, onClose: () -> Unit) {
    val model = AppModel.get(LocalContext.current)
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf(initial) }
    var busy by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text("Rename on host") },
        text = {
            Column {
                Text("Every member sees this name, with the host key beside it. Letters, digits, spaces, - _ ' & and emoji; up to ${SkwodName.MAX}. Leave it empty to clear it.")
                OutlinedTextField(value = text, onValueChange = { text = it; problem = null }, singleLine = true,
                    label = { Text("Skwod name") }, isError = problem != null,
                    supportingText = problem?.let { p -> { Text(p) } })
            }
        },
        confirmButton = {
            TextButton(enabled = !busy, onClick = {
                busy = true
                scope.launch {
                    val failed = model.setInstanceName(text)
                    busy = false
                    if (failed == null) onClose() else problem = failed
                }
            }) { Text("Rename") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text("Cancel") } },
    )
}
