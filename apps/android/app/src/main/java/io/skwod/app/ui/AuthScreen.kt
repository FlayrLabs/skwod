package io.skwod.app

import androidx.compose.foundation.Image
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.imePadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Turn a failed sign-up / log-in into one sentence a person can act on (never the raw error). */
internal fun authError(e: Exception, signup: Boolean): String {
    if (e is InviteException) return e.message ?: "That doesn't look like a Skwod invite."
    if (e is SkwodIdentityException) return e.message ?: "Couldn't confirm this Skwod. Try again."
    if (e is uniffi.skwod_core.CoreException.UpdateRequired) {
        return "Update required: this Skwod and this app use different encryption versions. Update Skwod, or ask your host to update the server."
    }
    if (e is P2PConnectTimeout) {
        return "Couldn't reach your host. Their computer may be off, asleep or offline — or this network may block the connection. Try again, or switch between Wi-Fi and mobile data, and check that “Use a relay when needed” is on in Skwod's settings."
    }
    val d = (when (e) {
        is uniffi.skwod_core.CoreException.Engine -> e.detail
        is uniffi.skwod_core.CoreException.Invalid -> e.detail
        else -> e.message ?: ""
    }).lowercase()
    return when {
        d.contains("could not reach") || d.contains("unreachable") || d.contains("timed out") || d.contains("timeout") ->
            "Couldn't reach your host. Their computer may be off, asleep or offline — or this network may block the connection. Try again, or switch between Wi-Fi and mobile data, and check that “Use a relay when needed” is on in Skwod's settings."
        // A valid invite whose waiting places are taken (the server says so in words): the
        // invite is fine, the host has to let people in. Same sentence as the Apple app.
        d.contains("invite full") -> "This invite already has a lot of people waiting to be let in. Ask your host to approve them (or send you a new invite), then try again."
        d.contains("403") || d.contains("forbidden") -> if (signup) "That invite isn't valid any more. Ask your host for a fresh one." else "Wrong username or password."
        d.contains("409") || d.contains("conflict") -> "That username is taken."
        d.contains("401") || d.contains("unauthorized") -> "Wrong username or password."
        d.contains("429") || d.contains("rate") -> "Too many attempts — wait a minute."
        d.contains("password too short") || d.contains("400") -> "Check the username (a–z, 0–9, _) and password (min 8)."
        d.contains("connect") || d.contains("dns") || d.contains("host") -> "Can't reach that Skwod. Check the invite or address."
        else -> "Something went wrong. Try again."
    }
}

/**
 * Connect to a skwod — visually matched to the iOS AuthView: centered logo tile, pill fields with
 * leading icons, one "Continue".
 *
 * One way in ([AccountFlow]): paste or open a link (an invite, or the Skwod link from a device you
 * already use), type a username and password, "Continue". What Continue sends first depends on
 * the link: a skwod this device knows → sign in (a refused sign-in on an invite OFFERS a new
 * account, made only after a confirm and the password again); a new skwod with an invite code →
 * create the account (the password twice; a sign-in there only after an explicit "Sign in"); a new
 * skwod without a code → a one-time "Sign in to …?" with its key, then sign in. No password goes
 * to a host whose pinned key failed its check. Every route goes through [LoginAddress.parse] —
 * a link only ever PREFILLS this form. Hosting is a Mac / Docker feature, so there's no host
 * option here.
 */
@Composable
fun AuthScreen(onDone: () -> Unit) {
    val ctx = LocalContext.current
    val model = AppModel.get(ctx)
    val scope = rememberCoroutineScope()
    // The app's (adaptive) squid icon, rasterized so Compose can draw it — the one splash of color.
    val logo = remember {
        val d = ctx.packageManager.getApplicationIcon(ctx.packageName)
        val bmp = android.graphics.Bitmap.createBitmap(192, 192, android.graphics.Bitmap.Config.ARGB_8888)
        val canvas = android.graphics.Canvas(bmp)
        d.setBounds(0, 0, 192, 192); d.draw(canvas)
        bmp.asImageBitmap()
    }
    // Hosts the person said yes to in "Sign in to …?" — addresses only, nothing secret.
    var confirmedHosts by remember { mutableStateOf(ConfirmedHosts.all(ctx)) }
    fun rememberConfirmed(address: String) { confirmedHosts = ConfirmedHosts.add(ctx, address) }
    var link by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var passwordAgain by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var info by remember { mutableStateOf<String?>(null) }
    var reconnectName by remember { mutableStateOf<String?>(null) }
    var scanning by remember { mutableStateOf(false) }
    // A device pairing by a scanned or pasted "Add a device" code (build 48).
    var pairing by remember { mutableStateOf<uniffi.skwod_core.PairingOffer?>(null) }
    // What the host says about the invite in the form, asked BEFORE any name or password is
    // typed: an expired / used / unknown invite is reported here.
    var inviteProblem by remember { mutableStateOf<String?>(null) }
    var inviteNote by remember { mutableStateOf<String?>(null) }
    var checkingInvite by remember { mutableStateOf(false) }
    // What a link, a scanned code or the clipboard put into the form (as opposed to what the
    // user typed): while the field still holds exactly this, no host is contacted ([InviteDial]).
    var adopted by remember { mutableStateOf<String?>(null) }
    // After a refused sign-in on an invite to a known skwod: offer, then confirm, a new account.
    var offerCreate by remember { mutableStateOf(false) }
    var confirmCreate by remember { mutableStateOf(false) }
    // On a new skwod's invite: "Sign in" was tapped after "already taken" (the only way a
    // password is tried there as a sign-in), and the "already taken" that offers it.
    var chosenSignIn by remember { mutableStateOf(false) }
    var takenName by remember { mutableStateOf(false) }
    // "Sign in to …?" is on screen (a new skwod reached by a link without a code).
    var confirmingHost by remember { mutableStateOf(false) }
    fun mayDial(field: String, address: SkwodAddress): Boolean = InviteDial.mayDial(field, adopted, knownHost = model.workspaceFor(address) != null)

    fun backToForm() { offerCreate = false; confirmCreate = false; passwordAgain = "" }

    /**
     * Take an invite (or Skwod link) from a deep link, a QR scan or the clipboard: validate, then
     * prefill. An "Add a device" code goes to pairing instead.
     */
    fun adoptInvite(raw: String) {
        // An "Add a device" QR (build 48). Anyone can print a QR, so a scanned one never leads to a
        // password prompt: pairing needs none. The dialog names the host and account, and the
        // person approves on the device they already use (PairNewDeviceDialog).
        if (PairingCopy.looksLikePairingCode(raw)) {
            try {
                pairing = uniffi.skwod_core.pairingQrDecode(raw.trim(), (System.currentTimeMillis() / 1000).toULong())
                error = null; info = null
            } catch (e: Exception) {
                error = "That QR code isn't from Skwod's “Add a device”, or it expired. Make a new one on your other device."; info = null
            }
            return
        }
        val parsed = try { LoginAddress.parse(raw) } catch (e: InviteException) { error = e.message; info = null; return }
        error = null
        link = raw.trim(); adopted = link
        info = when {
            parsed.joinCode == null -> "Skwod link ready. Sign in with your username and password."
            // Build 52: the owner's one-time setup link is said as that, not as an invite.
            OwnerSetupLink.isSetupCode(parsed.joinCode) -> OwnerSetupLink.OWNER_NOTE
            else -> "Invite ready."
        }
    }

    // A tapped skwod:// link (or one handed over while the app was already open), or a skwod
    // asking to be signed in to again (address + username prefilled).
    LaunchedEffect(model.pendingInvite) {
        model.pendingInvite?.let {
            adoptInvite(it); model.pendingInvite = null
            model.pendingLoginName?.let { name -> if (username.isEmpty()) username = name }
            model.pendingLoginName = null
        }
    }
    LaunchedEffect(link) { chosenSignIn = false; takenName = false; confirmingHost = false; backToForm() }
    LaunchedEffect(username, password) { if (offerCreate || confirmCreate) { backToForm(); error = null } }
    LaunchedEffect(username) { takenName = false }

    val parsed = try { LoginAddress.parse(link) } catch (_: InviteException) { null }
    // The invite's code, normalised — only ever sent to CREATE an account.
    val inviteCode = parsed?.joinCode?.let { AuthForm.signupCode(it, "") }
    // By key for a p2p skwod; a classic https one counts only with a pinned key, checked before
    // the password goes ([pinCheck]) — an address alone is not proof.
    val knownHost = when (val a = parsed?.address) {
        is SkwodAddress.P2p -> model.workspaceFor(a) != null || model.knownServers().any { it.first == a.stored }
        is SkwodAddress.Https -> model.workspaceFor(a)?.pinnedKey != null
        null -> false
    }
    val request = AccountFlow.firstRequest(knownHost, inviteCode != null,
        hostConfirmed = parsed?.address?.stored?.let { it in confirmedHosts } == true,
        chosenSignIn = chosenSignIn)
    val newSkwodSignUp = !offerCreate && !confirmCreate && request == AccountFlow.Request.SIGN_UP
    // The name this device already knows for that skwod (or a classic server's domain);
    // the host tells its name to members only, and nothing is asked of it for this.
    val entryName: String? = remember(parsed?.address, model.workspaces) {
        parsed?.address?.let { a ->
            model.workspaceFor(a)?.displayName ?: model.knownServers().firstOrNull { it.first == a.stored }?.second
                ?: (a as? SkwodAddress.Https)?.url?.let { try { java.net.URI(it).host } catch (_: Exception) { null } }
        }
    }
    val fingerprint: String? = when (val a = parsed?.address) {
        is SkwodAddress.P2p -> "Host key ${InviteLink.shortKey(a.nodeId)}"
        is SkwodAddress.Https -> try { java.net.URI(a.url).host } catch (_: Exception) { null }
        null -> null
    }

    val usernameHint: String? = when {
        username.isEmpty() -> null
        username.length !in 3..32 || !username.all { it.isDigit() || (it in 'a'..'z') || it == '_' } ->
            "Usernames are 3–32 characters: a–z, 0–9, underscore."
        else -> null
    }
    val creating = confirmCreate || newSkwodSignUp
    val createCheck = AccountFlow.createCheck(creating, inviteCode, username.trim().lowercase(), password, passwordAgain)
    val createHint: String? = if (passwordAgain.isEmpty() && createCheck != AccountFlow.CreateCheck.TOO_SHORT &&
        createCheck != AccountFlow.CreateCheck.NO_INVITE_CODE) null else AccountFlow.problem(createCheck)
    val formValid = usernameHint == null && parsed != null && username.isNotBlank() && password.isNotBlank()
    val createValid = createCheck == AccountFlow.CreateCheck.OK && inviteProblem == null

    // Debounced, classic https skwods only: if the pasted address is a skwod you already belong to
    // (its tunnel address just moved), offer a credential-free Reconnect. A p2p address is a key
    // and never moves, so there is nothing to look up for it.
    val pastedAddr = link.substringBefore("#")
    LaunchedEffect(pastedAddr) {
        reconnectName = null
        val a = try { LoginAddress.forLogin(pastedAddr) } catch (_: InviteException) { return@LaunchedEffect }
        if (a !is SkwodAddress.Https || !a.url.startsWith("https://")) return@LaunchedEffect
        // An address that only arrived in a link is not contacted until the user acts.
        if (!mayDial(link, a)) return@LaunchedEffect
        delay(600)
        reconnectName = try { model.knownSkwodName(a.url) } catch (_: Exception) { null }
    }

    // Debounced so typing / pasting settles first. The check is unauthenticated and sends only
    // the code to the host the link names; it never joins anything. It runs for what the user
    // typed or pasted into the field themselves — not for a link that was merely opened.
    LaunchedEffect(link, inviteCode) {
        inviteProblem = null; inviteNote = null; checkingInvite = false
        val p = try { LoginAddress.parse(link.trim()) } catch (_: InviteException) { return@LaunchedEffect }
        val code = inviteCode ?: return@LaunchedEffect
        // A tapped link only prefills: its host learns nothing (this device's address, that
        // Skwod is installed) until the user presses the button — the join itself then checks.
        if (!mayDial(link, p.address)) { inviteNote = InviteDial.HELD_NOTE; return@LaunchedEffect }
        delay(500)
        checkingInvite = true
        try {
            val check = withContext(Dispatchers.IO) { model.checkInvite(p.address, code) }
            inviteProblem = InviteProblems.message(check.valid, check.reason, code)
            if (check.valid && check.requiresApproval) inviteNote = "If you're new here, the host has to let you in after you sign up."
        } catch (e: kotlinx.coroutines.CancellationException) { throw e
        } catch (_: Exception) {
            // Could not ask (host off / asleep): say so, but do not block — the join decides.
            inviteNote = "Couldn't reach the host to check this invite yet. Their computer may be off or asleep."
        } finally { checkingInvite = false }
    }

    /**
     * The host's key check, before anything that carries a password. A p2p host proves its key by
     * answering at all (the dial is by key); an https host that claims to be a skwod you're in
     * (instanceId match) but fails the pinned-key proof is an impostor echoing public values.
     */
    suspend fun pinCheck(address: SkwodAddress): AccountFlow.PinCheck = when (address) {
        is SkwodAddress.P2p -> AccountFlow.PinCheck.KEY_PROVEN
        is SkwodAddress.Https -> withContext(Dispatchers.IO) {
            when {
                address.url.startsWith("https://") && model.impersonatesKnownSkwod(address.url) -> AccountFlow.PinCheck.MISMATCH
                else -> when (model.provesPinnedKey(address)) {
                    true -> AccountFlow.PinCheck.KEY_PROVEN
                    false -> AccountFlow.PinCheck.MISMATCH
                    null -> AccountFlow.PinCheck.UNPINNED
                }
            }
        }
    }
    val impostor = "That address claims to be a Skwod you're in but failed its security check — don't enter your password."

    /** Sign in. Never creates an account. */
    fun signIn(hostJustConfirmed: Boolean = false) {
        if (busy) return
        // A new skwod reached without a code: never before "Sign in to …?" was answered.
        if (request == AccountFlow.Request.CONFIRM_HOST && !hostJustConfirmed) { confirmingHost = true; return }
        error = null; offerCreate = false; confirmCreate = false
        val raw = link.trim()
        val address = try { LoginAddress.forLogin(raw) } catch (e: InviteException) { error = e.message; return }
        val hasCode = inviteCode != null
        val name = username.trim().lowercase()
        val afterTaken = chosenSignIn && !knownHost
        busy = true
        scope.launch {
            try {
                // Already in this skwod with this account: switch to it. The invite's code may join
                // one more of its servers — no second account — but only after the same explicit
                // "Join a server in …?" a tapped link gets ([AppModel.confirmJoin]); nothing is
                // joined until the person says yes.
                val existing = model.workspaceFor(address)
                if (existing != null && existing.username == name && !existing.isSignedOut) {
                    withContext(Dispatchers.IO) { model.activate(existing) }
                    inviteCode?.let { model.confirmJoin = AppModel.PendingJoin(it, existing.displayName, existing.id) }
                    onDone(); return@launch
                }
                if (address is SkwodAddress.Https && address.url.startsWith("https://")) {
                    // A skwod you're already in that just moved: reconnect silently (verified
                    // against the pinned key) — no re-login, all history/keys intact.
                    if (model.reconnectIfKnown(address.url)) { onDone(); return@launch }
                }
                if (!AccountFlow.maySendPassword(pinCheck(address))) { error = impostor; return@launch }
                val ok = withContext(Dispatchers.IO) {
                    try {
                        // Signing in never sends the invite's code: only a new account uses one up.
                        model.logIn(address, name, password)
                    } catch (e: Exception) {
                        val detail = (e as? uniffi.skwod_core.CoreException.Engine)?.detail ?: e.message ?: ""
                        when (AccountFlow.afterSignIn(false, detail, hasCode)) {
                            // "Sign in" after "already taken": it was a sign-in, nothing more is offered.
                            AccountFlow.Outcome.OFFER_CREATE -> if (afterTaken) error = "Wrong username or password." else offerCreate = true
                            AccountFlow.Outcome.NEEDS_INVITE -> error = AccountFlow.needsInvite(entryName)
                            else -> error = authError(e, signup = false)
                        }
                        false
                    }
                }
                if (ok) { password = ""; passwordAgain = ""; onDone() }
            } finally { busy = false }
        }
    }

    /** Create the account with the invite's code — only after [AccountFlow.createCheck] says OK. */
    fun createAccount() {
        if (busy) return
        val check = createCheck
        val joinCode = inviteCode
        if (check != AccountFlow.CreateCheck.OK || joinCode == null) { error = AccountFlow.problem(check); return }
        error = null
        val raw = link.trim()
        val address = try { LoginAddress.parse(raw).address } catch (e: InviteException) { error = e.message; return }
        // Classic links may still carry a beacon suffix after the code (address-move lookup).
        val beacon = if (address is SkwodAddress.Https && raw.contains('#')) InviteBeacon.parse(raw.substringAfter('#')) else null
        val name = username.trim().lowercase()
        val wasNewSkwod = request == AccountFlow.Request.SIGN_UP
        busy = true
        scope.launch {
            try {
                if (!AccountFlow.maySendPassword(pinCheck(address))) { error = impostor; return@launch }
                val ok = withContext(Dispatchers.IO) {
                    try {
                        model.signUp(address, name, password, joinCode, beacon?.second, beacon?.third)
                    } catch (e: Exception) {
                        val detail = (e as? uniffi.skwod_core.CoreException.Engine)?.detail ?: e.message ?: ""
                        if (wasNewSkwod && AccountFlow.isTaken(detail)) {
                            error = AccountFlow.taken(entryName, name); takenName = true
                        } else {
                            error = OwnerSetupLink.signupRefused(joinCode, detail) ?: authError(e, signup = true)
                            // A spent or refused invite on a new skwod: a member who reinstalled signs in instead.
                            if (wasNewSkwod && AccountFlow.offersSignIn(detail, inviteRefused = false)) takenName = true
                        }
                        false
                    }
                }
                if (ok) { password = ""; passwordAgain = ""; onDone() }
            } finally { busy = false }
        }
    }

    /** "Continue": the first request this link allows. */
    fun submit() {
        if (confirmCreate) { createAccount(); return }
        when (request) {
            AccountFlow.Request.SIGN_IN -> signIn()
            AccountFlow.Request.SIGN_UP -> createAccount()
            AccountFlow.Request.CONFIRM_HOST -> {
                // Automation (debug builds) has no one to answer "Sign in to …?".
                if (E2E.credentials() != null) {
                    parsed?.address?.stored?.let { rememberConfirmed(it) }
                    signIn(hostJustConfirmed = true)
                } else { error = null; confirmingHost = true }
            }
        }
    }

    // DEBUG e2e hook (compiled out of release): once a link is in the form, fill in the
    // configured credentials and press the real button — the latest one, after the credentials
    // have recomposed into it.
    val latestSubmit by rememberUpdatedState(::submit)
    LaunchedEffect(link) {
        val creds = E2E.credentials() ?: return@LaunchedEffect
        if (link.isBlank()) return@LaunchedEffect
        delay(1500)
        username = creds.first; password = creds.second; passwordAgain = creds.second
        delay(300)
        latestSubmit()
    }

    pairing?.let { offer -> PairNewDeviceDialog(offer) { pairing = null } }

    if (scanning) {
        QrScannerDialog(
            title = "Scan a QR code",
            hint = "Point the camera at your host's invite, or at “Add a device” on your other device. Works offline.",
            onResult = { scanning = false; adoptInvite(it) },
            onClose = { scanning = false })
    }

    fun clipboardText(): String? {
        val cm = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
        return try { cm?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString() } catch (_: Exception) { null }
    }

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(40.dp))
        // Header — the logo is the one splash of color, everything else is monochrome.
        Image(logo, "Skwod",
            Modifier.size(96.dp).clip(RoundedCornerShape(22.dp))
                .border(1.dp, Color.White.copy(alpha = 0.14f), RoundedCornerShape(22.dp)))
        Spacer(Modifier.height(12.dp))
        Text("Skwod", color = Color.White, fontSize = 36.sp, fontWeight = FontWeight.Bold)
        Text("end-to-end encrypted", color = Color.White.copy(alpha = 0.55f), fontSize = 14.sp)
        Spacer(Modifier.height(22.dp))

        // Build 48: signing in on a new phone is one scan of the QR your other device shows
        // (Profile → Devices → Add a device) — or a paste of the same code. The link field below
        // stays as the fallback.
        run {
            Button(onClick = { scanning = true }, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(50)) {
                Icon(Icons.Filled.QrCodeScanner, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Scan from your other device")
            }
            TextButton(onClick = {
                val text = clipboardText()
                if (text == null || !PairingCopy.looksLikePairingCode(text)) { error = PairingCopy.NOT_A_PAIRING_CODE; info = null }
                else adoptInvite(text)
            }) { Text(PairingCopy.PASTE_CODE, color = Color.White.copy(alpha = 0.85f), fontSize = 13.sp) }
            Text("Have a link instead? Paste it below.", color = Color.White.copy(alpha = 0.45f), fontSize = 12.sp)
            Spacer(Modifier.height(12.dp))
        }

        PillField(link, { link = it; info = null }, "Invite link or Skwod link", Icons.Filled.Link, KeyboardType.Uri)
        Spacer(Modifier.height(8.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { scanning = true }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(50)) {
                Icon(Icons.Filled.QrCodeScanner, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Scan QR")
            }
            OutlinedButton(onClick = {
                val text = clipboardText()
                if (text.isNullOrBlank()) error = "There's no invite on the clipboard." else adoptInvite(text)
            }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(50)) {
                Icon(Icons.Filled.ContentPaste, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Paste")
            }
        }
        // The skwod the link names: the name this device knows for it, and the host key.
        if (parsed?.address is SkwodAddress.P2p) {
            Spacer(Modifier.height(6.dp))
            Text((entryName?.let { "$it · " } ?: "") + (fingerprint ?: ""),
                color = Color.White.copy(alpha = 0.5f), fontSize = 12.sp, fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                modifier = Modifier.fillMaxWidth())
        }
        // One-tap "sign back into a skwod you've used" — addresses only, kept across sign-out.
        val known = remember { model.knownServers() }
        if (known.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())) {
                known.forEach { (address, name) ->
                    Surface(color = Color.White.copy(alpha = 0.08f), shape = RoundedCornerShape(50),
                        modifier = Modifier.padding(end = 8.dp).clickable { link = address }) {
                        Row(Modifier.padding(horizontal = 11.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.History, null, tint = Color.White.copy(alpha = 0.7f), modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(5.dp))
                            Text(name, color = Color.White.copy(alpha = 0.85f), fontSize = 13.sp, maxLines = 1)
                        }
                    }
                }
            }
        }
        if (inviteProblem != null) {
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Warning, null, tint = Color(0xFFF87171), modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(inviteProblem!!, color = Color(0xFFF87171), fontSize = 13.sp)
            }
            if (newSkwodSignUp && AccountFlow.offersSignIn(null, inviteRefused = true)) {
                // The invite can't make an account: a member who reinstalled signs in instead —
                // the only way a password is tried as a sign-in on a new skwod's invite.
                Spacer(Modifier.height(6.dp))
                Text(AccountFlow.inviteRefusedSignIn(entryName), color = Color.White.copy(alpha = 0.7f), fontSize = 12.sp,
                    modifier = Modifier.fillMaxWidth())
                OutlinedButton(onClick = { chosenSignIn = true; error = null; signIn() },
                    enabled = !busy && formValid, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(50)) {
                    Text(AccountFlow.SIGN_IN)
                }
            }
        } else {
            info?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = Color(0xFF4ADE80), fontSize = 13.sp, modifier = Modifier.fillMaxWidth())
            }
            (if (checkingInvite) "Checking this invite with the host…" else inviteNote)?.let {
                Spacer(Modifier.height(6.dp))
                Text(it, color = Color.White.copy(alpha = 0.6f), fontSize = 12.sp, modifier = Modifier.fillMaxWidth())
            }
        }
        Spacer(Modifier.height(12.dp))
        if (newSkwodSignUp) {
            // A new skwod: the account is made here, so the password must be new too.
            Text(AccountFlow.newHere(entryName), color = Color.White.copy(alpha = 0.7f), fontSize = 13.sp,
                modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
        }
        PillField(username, { username = it.lowercase() }, "Username", Icons.Filled.AlternateEmail, isError = usernameHint != null)
        usernameHint?.let { FieldHint(it) }
        Spacer(Modifier.height(12.dp))
        PillField(password, { password = it }, "Password", Icons.Filled.Lock, KeyboardType.Password, secure = true)
        if (creating) {
            Spacer(Modifier.height(12.dp))
            PillField(passwordAgain, { passwordAgain = it }, AccountFlow.PASSWORD_AGAIN, Icons.Filled.Lock, KeyboardType.Password,
                secure = true, isError = createHint != null)
            createHint?.let { FieldHint(it) }
        }
        Spacer(Modifier.height(20.dp))

        reconnectName?.let { name ->
            Surface(color = Color.White.copy(alpha = 0.06f), shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp)) {
                Column(Modifier.padding(14.dp)) {
                    Text("You're already in “$name” — it just moved.", color = Color.White, fontSize = 14.sp)
                    Spacer(Modifier.height(8.dp))
                    Button(onClick = {
                        if (busy) return@Button
                        val addr = try { InviteLink.parse(pastedAddr).address.stored } catch (_: InviteException) { return@Button }
                        busy = true; error = null
                        scope.launch {
                            val ok = model.reconnectIfKnown(addr)
                            busy = false
                            if (ok) onDone() else error = "Couldn't verify that address is really “$name.”"
                        }
                    }, enabled = !busy, shape = RoundedCornerShape(50),
                        colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Color.Black),
                        modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Filled.Link, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                        Text(if (busy) "…" else "Reconnect to $name", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        error?.let {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Warning, null, tint = Color(0xFFF87171), modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(it, color = Color(0xFFF87171), fontSize = 13.sp)
            }
            Spacer(Modifier.height(8.dp))
            if (takenName && it != AccountFlow.taken(entryName, username.trim().lowercase())) {
                Text(AccountFlow.inviteRefusedSignIn(entryName), color = Color.White.copy(alpha = 0.7f), fontSize = 12.sp,
                    modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(6.dp))
            }
            if (takenName) {
                // The only way a password is tried as a sign-in on a new skwod's invite.
                OutlinedButton(onClick = { takenName = false; chosenSignIn = true; error = null; signIn() },
                    enabled = !busy, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(50)) {
                    Text(AccountFlow.SIGN_IN)
                }
                Spacer(Modifier.height(8.dp))
            }
        }

        when {
            confirmingHost -> AuthPanel {
                // A new skwod reached by a link without a code: say where the password is going.
                Text(AccountFlow.confirmHost(entryName), color = Color.White, fontSize = 14.sp)
                fingerprint?.let {
                    Spacer(Modifier.height(6.dp))
                    Text(it, color = Color.White.copy(alpha = 0.6f), fontSize = 12.sp,
                        fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace)
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        parsed?.address?.stored?.let { rememberConfirmed(it) }
                        confirmingHost = false
                        signIn(hostJustConfirmed = true)
                    }, enabled = !busy, shape = RoundedCornerShape(50), modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Color.Black)) {
                        Text(AccountFlow.SIGN_IN, fontWeight = FontWeight.SemiBold)
                    }
                    OutlinedButton(onClick = { confirmingHost = false }, shape = RoundedCornerShape(50), modifier = Modifier.weight(1f)) {
                        Text(AccountFlow.CANCEL)
                    }
                }
            }
            offerCreate -> AuthPanel {
                // The host refused the sign-in and the link is an invite: maybe this person has
                // no account HERE yet. Nothing is created until they say so.
                Text(AccountFlow.offerCreate(entryName, username.trim().lowercase()), color = Color.White, fontSize = 14.sp)
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { offerCreate = false; confirmCreate = true; passwordAgain = ""; error = null },
                        shape = RoundedCornerShape(50), modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Color.Black)) {
                        Text(AccountFlow.CREATE, fontWeight = FontWeight.SemiBold)
                    }
                    OutlinedButton(onClick = { offerCreate = false; password = "" }, shape = RoundedCornerShape(50), modifier = Modifier.weight(1f)) {
                        Text(AccountFlow.TRY_AGAIN)
                    }
                }
            }
            else -> {
                Button(
                    onClick = { submit() },
                    enabled = !busy && (if (creating) createValid else formValid),
                    shape = RoundedCornerShape(50),
                    colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Color.Black,
                        disabledContainerColor = Color.White.copy(alpha = 0.25f), disabledContentColor = Color.Black.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth().height(52.dp)
                ) { Text(if (busy) "Connecting to your host…" else if (confirmCreate) AccountFlow.CREATE else AccountFlow.CONTINUE, fontWeight = FontWeight.SemiBold) }
                if (confirmCreate) TextButton(onClick = { backToForm(); error = null }, enabled = !busy) {
                    Text(AccountFlow.TRY_AGAIN, color = Color.White.copy(alpha = 0.85f), fontSize = 13.sp)
                }
            }
        }

        Spacer(Modifier.height(10.dp))
        Text(
            "New here? Open your host's invite. Signing in on another device? Use the Skwod link from one you already use (server menu → Copy Skwod link) — no invite needed." +
                (if (inviteCode != null) PaywallGate.SIGNUP_NOTE else ""),
            color = Color.White.copy(alpha = 0.4f), fontSize = 12.sp,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center
        )
        Spacer(Modifier.height(40.dp))
    }
}

/** A rounded panel for the offer / confirm steps (the same surface as the Reconnect card). */
@Composable
private fun AuthPanel(content: @Composable ColumnScope.() -> Unit) {
    Surface(color = Color.White.copy(alpha = 0.06f), shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), content = content)
    }
}

/** A pill-shaped text field with a leading accent icon — the Android peer of iOS `glassField`. */
@Composable
private fun PillField(
    value: String, onValueChange: (String) -> Unit, placeholder: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector, keyboard: KeyboardType = KeyboardType.Text,
    secure: Boolean = false, isError: Boolean = false, characters: Boolean = false,
) {
    OutlinedTextField(
        value, onValueChange,
        placeholder = { Text(placeholder, color = Color.White.copy(alpha = 0.45f)) },
        leadingIcon = { Icon(icon, null, tint = Color.White.copy(alpha = 0.8f)) },
        singleLine = true, isError = isError,
        visualTransformation = if (secure) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
        keyboardOptions = KeyboardOptions(keyboardType = keyboard,
            capitalization = if (characters) androidx.compose.ui.text.input.KeyboardCapitalization.Characters else androidx.compose.ui.text.input.KeyboardCapitalization.None,
            autoCorrectEnabled = if (characters) false else null),
        shape = RoundedCornerShape(50),
        colors = OutlinedTextFieldDefaults.colors(
            unfocusedContainerColor = Color.White.copy(alpha = 0.05f),
            focusedContainerColor = Color.White.copy(alpha = 0.07f),
            unfocusedBorderColor = Color.White.copy(alpha = 0.12f),
            focusedBorderColor = Color.White.copy(alpha = 0.30f),
            focusedTextColor = Color.White, unfocusedTextColor = Color.White,
        ),
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun FieldHint(text: String) {
    Text(text, color = Color(0xFFFACC15).copy(alpha = 0.9f), fontSize = 12.sp,
        modifier = Modifier.fillMaxWidth().padding(start = 12.dp, top = 4.dp))
}
