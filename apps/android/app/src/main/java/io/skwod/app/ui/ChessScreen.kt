package io.skwod.app

import android.os.SystemClock
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/*
 * Chess in a channel (docs/GAMES.md, version 2): real rules (check, mate, castling, en passant,
 * promotion), a move list to step through, optional clocks, resigning, and a result both players
 * see. Every snapshot of the channel is kept and the game is computed from the whole set
 * ([ChessMatch.resolve]), so this phone and the other player's (iPhone, Mac or Android) agree.
 * Without a channel it is a local board for one device.
 */

private fun glyph(p: Piece): String = when (p.type) {
    PieceType.KING -> if (p.color == PieceColor.WHITE) "♔" else "♚"
    PieceType.QUEEN -> if (p.color == PieceColor.WHITE) "♕" else "♛"
    PieceType.ROOK -> if (p.color == PieceColor.WHITE) "♖" else "♜"
    PieceType.BISHOP -> if (p.color == PieceColor.WHITE) "♗" else "♝"
    PieceType.KNIGHT -> if (p.color == PieceColor.WHITE) "♘" else "♞"
    PieceType.PAWN -> if (p.color == PieceColor.WHITE) "♙" else "♟"
}

/** "You won!" / "<name> won" / "Draw", and how. */
internal data class ChessOutcome(val title: String, val subtitle: String) {
    companion object {
        fun of(r: ChessResult, mine: PieceColor?, winnerName: String?): ChessOutcome = when {
            r.isDraw -> ChessOutcome("Draw", "Draw " + r.reasonText)
            mine != null && r.winner == mine -> ChessOutcome("You won!", "You won " + r.reasonText)
            mine != null -> ChessOutcome("${winnerName ?: r.winner!!.label} won", "You lost " + r.reasonText)
            else -> ChessOutcome("${winnerName ?: r.winner!!.label} won", "${r.winner!!.label} won " + r.reasonText)
        }
    }
}

@Composable
fun ChessScreen(channelId: String? = null, boardSide: androidx.compose.ui.unit.Dp? = null, onClose: (() -> Unit)? = null,
                nameOf: (String) -> String = { "Someone" }) {
    val model = AppModel.get(LocalContext.current)
    val scope = rememberCoroutineScope()
    val local = channelId == null
    val me = if (local) "local" else (model.current?.userId ?: "")
    val sync = remember(channelId) { channelId?.let { GameSync(model, it) } }

    var match by remember(channelId) { mutableStateOf(ChessMatch()) }
    val events = remember(channelId) { mutableStateListOf<ChessEvent>() }
    val pending = remember(channelId) { mutableStateListOf<ChessEvent>() }
    var cursor by remember(channelId) { mutableStateOf(ChessHistoryCursor()) }
    var selected by remember(channelId) { mutableStateOf<Sq?>(null) }
    var promotion by remember(channelId) { mutableStateOf<Pair<Sq, Sq>?>(null) }
    var flipped by remember(channelId) { mutableStateOf(false) }
    var loaded by remember(channelId) { mutableStateOf(false) }
    var outcome by remember(channelId) { mutableStateOf<ChessOutcome?>(null) }
    var newGameAsk by remember { mutableStateOf(false) }
    var sendFailed by remember { mutableStateOf(false) }
    // When this phone saw the current position (for the clock of the side to move).
    var seenSeq by remember(channelId) { mutableStateOf(Int.MIN_VALUE) }
    var seenAt by remember(channelId) { mutableStateOf(0L) }
    var seenWall by remember(channelId) { mutableStateOf(0L) }
    var now by remember { mutableStateOf(SystemClock.elapsedRealtime()) }
    var flagSentFor by remember(channelId) { mutableStateOf<Int?>(null) }

    fun who(id: String): String = if (id == me) "You" else nameOf(id)
    fun thinkingMs(): Long = ChessClockRule.elapsed(now - seenAt, seenWall, match.lastMoveAt)
    fun shownClock(c: PieceColor): Long {
        val clk = match.clock ?: return 0
        return ChessClockRule.shown(clk[c], match.clockRunning && match.turn == c, thinkingMs())
    }
    fun dispute(): ChessDispute? {
        val mine = match.seat(me) ?: return null
        if (!match.clockRunning || mine != match.turn || match.white == match.black || shownClock(mine) <= 0) return null
        return ChessDispute(mine)
    }
    fun adopt(next: ChessMatch) {
        val before = match
        val newGame = next.gid != before.gid || next.record.ply < before.record.ply || (before.isOver && !next.isOver)
        if (seenSeq != next.seq) { seenSeq = next.seq; seenAt = SystemClock.elapsedRealtime(); seenWall = System.currentTimeMillis() }
        if (newGame) { cursor = cursor.toLive(); selected = null; promotion = null; outcome = null }
        if (next.record.ply != before.record.ply) { selected = null; promotion = null }
        val res = next.result
        if (loaded && !before.isOver && res != null && next.gid == before.gid) {
            val solo = next.white != null && next.white == next.black
            outcome = ChessOutcome.of(res, if (solo || local) null else next.seat(me), res.winner?.let { next.seatHolder(it) }?.let(::who))
        }
        match = next; loaded = true
    }
    fun recompute() = adopt(ChessMatch.resolve(events + pending, dispute()))
    fun commit(snap: ChessSnapshot) {
        val mine = ChessEvent(snap, me)
        pending.add(mine); recompute()
        val s = sync ?: return
        scope.launch {
            val ok = s.sendChess(snap)
            sendFailed = !ok
            if (!ok) { pending.remove(mine); recompute() }
        }
    }

    // Follow the channel: every snapshot held, the game computed from all of them.
    LaunchedEffect(channelId) {
        val s = sync ?: run { loaded = true; return@LaunchedEffect }
        s.watch {
            val fetched = s.fetchChess().map { ChessEvent(it.event, if (it.authorId == "__me__") me else it.authorId) }
            val have = fetched.toSet()
            pending.removeAll { it in have }
            events.clear(); events.addAll(fetched)
            recompute()
        }
    }
    // The clock: redraw, and a fallen flag (mine at zero; the opponent's 3 s past zero).
    LaunchedEffect(channelId) {
        while (true) {
            delay(250); now = SystemClock.elapsedRealtime()
            if (!match.clockRunning || flagSentFor == match.seq) continue
            val toMove = match.turn
            val left = shownClock(toMove)
            val myTurn = local || match.seatHolder(toMove) == me
            val opponent = !local && match.seat(me) != null && match.seatHolder(toMove) != me
            if ((myTurn && left <= 0) || (opponent && left <= -ChessClockRule.CLAIM_GRACE_MS)) {
                flagSentFor = match.seq
                match.flag(toMove, me, System.currentTimeMillis())?.let { commit(it.second) }
            }
        }
    }

    val total = match.record.ply
    val shownPly = cursor.ply(total)
    val pos = match.record.positions[shownPly]
    val canPlay = cursor.isLive && !match.isOver && me.isNotEmpty() && (local || match.mayMove(match.turn, me))
    val targets = selected?.takeIf { canPlay }?.let { match.position.legalMoves(it) } ?: emptyList()
    val lastMove = match.record.lastMove(shownPly)
    val checkSq = if (pos.isCheck) pos.kingSquare(pos.turn) else null
    val mySeat = if (local) null else match.seat(me)
    val bottom = run {
        val base = if (local || (match.white == me && match.black == me)) PieceColor.WHITE else (mySeat ?: match.prospectiveSeat(me) ?: PieceColor.WHITE)
        if (flipped) base.opposite else base
    }

    fun play(m: ChessMove) {
        selected = null
        val r = match.move(m, me, thinkingMs(), System.currentTimeMillis())
        if (r != null) { commit(r.second); return }
        // Too late: my own flag fell.
        if (match.clockRunning && (local || match.seatHolder(match.turn) == me) && shownClock(match.turn) <= 0)
            match.flag(match.turn, me, System.currentTimeMillis())?.let { commit(it.second) }
    }
    fun tap(sq: Sq) {
        if (!canPlay) { selected = null; return }
        val from = selected
        if (from != null) {
            val options = match.position.legalMoves(from).filter { it.to == sq }
            if (options.size > 1) { promotion = from to sq; return }
            options.firstOrNull()?.let { play(it); return }
        }
        val p = match.position[sq]
        selected = if (p != null && p.color == match.position.turn && selected != sq) sq else null
    }
    val newGameResigns = !local && !match.isOver && total > 0 && mySeat != null
    val mayStartNew = local || match.isOver || total == 0 || mySeat != null || match.white == null || match.black == null
    fun startNew(tc: TimeControl?) {
        if (newGameResigns) match.resign(me, System.currentTimeMillis())?.let { commit(it.second) }
        val held = (events + pending).maxOfOrNull { it.snapshot.seq }
        commit(match.newGame(tc, java.util.UUID.randomUUID().toString().lowercase(), me, System.currentTimeMillis(), held).second)
    }

    val status = when {
        !cursor.isLive -> "Looking at move $shownPly of $total"
        match.result != null -> outcome?.subtitle ?: ChessOutcome.of(match.result!!, mySeat, null).subtitle
        local -> "${match.turn.label} to move" + if (pos.isCheck) " — check" else ""
        mySeat == null && match.white != null && match.black != null -> "Watching"
        match.mayMove(match.turn, me) -> "Your move" + if (pos.isCheck) " — check!" else ""
        else -> "Waiting for ${match.seatHolder(match.turn)?.let(::who) ?: "your opponent"}" + if (pos.isCheck) " (check)" else ""
    }
    val above = boardSide != null

    Column(if (above) Modifier.fillMaxWidth() else Modifier.fillMaxSize().padding(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
        if (!above) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            ScreenTitle("Chess"); Spacer(Modifier.weight(1f))
        }
        // The player at the top of the board, then the board, then the one at the bottom.
        val caps = match.record.captures(shownPly)
        @Composable fun player(c: PieceColor) {
            val holder = match.seatHolder(c)
            val label = if (local) c.label else holder?.let(::who) ?: "${c.label} · open seat"
            val taken = if (c == PieceColor.WHITE) caps.first else caps.second
            val lead = if (c == PieceColor.WHITE) caps.third else -caps.third
            Row(Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(if (c == PieceColor.WHITE) "♔" else "♚", fontSize = 15.sp, color = SkInk)
                Spacer(Modifier.width(6.dp))
                if (holder != null && !local) { AvatarImage(AvatarStore.userKey(holder), label, size = 20); Spacer(Modifier.width(6.dp)) }
                Text(label, color = if (holder == null && !local) inkA(0.55f) else SkInk, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    fontWeight = if (match.turn == c && !match.isOver) FontWeight.Bold else FontWeight.Normal, modifier = Modifier.weight(1f, fill = false))
                Spacer(Modifier.width(6.dp))
                Text(taken.joinToString("") { glyph(Piece(c.opposite, it)) } + if (lead > 0) " +$lead" else "",
                    color = inkA(0.7f), fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                if (match.clocksOn) {
                    val ms = shownClock(c); val running = match.clockRunning && match.turn == c
                    Text(ChessClockRule.format(ms), fontFamily = PixelFont, fontWeight = FontWeight.Bold, fontSize = 14.sp,
                        color = if (running) SkOnAccent else SkInk,
                        modifier = Modifier.background(if (running) (if (ms < 10_000) skTone(Color(0xFFF87171)) else SkAccent) else SkInk.copy(alpha = 0.08f),
                            skCorner(2.dp, 8.dp)).padding(horizontal = 8.dp, vertical = 2.dp))
                }
            }
        }
        player(bottom.opposite)
        val side = boardSide
        val glyphSize = side?.let { with(androidx.compose.ui.platform.LocalDensity.current) { (it / 8 * 0.66f).toSp() } } ?: 30.sp
        Column(side?.let { Modifier.width(it) } ?: Modifier.fillMaxWidth()) {
            for (row in 0..7) Row(Modifier.fillMaxWidth()) {
                for (col in 0..7) {
                    val sq = if (bottom == PieceColor.WHITE) Sq(row, col) else Sq(7 - row, 7 - col)
                    val dark = !sq.light
                    val base = if (dark) Color(0xFF5B6B8A) else Color(0xFF8595B3)
                    val tint = when {
                        sq == selected -> SkCyan.copy(alpha = 0.55f)
                        sq == checkSq -> Color(0xFFE53935).copy(alpha = 0.7f)
                        lastMove != null && (sq == lastMove.from || sq == lastMove.to) -> Color(0xFFF2D45C).copy(alpha = 0.45f)
                        else -> Color.Transparent
                    }
                    Box(Modifier.weight(1f).aspectRatio(1f).background(base).background(tint).clickable { tap(sq) },
                        contentAlignment = Alignment.Center) {
                        pos[sq]?.let { p ->
                            Text(glyph(p), fontSize = glyphSize, lineHeight = glyphSize, fontWeight = FontWeight.Bold,
                                color = if (p.color == PieceColor.WHITE) Color.White else Color.Black)
                        }
                        if (targets.any { it.to == sq }) {
                            val capture = pos[sq] != null
                            Box(Modifier.fillMaxSize(if (capture) 0.9f else 0.3f).clip(CircleShape)
                                .then(if (capture) Modifier.border(3.dp, Color.Black.copy(alpha = 0.35f), CircleShape) else Modifier.background(Color.Black.copy(alpha = 0.3f))))
                        }
                        // Coordinates on the edges, like the chess sites.
                        if (col == 0) Text("${sq.rank}", fontSize = 9.sp, color = Color.White.copy(alpha = 0.6f), modifier = Modifier.align(Alignment.TopStart).padding(2.dp))
                        if (row == 7) Text("${sq.file}", fontSize = 9.sp, color = Color.White.copy(alpha = 0.6f), modifier = Modifier.align(Alignment.BottomEnd).padding(end = 2.dp))
                    }
                }
            }
        }
        player(bottom)
        // The moves: numbered, tap one to look at it; arrows step; "Live" comes back.
        Row(Modifier.fillMaxWidth().padding(top = 2.dp), verticalAlignment = Alignment.CenterVertically) {
            IconStep("⏮", total > 0 && shownPly > 0) { cursor = cursor.toStart(total) }
            IconStep("◀", shownPly > 0) { cursor = cursor.back(total) }
            Row(Modifier.weight(1f).horizontalScroll(rememberScrollState(), reverseScrolling = true), verticalAlignment = Alignment.CenterVertically) {
                if (match.record.numberedRows.isEmpty()) Text("No moves yet", color = inkA(0.5f), fontSize = 12.sp)
                for (r in match.record.numberedRows) {
                    Text("${r.number}.", color = inkA(0.5f), fontSize = 12.sp, modifier = Modifier.padding(start = 6.dp, end = 2.dp))
                    for (m in listOfNotNull(r.white ?: (0 to "…"), r.black)) {
                        val on = m.first == shownPly && m.first > 0
                        Text(m.second, fontSize = 13.sp, color = if (on) SkOnAccent else SkInk,
                            modifier = Modifier.padding(horizontal = 1.dp).background(if (on) SkAccent else Color.Transparent, skCorner(2.dp, 6.dp))
                                .clickable(enabled = m.first > 0) { cursor = cursor.select(m.first, total) }.padding(horizontal = 4.dp, vertical = 1.dp))
                    }
                }
            }
            IconStep("▶", !cursor.isLive) { cursor = cursor.forward(total) }
            if (!cursor.isLive) TextButton(onClick = { cursor = cursor.toLive() }) { Text("Live", color = SkAccent) }
        }
        Text(status, color = if (match.isOver) SkInk else inkA(0.75f), fontWeight = if (match.isOver) FontWeight.Bold else FontWeight.Normal,
            style = MaterialTheme.typography.labelMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (match.olderPeer && !match.isOver) Text("Your opponent's app is older: no clock in this game.", color = inkA(0.55f), fontSize = 11.sp)
        if (match.rebased) Text("The move list starts from a board an older app sent.", color = inkA(0.55f), fontSize = 11.sp)
        if (sendFailed) Text("That move couldn't be sent. Check your connection.", color = skTone(Color(0xFFF87171)), fontSize = 11.sp)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End, verticalAlignment = Alignment.CenterVertically) {
            if (!local && !match.isOver && mySeat != null && total > 0)
                TextButton(onClick = { match.resign(me, System.currentTimeMillis())?.let { commit(it.second) } }) { Text("Resign", color = skTone(Color(0xFFF87171))) }
            if (mayStartNew) TextButton(onClick = { newGameAsk = true }) { Text("New game", color = SkAccent) }
            TextButton(onClick = { flipped = !flipped }) { Text("Flip", color = SkAccent) }
            onClose?.let { TextButton(onClick = it) { Text("Close", color = SkAccent) } }
        }
    }

    promotion?.let { (from, to) ->
        AlertDialog(onDismissRequest = { promotion = null }, title = { Text("Promote to") },
            text = {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    for (t in PieceType.promotions) Text(glyph(Piece(match.turn, t)), fontSize = 36.sp, color = SkInk,
                        modifier = Modifier.clickable { promotion = null; play(ChessMove(from, to, t)) }.padding(4.dp))
                }
            },
            confirmButton = { TextButton(onClick = { promotion = null }) { Text("Cancel") } })
    }
    if (newGameAsk) NewChessGameDialog(resigns = newGameResigns, onClose = { newGameAsk = false }) { tc -> newGameAsk = false; startNew(tc) }
    outcome?.let { o ->
        AlertDialog(onDismissRequest = { outcome = null }, title = { Text(o.title) }, text = { Text(o.subtitle) },
            confirmButton = { TextButton(onClick = { outcome = null }) { Text("OK") } })
    }
}

@Composable
private fun IconStep(label: String, enabled: Boolean, onClick: () -> Unit) {
    Text(label, fontSize = 16.sp, color = if (enabled) SkInk else inkA(0.25f),
        modifier = Modifier.clickable(enabled = enabled, onClick = onClick).padding(horizontal = 8.dp, vertical = 4.dp))
}

/** New game: no clock, or minutes per side with an optional increment. */
@Composable
private fun NewChessGameDialog(resigns: Boolean, onClose: () -> Unit, onStart: (TimeControl?) -> Unit) {
    var minutes by remember { mutableStateOf<Int?>(null) }
    var inc by remember { mutableStateOf(0) }
    AlertDialog(onDismissRequest = onClose, title = { Text("New game") },
        text = {
            Column {
                if (resigns) Text("You'll resign the game in progress.", color = skTone(Color(0xFFF87171)), fontSize = 13.sp)
                Text("Clock", color = SkInk, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp))
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    ChoiceChip("None", minutes == null) { minutes = null }
                    for (m in TimeControl.minuteChoices) ChoiceChip("$m min", minutes == m) { minutes = m }
                }
                if (minutes != null) {
                    Text("Added per move", color = SkInk, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 8.dp))
                    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        for (i in TimeControl.incrementChoices) ChoiceChip(if (i == 0) "None" else "+$i s", inc == i) { inc = i }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = { onStart(minutes?.let { TimeControl(it * 60, inc) }) }) { Text("Start") } },
        dismissButton = { TextButton(onClick = onClose) { Text("Cancel") } })
}

@Composable
private fun ChoiceChip(label: String, on: Boolean, onClick: () -> Unit) {
    Text(label, color = if (on) SkOnAccent else SkInk, fontSize = 14.sp,
        modifier = Modifier.background(if (on) SkAccent else SkInk.copy(alpha = 0.08f), skCorner(2.dp, 10.dp)).clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp))
}

/** Who sits where: a seat is taken by its first move; until then the open one shown to me is mine. */
internal data class ChessSeats(val white: String?, val black: String?) {
    companion object {
        /** true = White, false = Black, null = watching. */
        fun mine(white: String?, black: String?, me: String?): Boolean? = when {
            me == null -> null
            white == me -> true
            black == me -> false
            white == null -> true
            black == null -> false
            else -> null
        }
        fun of(white: String?, black: String?, me: String?, seat: Boolean?): ChessSeats = when {
            me == null || me == white || me == black -> ChessSeats(white, black)
            seat == true -> ChessSeats(me, black)
            seat == false -> ChessSeats(white, me)
            else -> ChessSeats(white, black)
        }
    }
}

