package io.skwod.app

import org.json.JSONArray
import org.json.JSONObject

/*
 * What a chess game sends, and how every device turns what it received into the same game
 * (docs/GAMES.md; the Apple app's ChessWire.swift and ChessClock.swift). Pure Kotlin + org.json,
 * unit-tested in ChessWireTest. Version 2 keeps every v1 field filled, so older apps keep playing.
 */

/** Seconds per side and per-move increment: the wire's `tc`. */
data class TimeControl(val base: Int, val inc: Int) {
    val baseMs: Long get() = base * 1000L
    val incMs: Long get() = inc * 1000L
    val label: String get() = if (inc == 0) "${base / 60} min" else "${base / 60} | $inc"
    /** 1–60 minutes, 0–60 s increment; anything else is played without a clock. */
    val isSane: Boolean get() = base in 60..3600 && inc in 0..60
    companion object {
        val minuteChoices = listOf(1, 3, 5, 10, 30)
        val incrementChoices = listOf(0, 1, 2, 3, 5, 10)
    }
}

/** Both remaining times in ms: the wire's `clock` ({"w", "b"}). */
data class ChessClocks(val w: Long, val b: Long) {
    constructor(tc: TimeControl) : this(tc.baseMs, tc.baseMs)
    operator fun get(c: PieceColor): Long = if (c == PieceColor.WHITE) w else b
    fun with(c: PieceColor, ms: Long) = if (c == PieceColor.WHITE) copy(w = ms) else copy(b = ms)
}

object ChessClockRule {
    /** Each side's first move is free. */
    const val FREE_PLIES = 2
    /** How far past zero this device lets the opponent's clock go before claiming. */
    const val CLAIM_GRACE_MS = 3_000L
    /** Waiting longer than this for a move is charged to the side to move. */
    const val DELIVERY_TOLERANCE_MS = 3_000L

    fun runs(ply: Int) = ply >= FREE_PLIES

    fun remainingAfterMove(previousMs: Long, elapsedMs: Long, tc: TimeControl, ply: Int): Long =
        if (!runs(ply)) previousMs else previousMs - maxOf(0L, elapsedMs) + tc.incMs

    /** What a receiver keeps of a reported time: never above previous + increment; missing = no time used. */
    fun accept(reportedMs: Long?, previousMs: Long, tc: TimeControl, ply: Int): Pair<Long, Boolean> {
        if (!runs(ply)) return previousMs to false
        val ceiling = previousMs + tc.incMs
        if (reportedMs == null) return ceiling to false
        return if (reportedMs > ceiling) ceiling to true else reportedMs to false
    }

    fun elapsed(sinceSeenMs: Long, seenAtWallMs: Long?, movedAtWallMs: Long?): Long {
        val late = if (seenAtWallMs != null && movedAtWallMs != null) maxOf(0L, seenAtWallMs - movedAtWallMs - DELIVERY_TOLERANCE_MS) else 0L
        return maxOf(0L, sinceSeenMs) + late
    }

    fun shown(remainingMs: Long, running: Boolean, elapsedMs: Long): Long = if (running) remainingMs - maxOf(0L, elapsedMs) else remainingMs

    /** "4:59", "1:02:03", tenths under ten seconds ("0:07.3"). */
    fun format(msIn: Long): String {
        val ms = maxOf(0L, msIn)
        if (ms < 10_000) return "0:%02d.%d".format(ms / 1000, (ms % 1000) / 100)
        val total = ms / 1000
        val h = total / 3600; val m = (total % 3600) / 60; val s = total % 60
        return if (h > 0) "%d:%02d:%02d".format(h, m, s) else "%d:%02d".format(m, s)
    }
}

enum class ChessKind(val wire: String, val rank: Int) {
    NEW("new", 4), RESIGN("resign", 3), MOVE("move", 2), FLAG("flag", 1);
    companion object { fun of(s: String?): ChessKind? = entries.firstOrNull { it.wire == s } }
}

/** One snapshot on the wire (the JSON after the game tag). */
data class ChessSnapshot(
    val seq: Int,
    val cells: List<String>,
    val turn: String,
    val white: String?,
    val black: String?,
    val by: String?,
    val v: Int? = null,
    val kind: String? = null,
    val gid: String? = null,
    val start: String? = null,
    val moves: List<String>? = null,
    val tc: TimeControl? = null,
    val clock: ChessClocks? = null,
    val at: Long? = null,
    val result: ChessResult? = null,
    val flag: String? = null,
) {
    val isV2: Boolean get() = (v ?: 1) >= 2

    fun toJson(): String = JSONObject().apply {
        put("seq", seq); put("cells", JSONArray(cells)); put("turn", turn)
        white?.let { put("white", it) }; black?.let { put("black", it) }; by?.let { put("by", it) }
        v?.let { put("v", it) }; kind?.let { put("kind", it) }; gid?.let { put("gid", it) }; start?.let { put("start", it) }
        moves?.let { put("moves", JSONArray(it)) }
        tc?.let { put("tc", JSONObject().put("base", it.base).put("inc", it.inc)) }
        clock?.let { put("clock", JSONObject().put("w", it.w).put("b", it.b)) }
        at?.let { put("at", it) }
        result?.let { put("result", JSONObject().put("winner", it.winner?.wire ?: JSONObject.NULL).put("reason", it.reason.wire)) }
        flag?.let { put("flag", it) }
    }.toString()

    companion object {
        const val VERSION = 2

        /** null for anything that isn't a chess snapshot (the whiteboard has no 64 `cells`). */
        fun fromJson(s: String): ChessSnapshot? = try {
            val o = JSONObject(s)
            val arr = o.getJSONArray("cells")
            if (arr.length() != 64) null else {
                fun str(k: String): String? = if (!o.has(k) || o.isNull(k)) null else o.getString(k)
                ChessSnapshot(
                    seq = o.getInt("seq"),
                    cells = (0 until 64).map { arr.getString(it) },
                    turn = o.getString("turn"),
                    white = str("white"), black = str("black"), by = str("by"),
                    v = if (o.has("v")) o.getInt("v") else null,
                    kind = str("kind"), gid = str("gid"), start = str("start"),
                    moves = o.optJSONArray("moves")?.let { m -> (0 until m.length()).map { m.getString(it) } },
                    tc = o.optJSONObject("tc")?.let { TimeControl(it.getInt("base"), it.getInt("inc")) },
                    clock = o.optJSONObject("clock")?.let { ChessClocks(it.getLong("w"), it.getLong("b")) },
                    at = if (o.has("at") && !o.isNull("at")) o.getLong("at") else null,
                    result = o.optJSONObject("result")?.let { r ->
                        ChessEndReason.of(r.optString("reason"))?.let { ChessResult(if (r.isNull("winner")) null else PieceColor.of(r.optString("winner")), it) }
                    },
                    flag = str("flag"),
                )
            }
        } catch (_: Exception) { null }
    }
}

/** A snapshot with its AUTHENTICATED author (never the self-declared `by`). */
data class ChessEvent(val snapshot: ChessSnapshot, val author: String)

/** This device's player of [color] still has time on their own clock: someone else's claim against them is refused. */
data class ChessDispute(val color: PieceColor)

/** The game as every device agrees on it. */
data class ChessMatch(
    val seq: Int = 0,
    val gid: String? = null,
    val record: ChessGameRecord = ChessGameRecord(),
    val white: String? = null,
    val black: String? = null,
    val tc: TimeControl? = null,
    val clock: ChessClocks? = null,
    val lastMoveAt: Long? = null,
    val result: ChessResult? = null,
    /** An older (v1) app moved in this game: no clock, and the notice says so. */
    val olderPeer: Boolean = false,
    /** The history restarted from an older app's board that no legal move explains. */
    val rebased: Boolean = false,
    val clampedReports: Int = 0,
) {
    val position: ChessPosition get() = record.current
    val turn: PieceColor get() = record.current.turn
    val isOver: Boolean get() = result != null
    val clocksOn: Boolean get() = tc != null && clock != null && !olderPeer
    val clockRunning: Boolean get() = clocksOn && result == null && ChessClockRule.runs(record.ply)

    fun seatHolder(c: PieceColor): String? = if (c == PieceColor.WHITE) white else black

    fun seat(user: String?): PieceColor? {
        if (user == null) return null
        if (white == user && black == user) return turn
        if (white == user) return PieceColor.WHITE
        if (black == user) return PieceColor.BLACK
        return null
    }

    fun prospectiveSeat(user: String?): PieceColor? {
        seat(user)?.let { return it }
        if (user == null) return null
        if (white == null) return PieceColor.WHITE
        if (black == null) return PieceColor.BLACK
        return null
    }

    fun mayMove(c: PieceColor, user: String): Boolean {
        if (result != null || c != turn) return false
        val s = seatHolder(c)
        return s == null || s == user
    }

    /** The game after one received snapshot, or null if it isn't accepted here. */
    fun step(e: ChessEvent, dispute: ChessDispute? = null): ChessMatch? {
        val s = e.snapshot
        if (s.seq <= seq) return null
        if (isNewGame(s)) return started(s)
        if (result != null) return null
        if (!s.isV2) return legacyStep(s, e.author)
        return when (ChessKind.of(s.kind ?: "move")) {
            ChessKind.MOVE -> moveStep(s, e.author)
            ChessKind.RESIGN -> resignStep(s, e.author)
            ChessKind.FLAG -> flagStep(s, e.author, dispute)
            else -> null
        }
    }

    private fun moveStep(s: ChessSnapshot, author: String): ChessMatch? {
        val uci = s.moves
        if (uci.isNullOrEmpty()) return null
        val extends = s.start == record.startFen && uci.size > record.ply && uci.take(record.ply) == record.uci
        val unseenStart = record.ply == 0 && gid == null && !olderPeer && s.gid != null
        val oneMore = extends && uci.size == record.ply + 1
        if (!oneMore && !unseenStart) return null
        var next = this
        if (oneMore) {
            val rec = record.copy()
            val m = ChessMove.of(uci.last()) ?: return null
            if (!rec.play(m)) return null
            next = next.copy(record = rec)
        } else {
            val rec = ChessGameRecord.replay(s.start, uci) ?: return null
            next = next.copy(record = rec)
            if (unseenStart) {
                next = next.copy(gid = s.gid)
                if (s.tc != null && s.tc.isSane) next = next.copy(tc = s.tc, clock = ChessClocks(s.tc))
            }
            val ntc = next.tc
            if (next.clocksOn && ntc != null && s.clock != null) {
                val cap = ntc.baseMs + ntc.incMs * (rec.ply / 2 + 1)
                next = next.copy(clock = ChessClocks(minOf(s.clock.w, cap), minOf(s.clock.b, cap)))
            }
        }
        val ply = next.record.ply - 1
        val mover = next.record.positions[ply].turn
        val seatNow = seatHolder(mover)
        if (seatNow != null && seatNow != author) return null
        next = if (mover == PieceColor.WHITE) next.copy(white = author) else next.copy(black = author)
        val c = clock
        if (oneMore && clocksOn && tc != null && c != null) {
            val (kept, clamped) = ChessClockRule.accept(s.clock?.get(mover), c[mover], tc, ply)
            if (ChessClockRule.runs(ply) && kept <= 0) return null
            next = next.copy(clock = c.with(mover, kept), clampedReports = next.clampedReports + if (clamped) 1 else 0)
        }
        return next.copy(seq = s.seq, lastMoveAt = s.at, result = next.record.boardResult)
    }

    private fun resignStep(s: ChessSnapshot, author: String): ChessMatch? {
        val mine = PieceColor.entries.filter { seatHolder(it) == author }
        if (mine.isEmpty()) return null
        val loser = if (mine.size == 2) turn else mine[0]
        return copy(seq = s.seq, result = ChessResult(loser.opposite, ChessEndReason.RESIGN))
    }

    private fun flagStep(s: ChessSnapshot, author: String, dispute: ChessDispute?): ChessMatch? {
        val color = PieceColor.of(s.flag) ?: return null
        if (!clockRunning || color != turn || (white != author && black != author)) return null
        if (dispute != null && dispute.color == color && seatHolder(color) != author) return null
        val other = color.opposite
        val res = if (position.hasMatingMaterial(other)) ChessResult(other, ChessEndReason.TIME) else ChessResult(null, ChessEndReason.TIME)
        return copy(seq = s.seq, clock = clock?.with(color, 0), result = res)
    }

    private fun legacyStep(s: ChessSnapshot, author: String): ChessMatch? {
        val turnNow = PieceColor.of(s.turn) ?: PieceColor.WHITE
        val pos = record.current
        val mover = pos.turn
        val held = seatHolder(mover)
        if (held != null && held != author) return null
        var next = copy(seq = s.seq, olderPeer = true)
        if (s.cells == pos.wireCells && turnNow == pos.turn) return next
        next = if (mover == PieceColor.WHITE) next.copy(white = author) else next.copy(black = author)
        if (mover == PieceColor.WHITE && next.black == null) next = next.copy(black = s.black)
        else if (mover == PieceColor.BLACK && next.white == null) next = next.copy(white = s.white)
        val m = if (turnNow == pos.turn.opposite) pos.legalMoves().firstOrNull { (it.promotion == null || it.promotion == PieceType.QUEEN) && pos.applying(it).wireCells == s.cells } else null
        next = if (m != null) next.copy(record = record.copy().also { it.play(m) })
        else next.copy(record = ChessGameRecord(ChessPosition.fromWire(s.cells, turnNow)), rebased = true)
        return next.copy(result = next.record.boardResult)
    }

    /** A snapshot of this state (all v1 fields filled). */
    fun snapshot(kind: ChessKind, by: String, at: Long, flag: PieceColor? = null): ChessSnapshot =
        ChessSnapshot(seq, position.wireCells, turn.wire, white, black, by, ChessSnapshot.VERSION, kind.wire, gid, record.startFen, record.uci,
            tc, if (clocksOn) clock else null, at, result, flag?.wire)

    /** Play [m] as [me], having thought [elapsedMs]; null if not allowed. */
    fun move(m: ChessMove, me: String, elapsedMs: Long, at: Long): Pair<ChessMatch, ChessSnapshot>? {
        if (!mayMove(turn, me) || !position.isLegal(m)) return null
        val rec = record.copy(); rec.play(m)
        var reported = clock
        val c = clock
        if (clocksOn && tc != null && c != null) reported = c.with(turn, ChessClockRule.remainingAfterMove(c[turn], elapsedMs, tc, record.ply))
        val draft = copy(record = rec, seq = seq + 1, clock = reported)
        val snap = draft.snapshot(ChessKind.MOVE, me, at)
        val next = step(ChessEvent(snap, me)) ?: return null
        return next to snap.copy(white = next.white, black = next.black, result = next.result, clock = if (next.clocksOn) next.clock else null)
    }

    fun resign(me: String, at: Long): Pair<ChessMatch, ChessSnapshot>? {
        val snap = copy(seq = seq + 1).snapshot(ChessKind.RESIGN, me, at)
        val next = step(ChessEvent(snap, me)) ?: return null
        return next to snap.copy(result = next.result)
    }

    fun flag(color: PieceColor, me: String, at: Long): Pair<ChessMatch, ChessSnapshot>? {
        val snap = copy(seq = seq + 1).snapshot(ChessKind.FLAG, me, at, color)
        val next = step(ChessEvent(snap, me)) ?: return null
        return next to snap.copy(result = next.result, clock = next.clock)
    }

    /** A new game after this one; [above] is the highest seq this device holds. */
    fun newGame(tc: TimeControl?, gid: String, me: String, at: Long, above: Int? = null): Pair<ChessMatch, ChessSnapshot> {
        val fresh = ChessMatch(seq = maxOf(seq, above ?: seq) + 1, gid = gid, tc = tc, clock = tc?.let { ChessClocks(it) })
        val snap = fresh.snapshot(ChessKind.NEW, me, at)
        return (started(snap) ?: fresh) to snap
    }

    companion object {
        /** The game from every snapshot held. Pure: the same set gives the same game, in any order. */
        fun resolve(events: List<ChessEvent>, dispute: ChessDispute? = null): ChessMatch {
            val groups = events.groupBy { it.snapshot.seq }
            val seqs = groups.keys.sorted()
            val startSeq = seqs.lastOrNull { q -> groups[q]!!.any { isNewGame(it.snapshot) } } ?: Int.MIN_VALUE
            var state = ChessMatch(seq = Int.MIN_VALUE)
            for (q in seqs) {
                if (q < startSeq) continue
                for (e in groups[q]!!.sortedWith(PRECEDES)) {
                    val next = state.step(e, dispute)
                    if (next != null) { state = next; break }
                }
            }
            return if (state.seq == Int.MIN_VALUE) state.copy(seq = 0) else state
        }

        val PRECEDES: Comparator<ChessEvent> = Comparator { a, b ->
            val ra = rank(a.snapshot); val rb = rank(b.snapshot)
            if (ra != rb) return@Comparator rb.compareTo(ra)
            val ba = a.snapshot.by ?: a.author; val bb = b.snapshot.by ?: b.author
            if (ba != bb) return@Comparator ba.compareTo(bb)
            if (a.author != b.author) return@Comparator a.author.compareTo(b.author)
            val ma = a.snapshot.moves?.size ?: -1; val mb = b.snapshot.moves?.size ?: -1
            if (ma != mb) return@Comparator mb.compareTo(ma)
            (a.snapshot.cells.joinToString(",") + a.snapshot.turn).compareTo(b.snapshot.cells.joinToString(",") + b.snapshot.turn)
        }

        fun rank(s: ChessSnapshot): Int {
            if (isNewGame(s)) return ChessKind.NEW.rank
            if (!s.isV2) return ChessKind.MOVE.rank
            return ChessKind.of(s.kind ?: "move")?.rank ?: 0
        }

        fun isNewGame(s: ChessSnapshot): Boolean =
            if (s.isV2) s.kind == ChessKind.NEW.wire
            else s.cells == ChessPosition.START.wireCells && s.turn == "white" && s.white == null && s.black == null

        private fun started(s: ChessSnapshot): ChessMatch? =
            if (s.isV2) {
                val rec = ChessGameRecord.replay(s.start, emptyList())
                if (rec == null) null
                else ChessMatch(seq = s.seq, record = rec, gid = s.gid,
                    tc = s.tc?.takeIf { it.isSane }, clock = s.tc?.takeIf { it.isSane }?.let { ChessClocks(it) })
            } else ChessMatch(seq = s.seq, olderPeer = true)
    }
}
