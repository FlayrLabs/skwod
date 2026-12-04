package io.skwod.app

/*
 * The rules of chess (docs/GAMES.md), the Android peer of the Apple app's ChessRules.swift, so both
 * apps reach the same board, move list and result from the same moves. Pure Kotlin (unit-tested in
 * ChessRulesTest). Board coordinates: Sq(r, c), r = 0 the top row (rank 8), c = 0 the a-file: the
 * wire's 64 `cells`, row-major from a8 to h1.
 */

enum class PieceColor(val wire: String) {
    WHITE("white"), BLACK("black");
    val opposite: PieceColor get() = if (this == WHITE) BLACK else WHITE
    val label: String get() = if (this == WHITE) "White" else "Black"
    companion object { fun of(s: String?): PieceColor? = entries.firstOrNull { it.wire == s } }
}

enum class PieceType(val letter: Char, val value: Int) {
    PAWN('P', 1), KNIGHT('N', 3), BISHOP('B', 3), ROOK('R', 5), QUEEN('Q', 9), KING('K', 0);
    companion object {
        fun of(ch: Char): PieceType? = entries.firstOrNull { it.letter == ch.uppercaseChar() }
        val promotions = listOf(QUEEN, ROOK, BISHOP, KNIGHT)
    }
}

data class Piece(val color: PieceColor, val type: PieceType) {
    /** "wp", "bk": a snapshot's cell. */
    val code: String get() = (if (color == PieceColor.WHITE) "w" else "b") + type.letter.lowercaseChar()
    val fen: Char get() = if (color == PieceColor.WHITE) type.letter else type.letter.lowercaseChar()
    companion object {
        fun ofCode(code: String): Piece? {
            if (code.length != 2 || (code[0] != 'w' && code[0] != 'b')) return null
            val t = PieceType.of(code[1]) ?: return null
            return Piece(if (code[0] == 'w') PieceColor.WHITE else PieceColor.BLACK, t)
        }
        fun ofFen(ch: Char): Piece? = PieceType.of(ch)?.let { Piece(if (ch.isUpperCase()) PieceColor.WHITE else PieceColor.BLACK, it) }
    }
}

data class Sq(val r: Int, val c: Int) : Comparable<Sq> {
    val index: Int get() = r * 8 + c
    val valid: Boolean get() = r in 0..7 && c in 0..7
    val name: String get() = "${FILES[c]}${8 - r}"
    val file: Char get() = FILES[c]
    val rank: Int get() = 8 - r
    val light: Boolean get() = (r + c) % 2 == 0
    override fun compareTo(other: Sq) = index.compareTo(other.index)
    companion object {
        const val FILES = "abcdefgh"
        fun at(index: Int) = Sq(index / 8, index % 8)
        fun named(n: String): Sq? {
            if (n.length != 2) return null
            val c = FILES.indexOf(n[0]); val rank = n[1].digitToIntOrNull() ?: return null
            if (c < 0 || rank !in 1..8) return null
            return Sq(8 - rank, c)
        }
        val all: List<Sq> = (0 until 64).map { at(it) }
    }
}

/** A move as it travels: "e2e4", "e7e8q"; castling is the king's two-square move. */
data class ChessMove(val from: Sq, val to: Sq, val promotion: PieceType? = null) {
    val uci: String get() = from.name + to.name + (promotion?.letter?.lowercaseChar()?.toString() ?: "")
    companion object {
        fun of(uci: String): ChessMove? {
            if (uci.length != 4 && uci.length != 5) return null
            val from = Sq.named(uci.substring(0, 2)) ?: return null
            val to = Sq.named(uci.substring(2, 4)) ?: return null
            var promo: PieceType? = null
            if (uci.length == 5) { promo = PieceType.of(uci[4]); if (promo == null || promo !in PieceType.promotions) return null }
            return ChessMove(from, to, promo)
        }
    }
}

data class Castling(val wk: Boolean = true, val wq: Boolean = true, val bk: Boolean = true, val bq: Boolean = true) {
    fun kingSide(c: PieceColor) = if (c == PieceColor.WHITE) wk else bk
    fun queenSide(c: PieceColor) = if (c == PieceColor.WHITE) wq else bq
    companion object { val NONE = Castling(false, false, false, false) }
}

data class ChessPosition(
    val cells: List<Piece?>, val turn: PieceColor, val castling: Castling, val enPassant: Sq?,
    /** Plies since the last capture or pawn move (fifty-move rule). */
    val halfmove: Int, val fullmove: Int,
) {
    operator fun get(sq: Sq): Piece? = cells[sq.index]

    /** The wire's 64 cells. */
    val wireCells: List<String> get() = cells.map { it?.code ?: "" }

    val fen: String get() = placementFen + " " + tail(enPassant) + " $halfmove $fullmove"

    private val placementFen: String get() = buildString {
        for (r in 0 until 8) {
            var empty = 0
            for (c in 0 until 8) {
                val p = cells[r * 8 + c]
                if (p != null) { if (empty > 0) { append(empty); empty = 0 }; append(p.fen) } else empty++
            }
            if (empty > 0) append(empty)
            if (r < 7) append('/')
        }
    }

    private fun tail(ep: Sq?): String {
        val castle = buildString {
            if (castling.wk) append('K'); if (castling.wq) append('Q'); if (castling.bk) append('k'); if (castling.bq) append('q')
        }
        return (if (turn == PieceColor.WHITE) "w" else "b") + " " + castle.ifEmpty { "-" } + " " + (ep?.name ?: "-")
    }

    /** Same for repetition: pieces, side to move, castling, and en passant only when that capture is legal. */
    val repetitionKey: String get() {
        val live = enPassant?.takeIf { ep -> legalMoves().any { it.to == ep && this[it.from]?.type == PieceType.PAWN } }
        return placementFen + " " + tail(live)
    }

    fun kingSquare(color: PieceColor): Sq? = cells.indexOfFirst { it == Piece(color, PieceType.KING) }.takeIf { it >= 0 }?.let { Sq.at(it) }

    fun isAttacked(sq: Sq, by: PieceColor): Boolean {
        val pawnRow = if (by == PieceColor.WHITE) sq.r + 1 else sq.r - 1
        for (dc in intArrayOf(-1, 1)) { val s = Sq(pawnRow, sq.c + dc); if (s.valid && this[s] == Piece(by, PieceType.PAWN)) return true }
        for ((dr, dc) in KNIGHT) { val s = Sq(sq.r + dr, sq.c + dc); if (s.valid && this[s] == Piece(by, PieceType.KNIGHT)) return true }
        for ((dr, dc) in KING) { val s = Sq(sq.r + dr, sq.c + dc); if (s.valid && this[s] == Piece(by, PieceType.KING)) return true }
        for ((dirs, sliders) in listOf(DIAG to setOf(PieceType.BISHOP, PieceType.QUEEN), ORTHO to setOf(PieceType.ROOK, PieceType.QUEEN))) {
            for ((dr, dc) in dirs) {
                var s = Sq(sq.r + dr, sq.c + dc)
                while (s.valid) {
                    val p = this[s]
                    if (p != null) { if (p.color == by && p.type in sliders) return true; break }
                    s = Sq(s.r + dr, s.c + dc)
                }
            }
        }
        return false
    }

    fun inCheck(color: PieceColor): Boolean = kingSquare(color)?.let { isAttacked(it, color.opposite) } ?: false
    val isCheck: Boolean get() = inCheck(turn)

    private fun pseudoMoves(sq: Sq): List<ChessMove> {
        val p = this[sq] ?: return emptyList()
        if (p.color != turn) return emptyList()
        val out = ArrayList<ChessMove>()
        fun add(to: Sq) {
            if (p.type == PieceType.PAWN && (to.r == 0 || to.r == 7)) PieceType.promotions.forEach { out.add(ChessMove(sq, to, it)) }
            else out.add(ChessMove(sq, to))
        }
        fun slide(dirs: List<Pair<Int, Int>>, once: Boolean) {
            for ((dr, dc) in dirs) {
                var s = Sq(sq.r + dr, sq.c + dc)
                while (s.valid) {
                    val t = this[s]
                    if (t != null) { if (t.color != p.color) add(s); break }
                    add(s)
                    if (once) break
                    s = Sq(s.r + dr, s.c + dc)
                }
            }
        }
        when (p.type) {
            PieceType.PAWN -> {
                val dir = if (p.color == PieceColor.WHITE) -1 else 1
                val startRow = if (p.color == PieceColor.WHITE) 6 else 1
                val one = Sq(sq.r + dir, sq.c)
                if (one.valid && this[one] == null) {
                    add(one)
                    val two = Sq(sq.r + 2 * dir, sq.c)
                    if (sq.r == startRow && this[two] == null) add(two)
                }
                for (dc in intArrayOf(-1, 1)) {
                    val t = Sq(sq.r + dir, sq.c + dc)
                    if (!t.valid) continue
                    val victim = this[t]
                    if (victim != null && victim.color != p.color) add(t)
                    else if (t == enPassant && victim == null) add(t)
                }
            }
            PieceType.KNIGHT -> slide(KNIGHT, true)
            PieceType.BISHOP -> slide(DIAG, false)
            PieceType.ROOK -> slide(ORTHO, false)
            PieceType.QUEEN -> slide(DIAG + ORTHO, false)
            PieceType.KING -> {
                slide(KING, true)
                val home = if (p.color == PieceColor.WHITE) 7 else 0
                if (sq == Sq(home, 4) && !inCheck(p.color)) {
                    val them = p.color.opposite
                    if (castling.kingSide(p.color) && this[Sq(home, 7)] == Piece(p.color, PieceType.ROOK) &&
                        this[Sq(home, 5)] == null && this[Sq(home, 6)] == null &&
                        !isAttacked(Sq(home, 5), them) && !isAttacked(Sq(home, 6), them)) out.add(ChessMove(sq, Sq(home, 6)))
                    if (castling.queenSide(p.color) && this[Sq(home, 0)] == Piece(p.color, PieceType.ROOK) &&
                        this[Sq(home, 1)] == null && this[Sq(home, 2)] == null && this[Sq(home, 3)] == null &&
                        !isAttacked(Sq(home, 3), them) && !isAttacked(Sq(home, 2), them)) out.add(ChessMove(sq, Sq(home, 2)))
                }
            }
        }
        return out
    }

    fun legalMoves(from: Sq): List<ChessMove> = pseudoMoves(from).filter { !applying(it).inCheck(turn) }
    fun legalMoves(): List<ChessMove> = Sq.all.flatMap { legalMoves(it) }
    fun hasLegalMove(): Boolean = Sq.all.any { legalMoves(it).isNotEmpty() }
    fun isLegal(m: ChessMove): Boolean = m in legalMoves(m.from)

    /** The position after [m] (assumed at least pseudo-legal). */
    fun applying(m: ChessMove): ChessPosition {
        val p = this[m.from] ?: return this
        val next = cells.toMutableList()
        val captured = this[m.to]
        next[m.from.index] = null
        next[m.to.index] = m.promotion?.let { Piece(p.color, it) } ?: p
        var epCapture = false
        if (p.type == PieceType.PAWN && m.to == enPassant && captured == null && m.from.c != m.to.c) {
            next[Sq(m.from.r, m.to.c).index] = null; epCapture = true
        }
        if (p.type == PieceType.KING && kotlin.math.abs(m.to.c - m.from.c) == 2) {
            val row = m.from.r
            if (m.to.c == 6) { next[Sq(row, 5).index] = next[Sq(row, 7).index]; next[Sq(row, 7).index] = null }
            else { next[Sq(row, 3).index] = next[Sq(row, 0).index]; next[Sq(row, 0).index] = null }
        }
        var c = castling
        for (sq in listOf(m.from, m.to)) when (sq.name) {
            "e1" -> c = c.copy(wk = false, wq = false)
            "e8" -> c = c.copy(bk = false, bq = false)
            "h1" -> c = c.copy(wk = false)
            "a1" -> c = c.copy(wq = false)
            "h8" -> c = c.copy(bk = false)
            "a8" -> c = c.copy(bq = false)
        }
        val ep = if (p.type == PieceType.PAWN && kotlin.math.abs(m.to.r - m.from.r) == 2) Sq((m.from.r + m.to.r) / 2, m.from.c) else null
        val half = if (p.type == PieceType.PAWN || captured != null || epCapture) 0 else halfmove + 1
        return ChessPosition(next, turn.opposite, c, ep, half, if (turn == PieceColor.BLACK) fullmove + 1 else fullmove)
    }

    /** The piece [m] takes, en passant included. */
    fun captured(m: ChessMove): Piece? {
        this[m.to]?.let { return it }
        val p = this[m.from]
        if (p != null && p.type == PieceType.PAWN && m.to == enPassant && m.from.c != m.to.c) return Piece(p.color.opposite, PieceType.PAWN)
        return null
    }

    /** Could [color] ever mate? (A loss on time becomes a draw when not.) */
    fun hasMatingMaterial(color: PieceColor): Boolean {
        val mine = cells.filterNotNull().filter { it.color == color && it.type != PieceType.KING }
        if (mine.any { it.type in setOf(PieceType.PAWN, PieceType.ROOK, PieceType.QUEEN) }) return true
        if (mine.size >= 2) return true
        if (mine.isEmpty()) return false
        return cells.filterNotNull().any { it.color == color.opposite && it.type != PieceType.KING }
    }

    val insufficientMaterial: Boolean get() {
        val pieces = Sq.all.mapNotNull { sq -> this[sq]?.let { sq to it } }.filter { it.second.type != PieceType.KING }
        if (pieces.any { it.second.type in setOf(PieceType.PAWN, PieceType.ROOK, PieceType.QUEEN) }) return false
        if (pieces.size <= 1) return true
        if (pieces.all { it.second.type == PieceType.BISHOP }) return pieces.map { it.first.light }.toSet().size == 1
        return false
    }

    /** White minus Black. */
    val materialBalance: Int get() = cells.filterNotNull().sumOf { if (it.color == PieceColor.WHITE) it.type.value else -it.type.value }

    /** Standard algebraic notation of a legal move here. */
    fun san(m: ChessMove): String {
        val p = this[m.from] ?: return m.uci
        var s: String
        if (p.type == PieceType.KING && kotlin.math.abs(m.to.c - m.from.c) == 2) {
            s = if (m.to.c == 6) "O-O" else "O-O-O"
        } else {
            val capture = captured(m) != null
            if (p.type == PieceType.PAWN) {
                s = if (capture) "${m.from.file}x${m.to.name}" else m.to.name
                m.promotion?.let { s += "=${it.letter}" }
            } else {
                s = p.type.letter.toString()
                val rivals = legalMoves().filter { it.to == m.to && it.from != m.from && this[it.from] == p }.map { it.from }
                if (rivals.isNotEmpty()) {
                    s += when {
                        rivals.none { it.c == m.from.c } -> m.from.file.toString()
                        rivals.none { it.r == m.from.r } -> m.from.rank.toString()
                        else -> m.from.name
                    }
                }
                if (capture) s += "x"
                s += m.to.name
            }
        }
        val after = applying(m)
        if (after.isCheck) s += if (after.hasLegalMove()) "+" else "#"
        return s
    }

    companion object {
        val KNIGHT = listOf(-2 to -1, -2 to 1, -1 to -2, -1 to 2, 1 to -2, 1 to 2, 2 to -1, 2 to 1)
        val KING = listOf(-1 to -1, -1 to 0, -1 to 1, 0 to -1, 0 to 1, 1 to -1, 1 to 0, 1 to 1)
        val DIAG = listOf(-1 to -1, -1 to 1, 1 to -1, 1 to 1)
        val ORTHO = listOf(-1 to 0, 1 to 0, 0 to -1, 0 to 1)

        val START: ChessPosition = fromFen("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1")!!

        fun fromFen(fen: String): ChessPosition? {
            val parts = fen.split(" ").filter { it.isNotEmpty() }
            if (parts.size < 2) return null
            val rows = parts[0].split("/")
            if (rows.size != 8) return null
            val cells = MutableList<Piece?>(64) { null }
            for ((r, row) in rows.withIndex()) {
                var c = 0
                for (ch in row) {
                    val n = ch.digitToIntOrNull()
                    if (n != null && n in 1..8) { c += n; continue }
                    if (c >= 8) return null
                    cells[r * 8 + c] = Piece.ofFen(ch) ?: return null; c++
                }
                if (c != 8) return null
            }
            if (parts[1] != "w" && parts[1] != "b") return null
            var rights = Castling.NONE
            if (parts.size > 2 && parts[2] != "-") for (ch in parts[2]) rights = when (ch) {
                'K' -> rights.copy(wk = true); 'Q' -> rights.copy(wq = true)
                'k' -> rights.copy(bk = true); 'q' -> rights.copy(bq = true)
                else -> return null
            }
            val ep = if (parts.size > 3 && parts[3] != "-") (Sq.named(parts[3]) ?: return null) else null
            val half = parts.getOrNull(4)?.toIntOrNull() ?: 0
            val full = parts.getOrNull(5)?.toIntOrNull() ?: 1
            return ChessPosition(cells, if (parts[1] == "w") PieceColor.WHITE else PieceColor.BLACK, rights, ep, maxOf(0, half), maxOf(1, full))
        }

        /** A v1 board: castling kept for each king and rook on its home square, no en passant. */
        fun fromWire(wire: List<String>, turn: PieceColor): ChessPosition {
            val cells = MutableList<Piece?>(64) { null }
            for (i in 0 until minOf(64, wire.size)) cells[i] = Piece.ofCode(wire[i])
            fun at(n: String) = cells[Sq.named(n)!!.index]
            val wk = at("e1") == Piece(PieceColor.WHITE, PieceType.KING); val bk = at("e8") == Piece(PieceColor.BLACK, PieceType.KING)
            val rights = Castling(
                wk = wk && at("h1") == Piece(PieceColor.WHITE, PieceType.ROOK), wq = wk && at("a1") == Piece(PieceColor.WHITE, PieceType.ROOK),
                bk = bk && at("h8") == Piece(PieceColor.BLACK, PieceType.ROOK), bq = bk && at("a8") == Piece(PieceColor.BLACK, PieceType.ROOK))
            return ChessPosition(cells, turn, rights, null, 0, 1)
        }
    }
}

/** How a game ended; [wire] is `result.reason`. */
enum class ChessEndReason(val wire: String) {
    CHECKMATE("checkmate"), RESIGN("resign"), TIME("time"), STALEMATE("stalemate"), INSUFFICIENT("insufficient"),
    REPETITION("repetition"), FIFTY("fifty"), KING("king");
    companion object { fun of(s: String?): ChessEndReason? = entries.firstOrNull { it.wire == s } }
}

data class ChessResult(val winner: PieceColor?, val reason: ChessEndReason) {
    val isDraw: Boolean get() = winner == null
    val reasonText: String get() = when (reason) {
        ChessEndReason.CHECKMATE -> "by checkmate"
        ChessEndReason.RESIGN -> "by resignation"
        ChessEndReason.TIME -> if (winner == null) "— time ran out, but no mating material is left" else "on time"
        ChessEndReason.STALEMATE -> "by stalemate"
        ChessEndReason.INSUFFICIENT -> "— insufficient material"
        ChessEndReason.REPETITION -> "by threefold repetition"
        ChessEndReason.FIFTY -> "by the fifty-move rule"
        ChessEndReason.KING -> "— the king was taken"
    }
}

/** A game as played: the start, every move, every position. The result is a pure function of the moves. */
class ChessGameRecord(val start: ChessPosition = ChessPosition.START) {
    val moves = ArrayList<ChessMove>()
    /** positions[0] = start; positions[i] = after i moves. */
    val positions = arrayListOf(start)
    val sans = ArrayList<String>()
    private val keys = arrayListOf(start.repetitionKey)

    val current: ChessPosition get() = positions.last()
    val ply: Int get() = moves.size
    val uci: List<String> get() = moves.map { it.uci }
    /** The start as FEN, or null for the standard start. */
    val startFen: String? get() = if (start == ChessPosition.START) null else start.fen

    /** An independent copy (no replay). */
    fun copy(): ChessGameRecord = ChessGameRecord(start).also { r ->
        r.moves.addAll(moves); r.positions.clear(); r.positions.addAll(positions); r.sans.addAll(sans); r.keys.clear(); r.keys.addAll(keys)
    }

    fun play(m: ChessMove): Boolean {
        val pos = current
        if (!pos.isLegal(m)) return false
        sans.add(pos.san(m)); moves.add(m)
        val next = pos.applying(m)
        positions.add(next); keys.add(next.repetitionKey)
        return true
    }

    fun repetitionCount(): Int {
        val key = keys.last()
        val window = minOf(current.halfmove, keys.size - 1)
        return keys.takeLast(window + 1).count { it == key }
    }

    val boardResult: ChessResult? get() {
        val pos = current
        val wk = pos.kingSquare(PieceColor.WHITE); val bk = pos.kingSquare(PieceColor.BLACK)
        if (wk == null || bk == null) return ChessResult(if (wk != null) PieceColor.WHITE else if (bk != null) PieceColor.BLACK else null, ChessEndReason.KING)
        if (!pos.hasLegalMove()) return if (pos.isCheck) ChessResult(pos.turn.opposite, ChessEndReason.CHECKMATE) else ChessResult(null, ChessEndReason.STALEMATE)
        if (pos.insufficientMaterial) return ChessResult(null, ChessEndReason.INSUFFICIENT)
        if (repetitionCount() >= 3) return ChessResult(null, ChessEndReason.REPETITION)
        if (pos.halfmove >= 100) return ChessResult(null, ChessEndReason.FIFTY)
        return null
    }

    fun lastMove(atPly: Int): ChessMove? = if (atPly in 1..moves.size) moves[atPly - 1] else null

    /** Pieces each side has taken by [atPly] (missing from a non-standard start counts), and White − Black material. */
    fun captures(atPly: Int): Triple<List<PieceType>, List<PieceType>, Int> {
        val byWhite = ArrayList<PieceType>(); val byBlack = ArrayList<PieceType>()
        val full = mapOf(PieceType.PAWN to 8, PieceType.KNIGHT to 2, PieceType.BISHOP to 2, PieceType.ROOK to 2, PieceType.QUEEN to 1)
        for (color in PieceColor.entries) for ((t, n) in full) {
            val missing = maxOf(0, n - start.cells.count { it == Piece(color, t) })
            repeat(missing) { if (color == PieceColor.WHITE) byBlack.add(t) else byWhite.add(t) }
        }
        for (i in 0 until minOf(atPly, moves.size)) positions[i].captured(moves[i])?.let { if (it.color == PieceColor.BLACK) byWhite.add(it.type) else byBlack.add(it.type) }
        val order = compareByDescending<PieceType> { it.value }.thenBy { it.name.lowercase() }
        return Triple(byWhite.sortedWith(order), byBlack.sortedWith(order), positions[minOf(atPly, positions.size - 1)].materialBalance)
    }

    data class Row(val number: Int, val white: Pair<Int, String>?, val black: Pair<Int, String>?)

    /** (1, "e4", "e5"), (2, "Nf3", null)…; a game starting with Black to move begins (n, null, …). */
    val numberedRows: List<Row> get() {
        val rows = ArrayList<Row>()
        var number = start.fullmove; var i = 0
        if (start.turn == PieceColor.BLACK && sans.isNotEmpty()) { rows.add(Row(number, null, 1 to sans[0])); number++; i = 1 }
        while (i < sans.size) {
            rows.add(Row(number, (i + 1) to sans[i], if (i + 1 < sans.size) (i + 2) to sans[i + 1] else null))
            number++; i += 2
        }
        return rows
    }

    override fun equals(other: Any?): Boolean = other is ChessGameRecord && other.start == start && other.moves == moves
    override fun hashCode(): Int = start.hashCode() * 31 + moves.hashCode()

    companion object {
        /** From the wire: a start FEN (null = standard) and UCI moves; null if anything is illegal. */
        fun replay(startFen: String?, uci: List<String>): ChessGameRecord? {
            val start = if (startFen == null) ChessPosition.START else ChessPosition.fromFen(startFen) ?: return null
            val rec = ChessGameRecord(start)
            for (u in uci) { val m = ChessMove.of(u) ?: return null; if (!rec.play(m)) return null }
            return rec
        }
    }
}

/** Which position the board shows: live, or an earlier one while stepping back (read-only). */
data class ChessHistoryCursor(val viewing: Int? = null) {
    val isLive: Boolean get() = viewing == null
    fun ply(total: Int) = minOf(viewing ?: total, total)
    fun back(total: Int) = set(ply(total) - 1, total)
    fun forward(total: Int) = set(ply(total) + 1, total)
    fun toStart(total: Int) = set(0, total)
    fun toLive() = ChessHistoryCursor(null)
    fun select(p: Int, total: Int) = set(p, total)
    private fun set(p: Int, total: Int): ChessHistoryCursor { val q = p.coerceIn(0, total); return ChessHistoryCursor(if (q >= total) null else q) }
}
