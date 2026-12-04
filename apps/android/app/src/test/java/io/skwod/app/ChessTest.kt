package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/* Ported from the Apple app's ChessTests.swift, so both apps are held to the same cases (docs/GAMES.md). */

private fun perft(p: ChessPosition, depth: Int): Int {
    if (depth == 0) return 1
    val moves = p.legalMoves()
    if (depth == 1) return moves.size
    return moves.sumOf { perft(p.applying(it), depth - 1) }
}
private fun fen(s: String) = ChessPosition.fromFen(s)!!
private fun mv(u: String) = ChessMove.of(u)!!
private fun sq(n: String) = Sq.named(n)!!
private fun bare(s: String) = s.trimEnd('+', '#')
private fun played(sans: List<String>, start: ChessPosition = ChessPosition.START): ChessGameRecord {
    val rec = ChessGameRecord(start)
    for (san in sans) {
        val pos = rec.current
        val m = pos.legalMoves().firstOrNull { bare(pos.san(it)) == bare(san) } ?: run { fail("no legal move $san in ${pos.fen}"); return rec }
        rec.play(m)
    }
    return rec
}

class ChessRulesTest {
    @Test fun perftFromTheStart() {
        assertEquals(20, perft(ChessPosition.START, 1)); assertEquals(400, perft(ChessPosition.START, 2)); assertEquals(8902, perft(ChessPosition.START, 3))
    }
    @Test fun perftOnTrickyPositions() {
        assertEquals(48, perft(fen("r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1"), 1))
        assertEquals(2039, perft(fen("r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1"), 2))
        assertEquals(2812, perft(fen("8/2p5/3p4/KP5r/1R3p1k/8/4P1P1/8 w - - 0 1"), 3))
        assertEquals(264, perft(fen("r3k2r/Pppp1ppp/1b3nbN/nP6/BBP1P3/q4N2/Pp1P2PP/R2Q1RK1 w kq - 0 1"), 2))
    }
    @Test fun fenRoundTrip() {
        val f = "r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1"
        assertEquals(f, fen(f).fen)
        assertEquals("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1", ChessPosition.START.fen)
        assertNull(ChessPosition.fromFen("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP w KQkq - 0 1"))
    }
    @Test fun enPassantAndPromotionSan() {
        val rec = played(listOf("e4", "a6", "e5", "d5"))
        assertEquals("d6", rec.current.enPassant?.name)
        assertEquals("exd6", rec.current.san(mv("e5d6")))
        assertNull(rec.current.applying(mv("e5d6"))[sq("d5")])
        val pos = fen("1n2k3/P7/8/8/8/8/8/4K3 w - - 0 1")
        assertEquals("a8=Q", pos.san(mv("a7a8q")))
        assertEquals("axb8=Q+", pos.san(mv("a7b8q")))
        assertNull(ChessMove.of("a7a8k"))
    }
    @Test fun checkmateStalemateAndDraws() {
        val fools = played(listOf("f3", "e5", "g4", "Qh4"))
        assertEquals("Qh4#", fools.sans.last())
        assertEquals(ChessResult(PieceColor.BLACK, ChessEndReason.CHECKMATE), fools.boardResult)
        assertTrue(fen("8/8/4k3/8/8/2KN4/8/8 w - - 0 1").insufficientMaterial)
        assertFalse(fen("8/8/4k3/2b5/8/2KB4/8/8 w - - 0 1").insufficientMaterial)
        assertFalse(fen("8/8/4k3/8/8/2KN4/8/8 w - - 0 1").hasMatingMaterial(PieceColor.WHITE))
        val rep = played(listOf("Nf3", "Nf6", "Ng1", "Ng8", "Nf3", "Nf6", "Ng1", "Ng8"))
        assertEquals(ChessResult(null, ChessEndReason.REPETITION), rep.boardResult)
    }
    @Test fun sanDisambiguation() {
        assertEquals(listOf("e4", "d5", "exd5", "Qxd5", "Nc3"), played(listOf("e4", "d5", "exd5", "Qxd5", "Nc3")).sans)
        assertEquals("R1a3", fen("4k3/8/8/8/8/8/R7/R3K3 w - - 0 1").let { it.san(mv("a1a3")) })
    }
    @Test fun numberedRowsAndCursor() {
        val rows = played(listOf("e4", "e5", "Nf3")).numberedRows
        assertEquals(2, rows.size); assertEquals("e5", rows[0].black?.second); assertNull(rows[1].black)
        var c = ChessHistoryCursor()
        c = c.back(10); assertEquals(9, c.ply(10)); c = c.toStart(10); c = c.back(10); assertEquals(0, c.ply(10))
        c = c.select(9, 10); c = c.forward(10); assertTrue(c.isLive)
    }
    @Test fun capturedPieces() {
        val (byWhite, byBlack, balance) = played(listOf("e4", "d5", "exd5", "Qxd5")).captures(4)
        assertEquals(listOf(PieceType.PAWN), byWhite); assertEquals(listOf(PieceType.PAWN), byBlack); assertEquals(0, balance)
    }
}

class ChessClockTest {
    private val tc = TimeControl(180, 2)
    @Test fun freeFirstMovesCountdownAndClamp() {
        assertFalse(ChessClockRule.runs(1)); assertTrue(ChessClockRule.runs(2))
        assertEquals(177_000L, ChessClockRule.remainingAfterMove(180_000, 5_000, tc, 2))
        assertEquals(177_000L to true, ChessClockRule.accept(500_000, 175_000, tc, 4))
        assertEquals(102_000L to false, ChessClockRule.accept(null, 100_000, tc, 6))
        assertEquals(1_000L + 57_000L, ChessClockRule.elapsed(1_000, 70_000, 10_000))
    }
    @Test fun format() {
        assertEquals("3:00", ChessClockRule.format(180_000)); assertEquals("0:07.3", ChessClockRule.format(7_350))
        assertEquals("1:02:03", ChessClockRule.format(3_723_000)); assertEquals("3 | 2", tc.label)
    }
}

/** One device: what it has received (its own sends included), and the game it resolves. */
private class Device(val me: String) {
    val events = ArrayList<ChessEvent>()
    var dispute: ChessDispute? = null
    val match: ChessMatch get() = ChessMatch.resolve(events, dispute)
    fun receive(e: ChessEvent) { events.add(e) }
    fun play(san: String, elapsed: Long = 1_000, at: Long = 0): ChessEvent? {
        val m = match
        val move = m.position.legalMoves().firstOrNull { bare(m.position.san(it)) == san } ?: return null
        val snap = m.move(move, me, elapsed, at)?.second ?: return null
        return ChessEvent(snap, me).also { events.add(it) }
    }
    fun send(snap: ChessSnapshot?): ChessEvent? = snap?.let { ChessEvent(it, me).also { e -> events.add(e) } }
}

private fun playOut(sans: List<String>, alice: Device, bob: Device, elapsed: Long = 1_000) {
    for ((i, san) in sans.withIndex()) {
        if (i % 2 == 0) bob.receive(alice.play(san, elapsed) ?: run { fail("alice can't play $san"); return })
        else alice.receive(bob.play(san, elapsed) ?: run { fail("bob can't play $san"); return })
    }
}

private fun v1(pos: ChessPosition, seq: Int, white: String?, black: String?, by: String) =
    ChessSnapshot(seq, pos.wireCells, pos.turn.wire, white, black, by)

class ChessAgreementTest {
    @Test fun checkmateIsSeenByBothSides() {
        val alice = Device("alice"); val bob = Device("bob")
        playOut(listOf("e4", "e5", "Bc4", "Nc6", "Qh5", "Nf6", "Qxf7"), alice, bob)
        assertEquals(ChessResult(PieceColor.WHITE, ChessEndReason.CHECKMATE), alice.match.result)
        assertEquals(alice.match.result, bob.match.result)
        assertEquals("alice", bob.match.white); assertEquals("bob", bob.match.black)
        assertEquals(ChessResult(PieceColor.WHITE, ChessEndReason.CHECKMATE), alice.events.last().snapshot.result)
        assertNull(bob.play("Ke7"))
    }
    @Test fun sameResultInAnyOrder() {
        val alice = Device("alice"); val bob = Device("bob")
        playOut(listOf("f3", "e5", "g4", "Qh4"), alice, bob)
        val all = alice.events.toList()
        for (order in listOf(all.reversed(), all.shuffled(), all + all)) assertEquals(alice.match, ChessMatch.resolve(order))
        assertEquals(PieceColor.BLACK, alice.match.result?.winner)
    }
    @Test fun resignationAndSpectators() {
        val alice = Device("alice"); val bob = Device("bob")
        playOut(listOf("e4", "e5"), alice, bob)
        val r = bob.send(bob.match.resign("bob", 0)?.second)!!
        alice.receive(r)
        assertEquals(ChessResult(PieceColor.WHITE, ChessEndReason.RESIGN), alice.match.result)
        val eve = Device("eve"); eve.events.addAll(alice.events.filter { it != r })
        assertNull(eve.match.resign("eve", 0))
    }
    @Test fun forgedAuthorCannotMove() {
        val alice = Device("alice"); val bob = Device("bob")
        playOut(listOf("e4", "e5"), alice, bob)
        val forged = alice.match.move(mv("d2d4"), "alice", 0, 0)!!.second.copy(by = "alice")
        bob.receive(ChessEvent(forged, "mallory"))
        assertEquals(2, bob.match.record.ply)
    }
    @Test fun timeoutLossAndDraw() {
        val alice = Device("alice"); val bob = Device("bob")
        bob.receive(alice.send(alice.match.newGame(TimeControl(60, 0), "g1", "alice", 0).second)!!)
        playOut(listOf("e4", "e5", "Nf3"), alice, bob)
        assertTrue(bob.match.clockRunning)
        alice.receive(bob.send(bob.match.flag(PieceColor.BLACK, "bob", 0)?.second)!!)
        assertEquals(ChessResult(PieceColor.WHITE, ChessEndReason.TIME), alice.match.result)
        assertEquals(alice.match.result, bob.match.result)

        val a2 = Device("alice"); val b2 = Device("bob")
        val game = a2.match.newGame(TimeControl(60, 0), "g", "alice", 0).second.copy(start = "4k3/8/8/8/8/8/3P4/4K3 w - - 0 1")
        b2.receive(a2.send(game)!!)
        playOut(listOf("d3", "Kd7", "Kd2"), a2, b2)
        a2.receive(b2.play("Ke7")!!)
        val w = a2.match
        assertEquals(ChessResult(null, ChessEndReason.TIME), w.step(ChessEvent(w.flag(PieceColor.WHITE, "bob", 0)!!.second, "bob"))?.result)
    }
    @Test fun aMoveInTimeBeatsAClaim() {
        val alice = Device("alice"); val bob = Device("bob")
        bob.receive(alice.send(alice.match.newGame(TimeControl(60, 0), "g1", "alice", 0).second)!!)
        playOut(listOf("e4", "e5", "Nf3"), alice, bob)
        val claim = alice.send(alice.match.flag(PieceColor.BLACK, "alice", 0)?.second)!!
        assertEquals(ChessEndReason.TIME, alice.match.result?.reason)
        val move = bob.play("Nc6", 2_000)!!
        bob.receive(claim); alice.receive(move)
        assertNull(alice.match.result); assertNull(bob.match.result)
        assertEquals(alice.match, bob.match)
    }
    @Test fun disputedClaimIsRefused() {
        val alice = Device("alice"); val bob = Device("bob")
        bob.receive(alice.send(alice.match.newGame(TimeControl(60, 0), "g1", "alice", 0).second)!!)
        playOut(listOf("e4", "e5", "Nf3"), alice, bob)
        bob.dispute = ChessDispute(PieceColor.BLACK)
        bob.receive(alice.send(alice.match.flag(PieceColor.BLACK, "alice", 0)?.second)!!)
        assertNull(bob.match.result)
        alice.receive(bob.play("Nc6")!!)
        assertNull(alice.match.result)
    }
    @Test fun clocksCarriedAndClamped() {
        val alice = Device("alice"); val bob = Device("bob")
        bob.receive(alice.send(alice.match.newGame(TimeControl(180, 2), "g1", "alice", 0).second)!!)
        playOut(listOf("e4", "e5"), alice, bob, 30_000)
        assertEquals(ChessClocks(180_000, 180_000), bob.match.clock)
        playOut(listOf("Nf3", "Nc6"), alice, bob, 10_000)
        assertEquals(ChessClocks(172_000, 172_000), alice.match.clock)
        assertEquals(alice.match.clock, bob.match.clock)
        val lie = alice.match.move(mv("f1c4"), "alice", 0, 0)!!.second.copy(clock = ChessClocks(500_000, 1))
        bob.receive(ChessEvent(lie, "alice"))
        assertEquals(ChessClocks(174_000, 172_000), bob.match.clock)
        assertEquals(1, bob.match.clampedReports)
        val dead = bob.match.move(mv("g8f6"), "bob", 0, 0)!!.second.copy(clock = ChessClocks(174_000, 0))
        assertNull(bob.match.step(ChessEvent(dead, "bob")))
        assertNull(bob.match.move(mv("g8f6"), "bob", 200_000, 0))
    }
    @Test fun newGameAfterAResult() {
        val alice = Device("alice"); val bob = Device("bob")
        playOut(listOf("f3", "e5", "g4", "Qh4"), alice, bob)
        assertNull(alice.play("Kf2"))
        alice.receive(bob.send(bob.match.newGame(null, "g2", "bob", 0).second)!!)
        assertNull(alice.match.result); assertEquals(0, alice.match.record.ply); assertEquals("g2", alice.match.gid)
        alice.receive(bob.play("d4")!!)
        assertEquals("bob", alice.match.white)
    }
    @Test fun simultaneousFirstMovesConverge() {
        val alice = Device("alice"); val bob = Device("bob")
        val a = alice.play("e4")!!; val b = bob.play("d4")!!
        alice.receive(b); bob.receive(a)
        assertEquals(alice.match, bob.match); assertEquals("alice", alice.match.white)
    }
}

class ChessWireTest {
    @Test fun v2RoundTripsAndKeepsV1Fields() {
        val alice = Device("alice")
        alice.send(alice.match.newGame(TimeControl(300, 3), "g", "alice", 1).second)
        val e = alice.play("e4", at = 1_700_000_000_000)!!
        val json = e.snapshot.toJson()
        assertEquals(e.snapshot, ChessSnapshot.fromJson(json))
        val o = org.json.JSONObject(json)
        assertEquals(2, o.getInt("v")); assertEquals("move", o.getString("kind")); assertEquals("e2e4", o.getJSONArray("moves").getString(0))
        assertEquals(300, o.getJSONObject("tc").getInt("base")); assertEquals(300_000L, o.getJSONObject("clock").getLong("w"))
        assertFalse(o.has("start")); assertEquals("black", o.getString("turn")); assertEquals("alice", o.getString("white"))
    }
    @Test fun aV1SnapshotIsAMove() {
        val cells = ChessPosition.START.applying(mv("e2e4")).wireCells
        val json = org.json.JSONObject().put("seq", 1).put("cells", org.json.JSONArray(cells)).put("turn", "black").put("white", "olga").put("by", "olga").toString()
        val s = ChessSnapshot.fromJson(json)!!
        assertFalse(s.isV2)
        val m = ChessMatch.resolve(listOf(ChessEvent(s, "olga")))
        assertEquals(listOf("e4"), m.record.sans); assertTrue(m.olderPeer); assertEquals("olga", m.white)
    }
    @Test fun anOlderAppKeepsHistoryAndDropsTheClock() {
        val alice = Device("alice")
        alice.send(alice.match.newGame(TimeControl(180, 0), "g", "alice", 0).second)
        alice.play("e4")
        assertTrue(alice.match.clocksOn)
        val afterE5 = alice.match.position.applying(mv("e7e5"))
        alice.receive(ChessEvent(v1(afterE5, alice.match.seq + 1, "alice", "olga", "olga"), "olga"))
        assertEquals(listOf("e4", "e5"), alice.match.record.sans)
        assertFalse(alice.match.clocksOn)
    }
    @Test fun aKingTakenOnAnOlderBoardEndsIt() {
        val alice = Device("alice")
        alice.play("e4")
        val cells = alice.match.position.cells.toMutableList()
        cells[sq("e8").index] = null; cells[sq("e6").index] = Piece(PieceColor.BLACK, PieceType.KING)
        val pos = alice.match.position.copy(cells = cells, turn = PieceColor.WHITE)
        alice.receive(ChessEvent(v1(pos, 2, "alice", "olga", "olga"), "olga"))
        assertTrue(alice.match.rebased); assertEquals(0, alice.match.record.ply)
        val g = alice.match.position.cells.toMutableList()
        g[sq("e6").index] = Piece(PieceColor.WHITE, PieceType.QUEEN); g[sq("d1").index] = null
        val gone = alice.match.position.copy(cells = g, turn = PieceColor.BLACK)
        alice.receive(ChessEvent(v1(gone, 3, "alice", "olga", "alice"), "alice"))
        assertEquals(ChessResult(PieceColor.WHITE, ChessEndReason.KING), alice.match.result)
    }
    @Test fun noRewritingOrSkippingAhead() {
        val alice = Device("alice"); val bob = Device("bob")
        playOut(listOf("e4", "e5", "Nf3"), alice, bob)
        val rewritten = ChessGameRecord.replay(null, listOf("e2e4", "f7f6", "d2d4", "g7g5", "d1h5"))!!
        var snap = alice.events.last().snapshot
        snap = snap.copy(seq = snap.seq + 1, moves = rewritten.uci, cells = rewritten.current.wireCells, turn = "black")
        bob.receive(ChessEvent(snap, "alice"))
        assertEquals(listOf("e2e4", "e7e5", "g1f3"), bob.match.record.uci)
        bob.receive(ChessEvent(snap.copy(moves = listOf("e2e4", "e7e5", "g1f3", "a7a6", "f1c4")), "alice"))
        assertEquals(3, bob.match.record.ply)
    }
    @Test fun newGameComesAfterRefusedSnapshotsAndFutureKindsAreSkipped() {
        val alice = Device("alice"); val bob = Device("bob")
        playOut(listOf("e4", "e5"), alice, bob)
        alice.receive(bob.send(bob.match.resign("bob", 0)!!.second)!!)
        val late = alice.match.position.applying(mv("d2d4"))
        val stale = ChessEvent(v1(late, alice.match.seq + 1, "alice", "bob", "alice"), "alice")
        alice.receive(stale)
        val fresh = alice.match.newGame(null, "g2", "alice", 0, alice.events.maxOf { it.snapshot.seq }).second
        assertTrue(fresh.seq > stale.snapshot.seq)
        alice.receive(ChessEvent(fresh, "alice"))
        assertEquals("g2", alice.match.gid); assertNull(alice.match.result)

        val d = Device("alice"); d.play("e4")
        d.receive(ChessEvent(d.events.last().snapshot.let { it.copy(seq = it.seq + 1, kind = "draw-offer", v = 3) }, "bob"))
        assertEquals(1, d.match.seq)
        assertNotNull(d.match.record)
    }
    @Test fun whiteboardIsNotChess() = assertNull(ChessSnapshot.fromJson("""{"kind":"stroke","strokeId":"a"}"""))
}
