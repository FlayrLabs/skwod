import XCTest
#if canImport(ChessLogic)
@testable import ChessLogic   // (a scratch package; in SkwodLogicTests the sources are compiled in)
#endif

// Chess: the rules, the notation, the history viewer, the clocks, and the agreement between two
// devices over the wire (v2, and v2 against the older v1 app). docs/GAMES.md is the spec.

private func perft(_ p: ChessPosition, _ depth: Int) -> Int {
    if depth == 0 { return 1 }
    let moves = p.legalMoves()
    if depth == 1 { return moves.count }
    return moves.reduce(0) { $0 + perft(p.applying($1), depth - 1) }
}

private func played(_ sans: [String], from start: ChessPosition = .start) -> ChessGameRecord {
    var rec = ChessGameRecord(start: start)
    for san in sans {
        let pos = rec.current
        guard let m = pos.legalMoves().first(where: { pos.san($0).trimmingCharacters(in: CharacterSet(charactersIn: "+#")) == san.trimmingCharacters(in: CharacterSet(charactersIn: "+#")) }) else {
            XCTFail("no legal move \(san) in \(pos.fen)"); return rec
        }
        rec.play(m)
    }
    return rec
}

final class ChessRulesTests: XCTestCase {
    func testPerftFromTheStart() {
        XCTAssertEqual(perft(.start, 1), 20)
        XCTAssertEqual(perft(.start, 2), 400)
        XCTAssertEqual(perft(.start, 3), 8902)
    }

    /// The standard tricky positions: castling through attacks, en passant pins, promotions.
    func testPerftOnTrickyPositions() {
        let kiwipete = ChessPosition(fen: "r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1")!
        XCTAssertEqual(perft(kiwipete, 1), 48)
        XCTAssertEqual(perft(kiwipete, 2), 2039)
        let endgame = ChessPosition(fen: "8/2p5/3p4/KP5r/1R3p1k/8/4P1P1/8 w - - 0 1")!
        XCTAssertEqual(perft(endgame, 3), 2812)
        let promo = ChessPosition(fen: "r3k2r/Pppp1ppp/1b3nbN/nP6/BBP1P3/q4N2/Pp1P2PP/R2Q1RK1 w kq - 0 1")!
        XCTAssertEqual(perft(promo, 2), 264)
    }

    func testFENRoundTrip() {
        let fen = "r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R b Kq e3 4 17"
        XCTAssertEqual(ChessPosition(fen: fen)?.fen, fen)
        XCTAssertEqual(ChessPosition.start.fen, "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1")
        XCTAssertNil(ChessPosition(fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP w KQkq - 0 1"))
    }

    func testCastlingBothSidesAndItsConditions() {
        let pos = ChessPosition(fen: "r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1")!
        let kingMoves = pos.legalMoves(from: Square(name: "e1")!).map(\.to.name)
        XCTAssertTrue(kingMoves.contains("g1")); XCTAssertTrue(kingMoves.contains("c1"))
        let after = pos.applying(ChessMove(uci: "e1g1")!)
        XCTAssertEqual(after[Square(name: "f1")!], Piece(color: .white, type: .rook))
        XCTAssertNil(after[Square(name: "h1")!])
        XCTAssertFalse(after.castling.whiteKing || after.castling.whiteQueen)
        XCTAssertEqual(pos.san(ChessMove(uci: "e1c1")!), "O-O-O")
        // Not through an attacked square (a rook on f8 covers f1), not out of check.
        let covered = ChessPosition(fen: "5r2/8/8/8/8/8/8/4K2R w K - 0 1")!
        XCTAssertFalse(covered.legalMoves(from: Square(name: "e1")!).contains { $0.to.name == "g1" })
        let checked = ChessPosition(fen: "4r3/8/8/8/8/8/8/4K2R w K - 0 1")!
        XCTAssertFalse(checked.legalMoves(from: Square(name: "e1")!).contains { $0.to.name == "g1" })
        // A rook that moved (or was taken) gives up that side.
        let rec = played(["h4", "a5", "Rh3", "a4", "Rh1"], from: .start)
        XCTAssertFalse(rec.current.castling.whiteKing)
        XCTAssertTrue(rec.current.castling.whiteQueen)
    }

    func testEnPassant() {
        let rec = played(["e4", "a6", "e5", "d5"])
        let pos = rec.current
        XCTAssertEqual(pos.enPassant?.name, "d6")
        let ep = ChessMove(uci: "e5d6")!
        XCTAssertTrue(pos.isLegal(ep))
        XCTAssertEqual(pos.san(ep), "exd6")
        let after = pos.applying(ep)
        XCTAssertNil(after[Square(name: "d5")!], "the passed pawn is taken")
        XCTAssertEqual(rec.captures(atPly: rec.ply).byWhite, [])
        var r2 = rec; r2.play(ep)
        XCTAssertEqual(r2.captures(atPly: r2.ply).byWhite, [.pawn])
        // Only right away.
        let late = played(["e4", "a6", "e5", "d5", "Nf3", "h6"]).current
        XCTAssertFalse(late.isLegal(ChessMove(uci: "e5d6")!))
    }

    func testEnPassantThatWouldExposeTheKingIsIllegal() {
        let pos = ChessPosition(fen: "8/8/8/K2pP2r/8/8/8/7k w - d6 0 1")!
        XCTAssertFalse(pos.isLegal(ChessMove(uci: "e5d6")!))
    }

    func testPromotionToAnyPieceAndItsSAN() {
        let pos = ChessPosition(fen: "1n5k/P7/8/8/8/8/8/K7 w - - 0 1")!
        let moves = pos.legalMoves(from: Square(name: "a7")!)
        XCTAssertEqual(Set(moves.compactMap(\.promotion)), [.queen, .rook, .bishop, .knight])
        XCTAssertEqual(pos.san(ChessMove(uci: "a7a8q")!), "a8=Q", "the knight on b8 blocks")
        XCTAssertEqual(pos.san(ChessMove(uci: "a7b8q")!), "axb8=Q+")
        XCTAssertEqual(pos.san(ChessMove(uci: "a7b8n")!), "axb8=N")
        XCTAssertEqual(pos.applying(ChessMove(uci: "a7a8n")!)[Square(name: "a8")!], Piece(color: .white, type: .knight))
        XCTAssertEqual(ChessMove(uci: "a7a8n")?.uci, "a7a8n")
        XCTAssertNil(ChessMove(uci: "a7a8k"))
    }

    func testAPinnedPieceCannotMoveAndCheckMustBeAnswered() {
        let pinned = ChessPosition(fen: "4r1k1/8/8/8/8/8/4B3/4K3 w - - 0 1")!
        XCTAssertTrue(pinned.legalMoves(from: Square(name: "e2")!).isEmpty)
        let check = ChessPosition(fen: "4k3/8/8/8/8/8/3P4/r3K3 w - - 0 1")!
        XCTAssertTrue(check.isCheck)
        XCTAssertTrue(check.legalMoves().allSatisfy { !check.applying($0).inCheck(.white) })
        XCTAssertFalse(check.legalMoves().contains { $0.from.name == "d2" })
    }

    func testCheckmate() {
        let rec = played(["f3", "e5", "g4", "Qh4"])
        XCTAssertEqual(rec.sans.last, "Qh4#")
        XCTAssertEqual(rec.boardResult, ChessResult(winner: .black, reason: .checkmate))
        let scholars = played(["e4", "e5", "Bc4", "Nc6", "Qh5", "Nf6", "Qxf7"])
        XCTAssertEqual(scholars.sans.last, "Qxf7#")
        XCTAssertEqual(scholars.boardResult?.winner, .white)
    }

    func testStalemate() {
        let pos = ChessPosition(fen: "7k/5Q2/6K1/8/8/8/8/8 b - - 0 1")!
        XCTAssertFalse(pos.isCheck)
        XCTAssertEqual(ChessGameRecord(start: pos).boardResult, ChessResult(winner: nil, reason: .stalemate))
    }

    func testInsufficientMaterial() {
        XCTAssertTrue(ChessPosition(fen: "8/8/4k3/8/8/2K5/8/8 w - - 0 1")!.insufficientMaterial)
        XCTAssertTrue(ChessPosition(fen: "8/8/4k3/8/8/2KN4/8/8 w - - 0 1")!.insufficientMaterial)
        XCTAssertTrue(ChessPosition(fen: "8/8/4k3/5b2/8/2KB4/8/8 w - - 0 1")!.insufficientMaterial, "bishops on the same colour")
        XCTAssertFalse(ChessPosition(fen: "8/8/4k3/2b5/8/2KB4/8/8 w - - 0 1")!.insufficientMaterial, "opposite colours can mate")
        XCTAssertFalse(ChessPosition(fen: "8/8/4k3/8/8/2KP4/8/8 w - - 0 1")!.insufficientMaterial)
        // Taking the last piece ends the game.
        let pos = ChessPosition(fen: "8/8/4k3/8/8/2K5/3r4/8 w - - 0 1")!
        var rec = ChessGameRecord(start: pos)
        XCTAssertTrue(rec.play(ChessMove(uci: "c3d2")!))
        XCTAssertEqual(rec.boardResult, ChessResult(winner: nil, reason: .insufficient))
        // Mating material, for the on-time rule.
        XCTAssertFalse(ChessPosition(fen: "8/8/4k3/8/8/2KN4/8/8 w - - 0 1")!.hasMatingMaterial(.white))
        XCTAssertFalse(ChessPosition(fen: "8/8/4k3/8/8/2KN4/8/8 w - - 0 1")!.hasMatingMaterial(.black))
        XCTAssertTrue(ChessPosition(fen: "8/8/4k3/8/8/2KR4/8/8 w - - 0 1")!.hasMatingMaterial(.white))
    }

    func testThreefoldRepetition() {
        let shuffle = ["Nf3", "Nf6", "Ng1", "Ng8", "Nf3", "Nf6", "Ng1"]
        let rec = played(shuffle)
        XCTAssertNil(rec.boardResult, "the start position has occurred twice so far")
        var done = rec
        let pos = done.current
        done.play(pos.legalMoves().first { pos.san($0) == "Ng8" }!)
        XCTAssertEqual(done.repetitionCount(), 3)
        XCTAssertEqual(done.boardResult, ChessResult(winner: nil, reason: .repetition))
    }

    func testFiftyMoveRule() {
        let pos = ChessPosition(fen: "8/8/4k3/8/8/2K5/3R4/8 w - - 99 80")!
        var rec = ChessGameRecord(start: pos)
        rec.play(ChessMove(uci: "d2d1")!)
        XCTAssertEqual(rec.boardResult, ChessResult(winner: nil, reason: .fiftyMove))
    }

    func testSANDisambiguationAndCaptures() {
        let pos = ChessPosition(fen: "4k3/8/8/8/8/2N3N1/8/R3K2R w KQ - 0 1")!
        XCTAssertEqual(pos.san(ChessMove(uci: "c3e2")!), "Nce2")
        XCTAssertEqual(pos.san(ChessMove(uci: "g3e2")!), "Nge2")
        XCTAssertEqual(pos.san(ChessMove(uci: "a1d1")!), "Rd1", "the king blocks the other rook")
        XCTAssertEqual(pos.san(ChessMove(uci: "h1f1")!), "Rf1")
        let ranks = ChessPosition(fen: "4k3/8/8/R7/8/8/8/R3K3 w - - 0 1")!
        XCTAssertEqual(ranks.san(ChessMove(uci: "a1a3")!), "R1a3")
        let two = ChessPosition(fen: "1k6/8/8/8/Q6Q/8/8/K6Q w - - 0 1")!
        XCTAssertEqual(two.san(ChessMove(uci: "h4e1")!), "Q4e1", "same file as h1: the rank tells them apart")
        let three = ChessPosition(fen: "1k6/8/8/8/4Q2Q/8/8/K6Q w - - 0 1")!
        XCTAssertEqual(three.san(ChessMove(uci: "h4e1")!), "Qh4e1", "file and rank both shared")
        let files = ChessPosition(fen: "4k3/8/8/8/8/8/8/R3K2R w - - 0 1")!
        XCTAssertEqual(files.san(ChessMove(uci: "a1d1")!), "Rd1")
        let rec = played(["e4", "d5", "exd5", "Qxd5", "Nc3"])
        XCTAssertEqual(rec.sans, ["e4", "d5", "exd5", "Qxd5", "Nc3"])
    }

    func testNumberedMoveRows() {
        let rec = played(["e4", "e5", "Nf3"])
        let rows = rec.numberedRows
        XCTAssertEqual(rows.count, 2)
        XCTAssertEqual(rows[0].number, 1); XCTAssertEqual(rows[0].white?.san, "e4"); XCTAssertEqual(rows[0].black?.san, "e5")
        XCTAssertEqual(rows[1].white?.ply, 3); XCTAssertNil(rows[1].black)
        let blackFirst = played(["Kd7"], from: ChessPosition(fen: "4k3/8/8/8/8/8/8/4K3 b - - 0 12")!)
        XCTAssertEqual(blackFirst.numberedRows[0].number, 12)
        XCTAssertNil(blackFirst.numberedRows[0].white)
        XCTAssertEqual(blackFirst.numberedRows[0].black?.ply, 1)
    }

    func testCapturedPiecesAndMaterial() {
        let rec = played(["e4", "d5", "exd5", "Qxd5", "Nc3", "Qxa2", "Rxa2"])
        let c = rec.captures(atPly: rec.ply)
        XCTAssertEqual(c.byWhite, [.queen, .pawn])
        XCTAssertEqual(c.byBlack, [.pawn, .pawn])
        XCTAssertEqual(c.balance, 9 + 1 - 2)
        XCTAssertEqual(rec.captures(atPly: 4).balance, 0)
    }

    func testPieceIdentitiesFollowMovesCastlingAndEnPassant() {
        let rec = played(["e4", "a6", "e5", "d5", "exd6", "a5", "Nf3", "a4", "Be2", "a3", "O-O"])
        let start = rec.pieceIDs(atPly: 0), end = rec.pieceIDs(atPly: rec.ply)
        let e2 = Square(name: "e2")!.index, d6 = Square(name: "d6")!.index
        XCTAssertEqual(end[d6], start[e2], "the e-pawn is the piece on d6")
        XCTAssertNil(end[Square(name: "d5")!.index], "the pawn taken en passant is gone")
        XCTAssertEqual(end[Square(name: "f1")!.index], start[Square(name: "h1")!.index], "the rook castled")
        XCTAssertEqual(end[Square(name: "g1")!.index], start[Square(name: "e1")!.index])
        XCTAssertEqual(end.compactMap { $0 }.count, 31)
    }
}

final class ChessHistoryTests: XCTestCase {
    func testSteppingBackAndForthAndBackToLive() {
        var c = ChessHistoryCursor()
        XCTAssertTrue(c.isLive); XCTAssertEqual(c.ply(total: 10), 10)
        c.back(total: 10); XCTAssertEqual(c.ply(total: 10), 9); XCTAssertFalse(c.isLive)
        c.toStart(total: 10); XCTAssertEqual(c.ply(total: 10), 0)
        c.back(total: 10); XCTAssertEqual(c.ply(total: 10), 0, "never before the start")
        c.forward(total: 10); XCTAssertEqual(c.ply(total: 10), 1)
        c.select(9, total: 10); XCTAssertEqual(c.ply(total: 10), 9)
        c.forward(total: 10); XCTAssertTrue(c.isLive, "reaching the last move is live again")
        c.select(4, total: 10)
        // A new move comes in while looking back: the view stays where it is.
        XCTAssertEqual(c.ply(total: 11), 4)
        c.toLive(); XCTAssertEqual(c.ply(total: 11), 11)
        c.forward(total: 11); XCTAssertTrue(c.isLive)
    }
}

final class ChessClockTests: XCTestCase {
    let tc = TimeControl(base: 180, inc: 2)

    func testTheFirstMoveOfEachSideIsFree() {
        XCTAssertFalse(ChessClockRule.runs(ply: 0)); XCTAssertFalse(ChessClockRule.runs(ply: 1))
        XCTAssertTrue(ChessClockRule.runs(ply: 2))
        XCTAssertEqual(ChessClockRule.remainingAfterMove(previousMs: 180_000, elapsedMs: 30_000, tc: tc, ply: 0), 180_000)
    }

    func testCountdownAndIncrement() {
        XCTAssertEqual(ChessClockRule.remainingAfterMove(previousMs: 180_000, elapsedMs: 5_000, tc: tc, ply: 2), 177_000)
        XCTAssertEqual(ChessClockRule.shown(remainingMs: 60_000, running: true, elapsedMs: 1_500), 58_500)
        XCTAssertEqual(ChessClockRule.shown(remainingMs: 60_000, running: false, elapsedMs: 1_500), 60_000)
    }

    func testReportedTimeCannotGrowBeyondTheIncrement() {
        XCTAssertEqual(ChessClockRule.accept(reportedMs: 170_000, previousMs: 175_000, tc: tc, ply: 4).ms, 170_000)
        let lie = ChessClockRule.accept(reportedMs: 300_000, previousMs: 175_000, tc: tc, ply: 4)
        XCTAssertEqual(lie.ms, 177_000); XCTAssertTrue(lie.clamped)
        XCTAssertEqual(ChessClockRule.accept(reportedMs: 300_000, previousMs: 180_000, tc: tc, ply: 1).ms, 180_000, "no clock before ply 2")
        XCTAssertEqual(ChessClockRule.accept(reportedMs: nil, previousMs: 100_000, tc: tc, ply: 6).ms, 102_000)
    }

    func testALateMoveIsChargedByWallClockBeyondTheTolerance() {
        XCTAssertEqual(ChessClockRule.elapsed(sinceSeenMs: 1_000, seenAtWallMs: 10_000, movedAtWallMs: 9_000), 1_000)
        XCTAssertEqual(ChessClockRule.elapsed(sinceSeenMs: 1_000, seenAtWallMs: 70_000, movedAtWallMs: 10_000), 1_000 + 57_000)
        XCTAssertEqual(ChessClockRule.elapsed(sinceSeenMs: 1_000, seenAtWallMs: 5_000, movedAtWallMs: 50_000), 1_000, "a clock behind the sender's charges nothing")
        XCTAssertEqual(ChessClockRule.elapsed(sinceSeenMs: 500, seenAtWallMs: nil, movedAtWallMs: 1), 500)
    }

    func testFormat() {
        XCTAssertEqual(ChessClockRule.format(180_000), "3:00")
        XCTAssertEqual(ChessClockRule.format(61_999), "1:01")
        XCTAssertEqual(ChessClockRule.format(7_350), "0:07.3")
        XCTAssertEqual(ChessClockRule.format(-5), "0:00.0")
        XCTAssertEqual(ChessClockRule.format(3_723_000), "1:02:03")
        XCTAssertEqual(TimeControl(base: 180, inc: 2).label, "3 | 2")
        XCTAssertEqual(TimeControl(base: 600, inc: 0).label, "10 min")
    }
}

// MARK: - Two devices

/// One device: what it has received (its own sends included), and the game it resolves.
private struct Device {
    let me: String
    var events: [ChessEvent] = []
    var dispute: ChessDispute?
    var match: ChessMatch { ChessMatch.resolve(events, dispute: dispute) }

    init(_ me: String) { self.me = me }

    mutating func receive(_ e: ChessEvent) { events.append(e) }

    /// Make a move by SAN; returns what goes on the wire.
    @discardableResult
    mutating func play(_ san: String, elapsed: Int = 1_000, at: Int64 = 0) -> ChessEvent? {
        let m = match
        guard let move = m.position.legalMoves().first(where: { m.position.san($0).trimmingCharacters(in: CharacterSet(charactersIn: "+#")) == san }),
              let (_, snap) = m.move(move, by: me, elapsedMs: elapsed, at: at) else { return nil }
        let e = ChessEvent(snapshot: snap, author: me)
        events.append(e)
        return e
    }

    mutating func send(_ snap: ChessSnapshot?) -> ChessEvent? {
        guard let snap else { return nil }
        let e = ChessEvent(snapshot: snap, author: me)
        events.append(e)
        return e
    }
}

/// Plays `sans` alternately from alice (White) and bob, delivering every move to both.
private func playOut(_ sans: [String], alice: inout Device, bob: inout Device, elapsed: Int = 1_000) {
    for (i, san) in sans.enumerated() {
        if i.isMultiple(of: 2) {
            guard let e = alice.play(san, elapsed: elapsed) else { return XCTFail("alice can't play \(san)") }
            bob.receive(e)
        } else {
            guard let e = bob.play(san, elapsed: elapsed) else { return XCTFail("bob can't play \(san)") }
            alice.receive(e)
        }
    }
}

final class ChessAgreementTests: XCTestCase {
    func testCheckmateIsSeenByBothSides() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["e4", "e5", "Bc4", "Nc6", "Qh5", "Nf6", "Qxf7"], alice: &alice, bob: &bob)
        XCTAssertEqual(alice.match.result, ChessResult(winner: .white, reason: .checkmate))
        XCTAssertEqual(bob.match.result, alice.match.result)
        XCTAssertEqual(bob.match.white, "alice"); XCTAssertEqual(bob.match.black, "bob")
        // The winner's own snapshot says so too (for apps that only read it).
        XCTAssertEqual(alice.events.last?.snapshot.result, WireResult(winner: "white", reason: "checkmate"))
        // Nothing moves after the end.
        XCTAssertNil(bob.play("Ke7"))
    }

    func testResultIsTheSameWhateverOrderTheSnapshotsArriveIn() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["f3", "e5", "g4", "Qh4"], alice: &alice, bob: &bob)
        let all = alice.events
        for order in [all.reversed(), all.shuffled(), all + all] {
            XCTAssertEqual(ChessMatch.resolve(Array(order)), alice.match)
        }
        XCTAssertEqual(alice.match.result?.winner, .black)
    }

    func testStalemateIsADrawOnBothSides() {
        // Fastest known stalemate (10 moves).
        var alice = Device("alice"), bob = Device("bob")
        playOut(["e3", "a5", "Qh5", "Ra6", "Qxa5", "h5", "h4", "Rah6", "Qxc7", "f6", "Qxd7", "Kf7", "Qxb7", "Qd3",
                 "Qxb8", "Qh7", "Qxc8", "Kg6", "Qe6"], alice: &alice, bob: &bob)
        XCTAssertEqual(alice.match.result, ChessResult(winner: nil, reason: .stalemate))
        XCTAssertEqual(bob.match.result, alice.match.result)
    }

    func testResignation() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["e4", "e5"], alice: &alice, bob: &bob)
        let r = bob.send(bob.match.resign(by: "bob", at: 0)?.send)!
        alice.receive(r)
        XCTAssertEqual(alice.match.result, ChessResult(winner: .white, reason: .resign))
        XCTAssertEqual(bob.match.result, alice.match.result)
        // A spectator can't resign for a player.
        var eve = Device("eve")
        eve.events = alice.events.filter { $0 != r }
        XCTAssertNil(eve.match.resign(by: "eve", at: 0))
    }

    func testAForgedAuthorCannotMoveForSomeoneElse() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["e4", "e5"], alice: &alice, bob: &bob)
        // Mallory sends a White move claiming `by: alice`; her real (authenticated) id is used.
        var forged = alice.match.move(ChessMove(uci: "d2d4")!, by: "alice", elapsedMs: 0, at: 0)!.send
        forged.by = "alice"
        bob.receive(ChessEvent(snapshot: forged, author: "mallory"))
        XCTAssertEqual(bob.match.record.ply, 2)
    }

    func testTimeoutWithMatingMaterialIsALossAndBothAgree() {
        var alice = Device("alice"), bob = Device("bob")
        let start = alice.send(alice.match.newGame(tc: TimeControl(base: 60, inc: 0), gid: "g1", by: "alice", at: 0).send)!
        bob.receive(start)
        playOut(["e4", "e5", "Nf3"], alice: &alice, bob: &bob)
        XCTAssertTrue(bob.match.clockRunning)
        // Bob's own app: his flag fell.
        let flag = bob.send(bob.match.flag(.black, by: "bob", at: 0)?.send)!
        alice.receive(flag)
        XCTAssertEqual(alice.match.result, ChessResult(winner: .white, reason: .time))
        XCTAssertEqual(bob.match.result, alice.match.result)
    }

    func testTimeoutAgainstInsufficientMaterialIsADraw() {
        var alice = Device("alice"), bob = Device("bob")
        var game = alice.match.newGame(tc: TimeControl(base: 60, inc: 0), gid: "g", by: "alice", at: 0).send
        game.start = "4k3/8/8/8/8/8/3P4/4K3 w - - 0 1"   // Black has a bare king
        let e = alice.send(game)!; bob.receive(e)
        playOut(["d3", "Kd7", "Kd2"], alice: &alice, bob: &bob)
        // Bob's time runs out: White (who has a pawn) wins.
        let m = bob.match
        XCTAssertEqual(m.step(ChessEvent(snapshot: m.flag(.black, by: "alice", at: 0)!.send, author: "alice"))?.result,
                       ChessResult(winner: .white, reason: .time))
        // Alice's time runs out: Black has a bare king and cannot win, so it is a draw.
        alice.receive(bob.play("Ke7")!)
        let w = alice.match
        XCTAssertEqual(w.turn, .white)
        let flagged = w.step(ChessEvent(snapshot: w.flag(.white, by: "bob", at: 0)!.send, author: "bob"))
        XCTAssertEqual(flagged?.result, ChessResult(winner: nil, reason: .time), "a bare king can't win on time")
    }

    func testAMoveInTimeBeatsAClaimForTheSameTurn() {
        var alice = Device("alice"), bob = Device("bob")
        let start = alice.send(alice.match.newGame(tc: TimeControl(base: 60, inc: 0), gid: "g1", by: "alice", at: 0).send)!
        bob.receive(start)
        playOut(["e4", "e5", "Nf3"], alice: &alice, bob: &bob)
        // At the same time: Alice claims Bob ran out; Bob moves with time left.
        let claim = alice.send(alice.match.flag(.black, by: "alice", at: 0)?.send)!
        XCTAssertEqual(alice.match.result?.reason, .time, "until the move arrives, Alice sees the claim")
        let move = bob.play("Nc6", elapsed: 2_000)!
        bob.receive(claim); alice.receive(move)
        XCTAssertNil(alice.match.result); XCTAssertNil(bob.match.result)
        XCTAssertEqual(alice.match, bob.match)
        XCTAssertEqual(alice.match.record.ply, 4)
    }

    func testAClaimAgainstAPlayerWhoseOwnClockShowsTimeIsNotTaken() {
        var alice = Device("alice"), bob = Device("bob")
        let start = alice.send(alice.match.newGame(tc: TimeControl(base: 60, inc: 0), gid: "g1", by: "alice", at: 0).send)!
        bob.receive(start)
        playOut(["e4", "e5", "Nf3"], alice: &alice, bob: &bob)
        // A modified app claims the moment it moved; Bob's own clock still shows time.
        bob.dispute = ChessDispute(color: .black)
        bob.receive(alice.send(alice.match.flag(.black, by: "alice", at: 0)?.send)!)
        XCTAssertNil(bob.match.result)
        // Bob moves; Alice's app takes the move over the claim.
        alice.receive(bob.play("Nc6")!)
        XCTAssertNil(alice.match.result)
        XCTAssertEqual(alice.match, bob.match)
        // But Bob's own flag is always taken.
        bob.dispute = nil
        alice.receive(alice.play("Bc4")!)
        // (Alice's move went to herself; deliver it to Bob too.)
        bob.receive(alice.events.last!)
        let own = bob.send(bob.match.flag(.black, by: "bob", at: 0)?.send)!
        bob.dispute = ChessDispute(color: .black)
        XCTAssertEqual(bob.match.result?.reason, .time)
        alice.receive(own)
        XCTAssertEqual(alice.match.result, bob.match.result)
    }

    func testClocksAreCarriedAndClamped() {
        var alice = Device("alice"), bob = Device("bob")
        let start = alice.send(alice.match.newGame(tc: TimeControl(base: 180, inc: 2), gid: "g1", by: "alice", at: 0).send)!
        bob.receive(start)
        playOut(["e4", "e5"], alice: &alice, bob: &bob, elapsed: 30_000)
        XCTAssertEqual(bob.match.clock, ChessClocks(w: 180_000, b: 180_000), "the first moves are free")
        playOut(["Nf3", "Nc6"], alice: &alice, bob: &bob, elapsed: 10_000)
        XCTAssertEqual(alice.match.clock, ChessClocks(w: 172_000, b: 172_000))
        XCTAssertEqual(bob.match.clock, alice.match.clock)
        // A modified app reports more than it may have, and touches Bob's clock too.
        var lie = alice.match.move(ChessMove(uci: "f1c4")!, by: "alice", elapsedMs: 0, at: 0)!.send
        lie.clock = ChessClocks(w: 500_000, b: 1)
        bob.receive(ChessEvent(snapshot: lie, author: "alice"))
        XCTAssertEqual(bob.match.clock, ChessClocks(w: 174_000, b: 172_000))
        XCTAssertEqual(bob.match.clampedReports, 1)
        // A move reported with no time left is not a move.
        var dead = bob.match.move(ChessMove(uci: "g8f6")!, by: "bob", elapsedMs: 0, at: 0)!.send
        dead.clock = ChessClocks(w: 174_000, b: 0)
        XCTAssertNil(bob.match.step(ChessEvent(snapshot: dead, author: "bob")))
        XCTAssertNil(bob.match.move(ChessMove(uci: "g8f6")!, by: "bob", elapsedMs: 200_000, at: 0), "out of time: flag instead")
    }

    func testNewGameAfterAResultAndNothingElse() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["f3", "e5", "g4", "Qh4"], alice: &alice, bob: &bob)
        XCTAssertNil(alice.play("Kf2"))
        let fresh = bob.send(bob.match.newGame(tc: nil, gid: "g2", by: "bob", at: 0).send)!
        alice.receive(fresh)
        XCTAssertNil(alice.match.result)
        XCTAssertEqual(alice.match.record.ply, 0)
        XCTAssertNil(alice.match.white)
        XCTAssertEqual(alice.match.gid, "g2")
        // Bob may take White this time.
        alice.receive(bob.play("d4")!)
        XCTAssertEqual(alice.match.white, "bob")
    }

    func testSimultaneousFirstMovesConvergeOnOne() {
        var alice = Device("alice"), bob = Device("bob")
        let a = alice.play("e4")!, b = bob.play("d4")!
        alice.receive(b); bob.receive(a)
        XCTAssertEqual(alice.match, bob.match)
        XCTAssertEqual(alice.match.white, "alice", "v1's tiebreak: the smaller `by`")
    }
}

// MARK: - The wire, v1 and v2

/// The snapshot exactly as the previous app (v1) declares it.
private struct V1Snapshot: Codable, Equatable {
    var seq: Int
    var cells: [String]
    var turn: String
    var white: String?
    var black: String?
    var by: String?
}

final class ChessWireTests: XCTestCase {
    private func v1(_ pos: ChessPosition, seq: Int, white: String?, black: String?, by: String) -> ChessSnapshot {
        ChessSnapshot(seq: seq, cells: pos.wireCells, turn: pos.turn.rawValue, white: white, black: black, by: by)
    }

    func testV2RoundTripsAndAV1AppStillReadsTheBoard() throws {
        var alice = Device("alice")
        _ = alice.send(alice.match.newGame(tc: TimeControl(base: 300, inc: 3), gid: "g", by: "alice", at: 1).send)
        let e = alice.play("e4", at: 1_700_000_000_000)!
        let json = try XCTUnwrap(ChessWireCodec.encode(e.snapshot))
        XCTAssertEqual(ChessWireCodec.decode(json), e.snapshot)
        let old = try JSONDecoder().decode(V1Snapshot.self, from: Data(json.utf8))
        XCTAssertEqual(old.seq, e.snapshot.seq)
        XCTAssertEqual(old.cells, e.snapshot.cells)
        XCTAssertEqual(old.turn, "black")
        XCTAssertEqual(old.white, "alice")
        XCTAssertEqual(old.by, "alice")
        // The v2 fields, as the spec names them.
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        XCTAssertEqual(obj["v"] as? Int, 2)
        XCTAssertEqual(obj["kind"] as? String, "move")
        XCTAssertEqual(obj["moves"] as? [String], ["e2e4"])
        XCTAssertEqual((obj["tc"] as? [String: Int])?["base"], 300)
        XCTAssertEqual((obj["clock"] as? [String: Int])?["w"], 300_000)
        XCTAssertNil(obj["start"], "the standard start is not sent")
    }

    func testAV1SnapshotDecodesAndIsUnderstoodAsAMove() throws {
        let json = #"{"seq":1,"cells":\#(String(data: try JSONEncoder().encode(ChessPosition.start.applying(ChessMove(uci: "e2e4")!).wireCells), encoding: .utf8)!),"turn":"black","white":"olga","by":"olga"}"#
        let s = try XCTUnwrap(ChessWireCodec.decode(json))
        XCTAssertFalse(s.isV2)
        let m = ChessMatch.resolve([ChessEvent(snapshot: s, author: "olga")])
        XCTAssertEqual(m.record.sans, ["e4"])
        XCTAssertTrue(m.olderPeer)
        XCTAssertEqual(m.white, "olga")
    }

    func testPlayingAnOlderAppKeepsHistoryAndDropsTheClock() {
        // Alice (v2) starts a timed game; Olga's older app replies with bare boards.
        var alice = Device("alice")
        _ = alice.send(alice.match.newGame(tc: TimeControl(base: 180, inc: 0), gid: "g", by: "alice", at: 0).send)
        alice.play("e4")
        XCTAssertTrue(alice.match.clocksOn)
        let afterE5 = alice.match.position.applying(ChessMove(uci: "e7e5")!)
        alice.receive(ChessEvent(snapshot: v1(afterE5, seq: alice.match.seq + 1, white: "alice", black: "olga", by: "olga"), author: "olga"))
        XCTAssertEqual(alice.match.record.sans, ["e4", "e5"])
        XCTAssertTrue(alice.match.olderPeer)
        XCTAssertFalse(alice.match.clocksOn, "no clock against an app that can't keep one")
        // Alice castles later; the older app sees it as a board (cells), and her history goes on.
        for san in ["Nf3"] { alice.play(san) }
        let afterNc6 = alice.match.position.applying(ChessMove(uci: "b8c6")!)
        alice.receive(ChessEvent(snapshot: v1(afterNc6, seq: alice.match.seq + 1, white: "alice", black: "olga", by: "olga"), author: "olga"))
        alice.play("Bc4")
        let afterNf6 = alice.match.position.applying(ChessMove(uci: "g8f6")!)
        alice.receive(ChessEvent(snapshot: v1(afterNf6, seq: alice.match.seq + 1, white: "alice", black: "olga", by: "olga"), author: "olga"))
        let castle = alice.play("O-O")!
        XCTAssertEqual(castle.snapshot.cells[Square(name: "g1")!.index], "wk")
        XCTAssertEqual(castle.snapshot.cells[Square(name: "f1")!.index], "wr")
        XCTAssertEqual(alice.match.record.sans.last, "O-O")
    }

    func testAnOlderAppsIllegalBoardRestartsTheHistoryAndAKingTakenEndsIt() {
        var alice = Device("alice")
        alice.play("e4")
        // The older app moved a king next to... anything it likes: no legal move explains it.
        var pos = alice.match.position
        pos[Square(name: "e8")!] = nil
        pos[Square(name: "e6")!] = Piece(color: .black, type: .king)
        pos.turn = .white
        alice.receive(ChessEvent(snapshot: v1(pos, seq: 2, white: "alice", black: "olga", by: "olga"), author: "olga"))
        XCTAssertTrue(alice.match.rebased)
        XCTAssertEqual(alice.match.record.ply, 0)
        XCTAssertNil(alice.match.result)
        // A board with a king missing (the older app lets a king be taken).
        var gone = alice.match.position
        gone[Square(name: "e6")!] = nil
        gone[Square(name: "d1")!] = nil
        gone[Square(name: "e6")!] = Piece(color: .white, type: .queen)
        gone.turn = .black
        // (White is to move on the restarted board, so this one comes from White's seat.)
        alice.receive(ChessEvent(snapshot: v1(gone, seq: 3, white: "alice", black: "olga", by: "alice"), author: "alice"))
        XCTAssertEqual(alice.match.result, ChessResult(winner: .white, reason: .kingCaptured))
    }

    func testAnOlderAppsResetStartsANewGame() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["f3", "e5", "g4", "Qh4"], alice: &alice, bob: &bob)
        XCTAssertNotNil(alice.match.result)
        alice.receive(ChessEvent(snapshot: v1(.start, seq: alice.match.seq + 1, white: nil, black: nil, by: "olga"), author: "olga"))
        XCTAssertNil(alice.match.result)
        XCTAssertEqual(alice.match.record.ply, 0)
        XCTAssertTrue(ChessMatch.isNewGame(alice.events.last!.snapshot))
    }

    func testAnOlderAppsMoveAfterTheEndIsIgnored() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["e4", "e5"], alice: &alice, bob: &bob)
        alice.receive(bob.send(bob.match.resign(by: "bob", at: 0)!.send)!)
        let late = alice.match.position.applying(ChessMove(uci: "d2d4")!)
        alice.receive(ChessEvent(snapshot: v1(late, seq: alice.match.seq + 1, white: "alice", black: "bob", by: "bob"), author: "bob"))
        XCTAssertEqual(alice.match.result?.reason, .resign)
        XCTAssertEqual(alice.match.record.ply, 2)
    }

    func testAPlayerCannotRewriteOrSkipAheadOverTheOtherSidesMoves() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["e4", "e5", "Nf3"], alice: &alice, bob: &bob)
        // Alice sends a different history ending in her move: Bob's e5 replaced by a blunder.
        let rewritten = ChessGameRecord.replay(startFEN: nil, uci: ["e2e4", "f7f6", "d2d4", "g7g5", "d1h5"])!
        var snap = alice.events.last!.snapshot
        snap.seq += 1; snap.moves = rewritten.uci; snap.cells = rewritten.current.wireCells; snap.turn = "black"
        bob.receive(ChessEvent(snapshot: snap, author: "alice"))
        XCTAssertEqual(bob.match.record.uci, ["e2e4", "e7e5", "g1f3"])
        // Or skips ahead with a made-up Black move and her own.
        snap.moves = ["e2e4", "e7e5", "g1f3", "a7a6", "f1c4"]
        bob.receive(ChessEvent(snapshot: snap, author: "alice"))
        XCTAssertEqual(bob.match.record.ply, 3)
    }

    func testAnOlderAppCannotMoveFromSomeoneElsesSeat() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["e4", "e5"], alice: &alice, bob: &bob)
        // White to move; a board from Mallory's older app that plays White's d4.
        let pos = alice.match.position.applying(ChessMove(uci: "d2d4")!)
        alice.receive(ChessEvent(snapshot: v1(pos, seq: 3, white: "mallory", black: "bob", by: "mallory"), author: "mallory"))
        XCTAssertEqual(alice.match.record.ply, 2)
        XCTAssertEqual(alice.match.white, "alice")
    }

    func testANewGameComesAfterSnapshotsRefusedAfterTheEnd() {
        var alice = Device("alice"), bob = Device("bob")
        playOut(["e4", "e5"], alice: &alice, bob: &bob)
        alice.receive(bob.send(bob.match.resign(by: "bob", at: 0)!.send)!)
        // Bob's older second device keeps moving after the resignation (refused).
        let late = alice.match.position.applying(ChessMove(uci: "d2d4")!)
        let stale = ChessEvent(snapshot: v1(late, seq: alice.match.seq + 1, white: "alice", black: "bob", by: "alice"), author: "alice")
        alice.receive(stale)
        let held = alice.events.map(\.snapshot.seq).max()
        let fresh = alice.match.newGame(tc: nil, gid: "g2", by: "alice", at: 0, above: held).send
        XCTAssertGreaterThan(fresh.seq, stale.snapshot.seq)
        alice.receive(ChessEvent(snapshot: fresh, author: "alice"))
        XCTAssertEqual(alice.match.gid, "g2")
        XCTAssertNil(alice.match.result)
        XCTAssertEqual(alice.match.record.ply, 0)
    }

    func testAKindFromANewerVersionIsSkipped() {
        var alice = Device("alice")
        alice.play("e4")
        var future = alice.events.last!.snapshot
        future.seq += 1; future.kind = "draw-offer"; future.v = 3
        alice.receive(ChessEvent(snapshot: future, author: "bob"))
        XCTAssertEqual(alice.match.seq, 1)
    }
}
