import Foundation

// What a chess game sends, and how every device turns what it received into the same game.
// Foundation only (SkwodLogicTests compiles this file as it is). The format is specified in
// docs/GAMES.md; Android implements it from there.
//
// One message kind carries everything: a full snapshot, as it always has. Version 1 (every app
// before this one) sends `seq`, `cells`, `turn`, `white`, `black`, `by`. Version 2 sends the same
// six fields, filled the same way (so an older app keeps playing on), plus optional fields older
// decoders skip: `v`, `kind`, `gid`, `start`, `moves`, `tc`, `clock`, `at`, `result`, `flag`.
//
// The game is a pure function of the set of snapshots a device holds (`ChessMatch.resolve`):
// grouped by `seq`, the highest-ranked valid snapshot of each group is applied in order. Two
// devices holding the same snapshots reach the same board, the same clocks and the same result,
// whatever order the snapshots arrived in. That is what fixes "I won, but it never showed I
// won": a result is no longer something one screen notices on its own (before this, no screen
// noticed it at all: there was no check, mate or result in the game or on the wire).

/// One snapshot on the wire (the JSON after the `\u{2}skwod/game|` tag).
struct ChessSnapshot: Codable, Hashable {
    // v1 — always present, always filled.
    var seq: Int
    var cells: [String]     // 64 entries row-major from a8, "" empty or e.g. "wp","bk"
    var turn: String        // "white" | "black"
    var white: String?      // user id in the white seat (nil = open)
    var black: String?      // user id in the black seat (nil = open)
    /// Who produced this snapshot (the sender's user id). v1's tiebreak at an equal `seq`.
    var by: String?

    // v2 — optional, ignored by v1 apps.
    var v: Int? = nil
    /// "new" | "move" | "resign" | "flag".
    var kind: String? = nil
    /// The game's id, new for every new game.
    var gid: String? = nil
    /// The starting position as FEN; absent = the standard start.
    var start: String? = nil
    /// Every move of the game so far, in UCI ("e2e4", "e7e8q").
    var moves: [String]? = nil
    /// The time control; absent = no clock.
    var tc: TimeControl? = nil
    /// Both remaining times after this snapshot, in ms. Only the sender's own side is taken.
    var clock: ChessClocks? = nil
    /// The sender's wall clock when it sent this (ms since 1970). Used only to charge a move that
    /// arrived late (`ChessClockRule.elapsed`).
    var at: Int64? = nil
    /// How the game ended, if it did (informational for moves: receivers derive it themselves).
    var result: WireResult? = nil
    /// kind "flag": the colour whose time ran out.
    var flag: String? = nil

    var isV2: Bool { (v ?? 1) >= 2 }

    static let version = 2
}

enum ChessKind: String {
    case new, move, resign, flag

    /// Which snapshot wins when two share a `seq`: a new game, then a resignation, then a move,
    /// then a claim on time (so a move made in time always beats a claim that it was not).
    var rank: Int {
        switch self { case .new: 4; case .resign: 3; case .move: 2; case .flag: 1 }
    }
}

/// A snapshot as received: with its AUTHENTICATED author (the sender the core decrypted it
/// from, this account's own id for our own rows) — never the self-declared `by`.
struct ChessEvent: Hashable {
    var snapshot: ChessSnapshot
    var author: String
}

/// "This device's player of `color` still has time on their own clock": a claim by someone else
/// that `color` ran out is not taken (a move from this device will outrank it).
struct ChessDispute: Equatable {
    var color: PieceColor
}

/// The game as both devices agree on it.
struct ChessMatch: Equatable {
    var seq = 0
    var gid: String?
    var record = ChessGameRecord()
    var white: String?
    var black: String?
    var tc: TimeControl?
    /// Remaining times after the last move (the side to move's clock runs down from here).
    var clock: ChessClocks?
    /// The last move's `at` (the mover's wall clock).
    var lastMoveAt: Int64?
    var result: ChessResult?
    /// An older app (v1) moved in this game: no clock, and the notice says so.
    var olderPeer = false
    /// The board was taken over from an older app's snapshot that no legal move explains (it
    /// does not know check): the history restarts from that board.
    var rebased = false
    /// Reported times that were cut down to what the rules allow (a modified or broken app).
    var clampedReports = 0

    var position: ChessPosition { record.current }
    var turn: PieceColor { record.current.turn }
    var isOver: Bool { result != nil }
    var clocksOn: Bool { tc != nil && clock != nil && !olderPeer }
    /// Is the side to move's clock running now?
    var clockRunning: Bool { clocksOn && result == nil && ChessClockRule.runs(ply: record.ply) }

    func seatHolder(_ c: PieceColor) -> String? { c == .white ? white : black }

    /// The colour `user` plays (White first when they hold both seats in a solo game). nil for a
    /// spectator of a game whose seats are both taken by others.
    func seat(of user: String?) -> PieceColor? {
        guard let user else { return nil }
        if white == user, black == user { return turn }
        if white == user { return .white }
        if black == user { return .black }
        return nil
    }

    /// The colour `user` would get by moving now (an open seat), or holds.
    func prospectiveSeat(of user: String?) -> PieceColor? {
        if let s = seat(of: user) { return s }
        guard user != nil else { return nil }
        if white == nil { return .white }
        if black == nil { return .black }
        return nil
    }

    func mayMove(_ c: PieceColor, as user: String) -> Bool {
        guard result == nil, c == turn else { return false }
        let seat = seatHolder(c)
        return seat == nil || seat == user
    }

    // MARK: resolving what was received

    /// The game from every snapshot this device holds. Pure: same snapshots (and dispute), same
    /// game. Only the snapshots from the latest new game on are walked.
    static func resolve(_ events: [ChessEvent], dispute: ChessDispute? = nil) -> ChessMatch {
        let groups = Dictionary(grouping: events, by: { $0.snapshot.seq })
        let seqs = groups.keys.sorted()
        // The latest new game: nothing before it matters.
        let startSeq = seqs.last { seq in groups[seq]!.contains { isNewGame($0.snapshot) } } ?? Int.min
        var state = ChessMatch()
        state.seq = Int.min
        for seq in seqs where seq >= startSeq {
            for e in groups[seq]!.sorted(by: precedes) {
                if let next = state.step(e, dispute: dispute) { state = next; break }
            }
        }
        if state.seq == Int.min { state.seq = 0 }
        return state
    }

    /// The order candidates of one `seq` are tried in: rank, then v1's tiebreak (smallest `by`),
    /// then anything left so the order is total.
    static func precedes(_ a: ChessEvent, _ b: ChessEvent) -> Bool {
        let ra = rank(a.snapshot), rb = rank(b.snapshot)
        if ra != rb { return ra > rb }
        let ba = a.snapshot.by ?? a.author, bb = b.snapshot.by ?? b.author
        if ba != bb { return ba < bb }
        if a.author != b.author { return a.author < b.author }
        let ma = a.snapshot.moves?.count ?? -1, mb = b.snapshot.moves?.count ?? -1
        if ma != mb { return ma > mb }
        return a.snapshot.cells.joined(separator: ",") + a.snapshot.turn < b.snapshot.cells.joined(separator: ",") + b.snapshot.turn
    }

    static func rank(_ s: ChessSnapshot) -> Int {
        if isNewGame(s) { return ChessKind.new.rank }
        guard s.isV2 else { return ChessKind.move.rank }
        return ChessKind(rawValue: s.kind ?? "move")?.rank ?? 0
    }

    /// A new game: v2's kind "new", or v1's reset (the start position, White to move, both seats
    /// open — a move can never produce that).
    static func isNewGame(_ s: ChessSnapshot) -> Bool {
        if s.isV2 { return s.kind == ChessKind.new.rawValue }
        return s.cells == ChessPosition.start.wireCells && s.turn == "white" && s.white == nil && s.black == nil
    }

    /// The game after one received snapshot, or nil if it is not accepted here.
    func step(_ e: ChessEvent, dispute: ChessDispute? = nil) -> ChessMatch? {
        let s = e.snapshot
        guard s.seq > seq else { return nil }
        if Self.isNewGame(s) { return Self.started(by: s) }
        guard result == nil else { return nil }   // a finished game takes nothing but a new game
        guard s.isV2 else { return legacyStep(s, author: e.author) }
        switch ChessKind(rawValue: s.kind ?? "move") {
        case .move?: return moveStep(s, author: e.author)
        case .resign?: return resignStep(s, author: e.author)
        case .flag?: return flagStep(s, author: e.author, dispute: dispute)
        case .new?, nil: return nil   // (a kind from a newer version: not ours to apply)
        }
    }

    private static func started(by s: ChessSnapshot) -> ChessMatch? {
        var m = ChessMatch()
        m.seq = s.seq
        if s.isV2 {
            guard let rec = ChessGameRecord.replay(startFEN: s.start, uci: []) else { return nil }
            m.record = rec
            m.gid = s.gid
            if let tc = s.tc, tc.isSane { m.tc = tc; m.clock = ChessClocks(tc) }
        } else {
            m.olderPeer = true
        }
        return m
    }

    private func moveStep(_ s: ChessSnapshot, author: String) -> ChessMatch? {
        guard let uci = s.moves, !uci.isEmpty else { return nil }
        var next = self
        let extends = s.start == record.startFEN && uci.count > record.ply && Array(uci.prefix(record.ply)) == record.uci
        // A game whose start this device never saw (an older part of the channel it does not hold).
        let unseenStart = record.ply == 0 && gid == nil && !olderPeer && s.gid != nil
        // Never rewrites moves already played, and never adds more than the one move the author
        // is making (a list that skips ahead could carry a made-up move for the other side).
        guard (extends && uci.count == record.ply + 1) || unseenStart else { return nil }
        if extends, uci.count == record.ply + 1 {
            guard let m = ChessMove(uci: uci[uci.count - 1]), next.record.play(m) else { return nil }
        } else {
            // Catching up over snapshots this device doesn't hold: taken whole if every move in
            // it is legal from the start.
            guard let rec = ChessGameRecord.replay(startFEN: s.start, uci: uci) else { return nil }
            next.record = rec
            if unseenStart {
                next.gid = s.gid
                if let tc = s.tc, tc.isSane { next.tc = tc; next.clock = ChessClocks(tc) }
            }
            if next.clocksOn, let tc = next.tc, let reported = s.clock {
                // Both sides as reported, but never above what the moves so far could have earned.
                let cap = tc.baseMs + tc.incMs * (rec.ply / 2 + 1)
                next.clock = ChessClocks(w: min(reported.w, cap), b: min(reported.b, cap))
            }
        }
        let ply = next.record.ply - 1   // moves made before this one
        let mover = next.record.positions[ply].turn
        let seat = seatHolder(mover)
        guard seat == nil || seat == author else { return nil }
        if mover == .white { next.white = author } else { next.black = author }
        if extends, uci.count == record.ply + 1, clocksOn, let tc, var c = clock {
            let kept = ChessClockRule.accept(reportedMs: s.clock?[mover], previousMs: c[mover], tc: tc, ply: ply)
            // A move after the mover's own flag fell is not a move: the flag decides.
            if ChessClockRule.runs(ply: ply), kept.ms <= 0 { return nil }
            c[mover] = kept.ms
            next.clock = c
            if kept.clamped { next.clampedReports += 1 }
        }
        next.seq = s.seq
        next.lastMoveAt = s.at
        next.result = next.record.boardResult
        return next
    }

    private func resignStep(_ s: ChessSnapshot, author: String) -> ChessMatch? {
        let mine = PieceColor.allCases.filter { seatHolder($0) == author }
        guard !mine.isEmpty else { return nil }   // only a player resigns
        let loser = mine.count == 2 ? turn : mine[0]
        var next = self
        next.seq = s.seq
        next.result = ChessResult(winner: loser.opposite, reason: .resign)
        return next
    }

    private func flagStep(_ s: ChessSnapshot, author: String, dispute: ChessDispute?) -> ChessMatch? {
        guard clockRunning, let color = s.flag.flatMap(PieceColor.init(rawValue:)), color == turn,
              white == author || black == author else { return nil }
        // Someone else says our player's time ran out while our own clock still shows time.
        if let dispute, dispute.color == color, seatHolder(color) != author { return nil }
        var next = self
        next.seq = s.seq
        next.clock?[color] = 0
        let other = color.opposite
        next.result = position.hasMatingMaterial(other) ? ChessResult(winner: other, reason: .time) : ChessResult(winner: nil, reason: .time)
        return next
    }

    /// A v1 snapshot: just a board. The move that produced it is found by trying every legal move;
    /// if none does (that app allows moving into check), the history restarts from the board.
    private func legacyStep(_ s: ChessSnapshot, author: String) -> ChessMatch? {
        let turnNow = PieceColor(rawValue: s.turn) ?? .white
        let pos = record.current
        // The side to move's seat must be the author's, or open (then it becomes theirs).
        let mover = pos.turn
        guard seatHolder(mover) == nil || seatHolder(mover) == author else { return nil }
        var next = self
        next.seq = s.seq
        next.olderPeer = true
        if s.cells == pos.wireCells, turnNow == pos.turn { return next }
        if mover == .white { next.white = author } else { next.black = author }
        // The other seat as the older app knows it, if we have none.
        if mover == .white, next.black == nil { next.black = s.black } else if mover == .black, next.white == nil { next.white = s.white }
        if turnNow == pos.turn.opposite,
           let m = pos.legalMoves().first(where: { ($0.promotion == nil || $0.promotion == .queen) && pos.applying($0).wireCells == s.cells }) {
            next.record.play(m)
        } else {
            next.record = ChessGameRecord(start: ChessPosition(wireCells: s.cells, turn: turnNow))
            next.rebased = true
        }
        next.result = next.record.boardResult
        return next
    }

    // MARK: what this device sends

    /// A snapshot of `next` (all v1 fields filled, so an older app follows along).
    func snapshot(kind: ChessKind, by me: String, at: Int64, flag: PieceColor? = nil) -> ChessSnapshot {
        ChessSnapshot(seq: seq, cells: position.wireCells, turn: turn.rawValue, white: white, black: black, by: me,
                      v: ChessSnapshot.version, kind: kind.rawValue, gid: gid, start: record.startFEN, moves: record.uci,
                      tc: tc, clock: clocksOn ? clock : nil, at: at, result: result?.wire, flag: flag?.rawValue)
    }

    /// Play `m` as `me`, having thought `elapsedMs`. nil if it is not allowed (not your turn or
    /// seat, illegal, game over, or your clock ran out — then flag instead).
    func move(_ m: ChessMove, by me: String, elapsedMs: Int, at: Int64) -> (match: ChessMatch, send: ChessSnapshot)? {
        guard mayMove(turn, as: me), position.isLegal(m) else { return nil }
        var rec = record
        rec.play(m)
        var reported = clock
        if clocksOn, let tc, var c = clock {
            c[turn] = ChessClockRule.remainingAfterMove(previousMs: c[turn], elapsedMs: elapsedMs, tc: tc, ply: record.ply)
            reported = c
        }
        var draft = self
        draft.record = rec
        draft.seq = seq + 1
        draft.clock = reported
        var snap = draft.snapshot(kind: .move, by: me, at: at)
        guard let next = step(ChessEvent(snapshot: snap, author: me)) else { return nil }
        snap.white = next.white; snap.black = next.black
        snap.result = next.result?.wire
        snap.clock = next.clocksOn ? next.clock : nil
        return (next, snap)
    }

    /// Resign as `me`.
    func resign(by me: String, at: Int64) -> (match: ChessMatch, send: ChessSnapshot)? {
        var draft = self
        draft.seq = seq + 1
        let snap0 = draft.snapshot(kind: .resign, by: me, at: at)
        guard let next = step(ChessEvent(snapshot: snap0, author: me)) else { return nil }
        var snap = snap0
        snap.result = next.result?.wire
        return (next, snap)
    }

    /// Say that `color` ran out of time (our own flag, or a claim on the opponent's).
    func flag(_ color: PieceColor, by me: String, at: Int64) -> (match: ChessMatch, send: ChessSnapshot)? {
        var draft = self
        draft.seq = seq + 1
        let snap0 = draft.snapshot(kind: .flag, by: me, at: at, flag: color)
        guard let next = step(ChessEvent(snapshot: snap0, author: me)) else { return nil }
        var snap = snap0
        snap.result = next.result?.wire
        snap.clock = next.clock
        return (next, snap)
    }

    /// Start a new game after this one (seats open; the first to move takes White).
    /// `above`: the highest `seq` this device holds — snapshots refused after the end (an older
    /// app moving on) may be ahead of `seq`, and a new game must come after all of them.
    func newGame(tc: TimeControl?, gid: String, by me: String, at: Int64, above: Int? = nil) -> (match: ChessMatch, send: ChessSnapshot) {
        var fresh = ChessMatch()
        fresh.seq = max(seq, above ?? seq) + 1
        fresh.gid = gid
        fresh.tc = tc
        fresh.clock = tc.map(ChessClocks.init)
        let snap = fresh.snapshot(kind: .new, by: me, at: at)
        return (Self.started(by: snap) ?? fresh, snap)
    }
}

// MARK: - The wire text

enum ChessWireCodec {
    static func encode(_ s: ChessSnapshot) -> String? {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        guard let data = try? enc.encode(s) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func decode(_ json: String) -> ChessSnapshot? {
        guard let data = json.data(using: .utf8), let s = try? JSONDecoder().decode(ChessSnapshot.self, from: data),
              s.cells.count == 64 else { return nil }
        return s
    }
}
