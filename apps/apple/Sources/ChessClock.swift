import Foundation

// Chess clocks, Foundation only (SkwodLogicTests compiles this file as it is).
//
// Nobody's device clock is the referee. The rule (docs/GAMES.md, "Clocks"):
// - the clocks start once each side has made its first move (the first two plies are free);
// - the mover measures its own thinking time on its own monotonic clock and reports what it
//   has left, increment included, in the move;
// - the receiver keeps the mover's report only within bounds: it can never be more than what
//   the mover had before plus the increment, and the mover never sets the other side's clock;
// - a side whose clock reaches zero loses on time (a draw if the other side cannot mate). Its
//   own app says so; the opponent's app claims it after a grace period, and a move that arrives
//   for the same turn outranks the claim.
//
// Limits, stated plainly: a modified app can under-report its own thinking time (anything down
// to "no time used", so up to its whole previous remaining time plus the increment per move).
// That is accepted for a casual game between friends; it cannot add time beyond that, touch the
// opponent's clock, or end the opponent's game early while the opponent's own app still shows
// time left.

/// A time control: minutes per side plus an increment per move. The wire's `tc`.
struct TimeControl: Codable, Hashable {
    /// Seconds per side at the start.
    var base: Int
    /// Seconds added after each of a side's moves.
    var inc: Int

    var baseMs: Int { base * 1000 }
    var incMs: Int { inc * 1000 }

    /// "3 | 2", "10 min".
    var label: String { inc == 0 ? "\(base / 60) min" : "\(base / 60) | \(inc)" }

    /// What the new-game picker offers: minutes, and increments in seconds.
    static let minuteChoices = [1, 3, 5, 10, 30]
    static let incrementChoices = [0, 1, 2, 3, 5, 10]
    /// Quick picks (popular pairings).
    static let quick: [TimeControl] = [
        TimeControl(base: 60, inc: 0), TimeControl(base: 180, inc: 0), TimeControl(base: 180, inc: 2),
        TimeControl(base: 300, inc: 0), TimeControl(base: 600, inc: 0), TimeControl(base: 600, inc: 5),
        TimeControl(base: 1800, inc: 0),
    ]

    /// A time control a received message may carry: 1–30 minutes (rounded to whole minutes is
    /// not required), 0–60 s increment. Anything else is not a game this app plays with a clock.
    var isSane: Bool { (60...3600).contains(base) && (0...60).contains(inc) }
}

/// Both remaining times in milliseconds. The wire's `clock` ({"w": ms, "b": ms}).
struct ChessClocks: Codable, Hashable {
    var w: Int
    var b: Int

    init(w: Int, b: Int) { self.w = w; self.b = b }
    init(_ tc: TimeControl) { self.init(w: tc.baseMs, b: tc.baseMs) }

    subscript(_ c: PieceColor) -> Int {
        get { c == .white ? w : b }
        set { if c == .white { w = newValue } else { b = newValue } }
    }
}

enum ChessClockRule {
    /// The first move of each side is free: no clock runs before ply 2.
    static let freePlies = 2
    /// How far past zero the opponent's clock must be (as this device counts it) before this
    /// device claims a win on time — room for the move to be on its way.
    static let claimGraceMs = 3_000
    /// How long a move may plausibly take to arrive. Waiting longer than this (an app that was
    /// closed when the move came) is charged to the side to move, by wall clock.
    static let deliveryToleranceMs = 3_000

    /// Does the clock run for the move made after `ply` moves?
    static func runs(ply: Int) -> Bool { ply >= freePlies }

    /// What the mover reports after thinking `elapsedMs` with `previousMs` on its clock.
    static func remainingAfterMove(previousMs: Int, elapsedMs: Int, tc: TimeControl, ply: Int) -> Int {
        guard runs(ply: ply) else { return previousMs }
        return previousMs - max(0, elapsedMs) + tc.incMs
    }

    /// What a receiver keeps of a reported remaining time.
    /// - before the clocks start, the report is ignored (the clock is unchanged);
    /// - a report above `previous + increment` is cut down to it (`clamped`);
    /// - a missing report (an older app) counts as no time used.
    static func accept(reportedMs: Int?, previousMs: Int, tc: TimeControl, ply: Int) -> (ms: Int, clamped: Bool) {
        guard runs(ply: ply) else { return (previousMs, false) }
        let ceiling = previousMs + tc.incMs
        guard let reportedMs else { return (ceiling, false) }
        return reportedMs > ceiling ? (ceiling, true) : (reportedMs, false)
    }

    /// How long the side to move has been thinking, as this device counts it: the time since it
    /// saw the move on its own monotonic clock, plus — when the move reached it late — the delay
    /// beyond `deliveryToleranceMs` between the move's own timestamp and this device's wall clock
    /// when it saw it. (Device clocks only matter for that catch-up, and only beyond the
    /// tolerance.)
    static func elapsed(sinceSeenMs: Int, seenAtWallMs: Int64?, movedAtWallMs: Int64?) -> Int {
        var late = 0
        if let seen = seenAtWallMs, let moved = movedAtWallMs {
            late = max(0, Int(clamping: seen - moved) - deliveryToleranceMs)
        }
        return max(0, sinceSeenMs) + late
    }

    /// The time to show for a side: its remaining time, minus its thinking time while it is the
    /// one to move and the clock runs.
    static func shown(remainingMs: Int, running: Bool, elapsedMs: Int) -> Int {
        running ? remainingMs - max(0, elapsedMs) : remainingMs
    }

    /// "4:59", "1:02:03", and tenths under ten seconds ("0:07.3"). Never negative.
    static func format(_ ms: Int) -> String {
        let ms = max(0, ms)
        if ms < 10_000 {
            return String(format: "0:%02d.%d", ms / 1000, (ms % 1000) / 100)
        }
        let total = ms / 1000
        let h = total / 3600, m = (total % 3600) / 60, s = total % 60
        return h > 0 ? String(format: "%d:%02d:%02d", h, m, s) : String(format: "%d:%02d", m, s)
    }
}
