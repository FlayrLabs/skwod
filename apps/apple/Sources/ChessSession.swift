import SwiftUI
import Observation

/// What the win banner says, decided once when the game ends live on this device.
struct ChessCelebration: Equatable, Identifiable {
    let id = UUID()
    let result: ChessResult
    /// The colour this device plays (nil = watching).
    let mine: PieceColor?
    let winnerName: String?

    var iWon: Bool { mine != nil && result.winner == mine }
    var title: String {
        if result.isDraw { return "Draw" }
        if iWon { return "You won!" }
        return "\(winnerName ?? result.winner!.name) won"
    }
    var subtitle: String {
        if result.isDraw { return "Draw " + result.reasonText }
        let how = result.reasonText
        if iWon { return "You won " + how }
        if mine != nil { return "You lost " + how }
        return "\(result.winner!.name) won " + how
    }
}

/// One chess game in one channel, kept while the app runs: the full board, the sidebar or
/// floating mini board and the win banner all read this one object, so minimizing, navigating
/// away and coming back never loses the game, and the sync keeps running while it is minimized.
@MainActor @Observable
final class ChessSession: Identifiable {
    nonisolated let id: String
    let channelId: String?
    /// The skwod the channel is in (nothing is fetched or sent while another one is current).
    let home: String?
    @ObservationIgnored private weak var app: AppState?

    /// The agreed game (`ChessMatch.resolve` over every snapshot held).
    private(set) var match = ChessMatch()
    /// Which position the board shows (live, or an earlier one while stepping back).
    var cursor = ChessHistoryCursor()
    var selected: Square?
    /// A pawn move waiting for its promotion piece.
    var promotion: (from: Square, to: Square)?
    /// The user turned the board around (relative to "my colour at the bottom").
    var flipped = false
    var presented = false
    var minimized = false
    /// Where the iPhone's floating mini board was dragged to.
    var floatingOffset: CGSize = .zero
    var sendFailed = false
    /// The win / loss / draw banner to show now (once per game end seen live).
    var celebration: ChessCelebration?
    /// Server usernames by id (a claim, labelled through the contact book like chat names).
    var memberNames: [String: String] = [:]

    @ObservationIgnored private var events: [ChessEvent] = []
    @ObservationIgnored private var pending: [ChessEvent] = []
    /// When this device first saw the current `seq` (monotonic + wall clock), for the clocks.
    @ObservationIgnored private var seen: (seq: Int, at: ContinuousClock.Instant, wall: Int64)?
    @ObservationIgnored private var loop: Task<Void, Never>?
    @ObservationIgnored private var flagSentForSeq: Int?
    @ObservationIgnored private var loaded = false

    init(channelId: String?, home: String?, app: AppState?) {
        self.channelId = channelId
        self.home = home
        self.app = app
        id = "\(home ?? "")|\(channelId ?? "local")"
    }

    /// Who "I" am in this game: the signed-in user, or a fixed local id for the offline board.
    var me: String { channelId == nil ? "local" : (app?.session?.userId ?? "") }
    var isLocal: Bool { channelId == nil }

    // MARK: lifecycle

    /// Start following the channel (idempotent). Runs until `stop()`, also while minimized.
    func start() {
        guard loop == nil else { return }
        guard let app, let channelId else {
            loop = Task { [weak self] in await self?.clockLoop() }
            return
        }
        let sync = GameSync(app: app, channelId: channelId)
        loop = Task { [weak self] in
            await withTaskGroup(of: Void.self) { group in
                group.addTask { @MainActor in await sync.updates { await self?.syncOnce() } }
                group.addTask { @MainActor in await self?.clockLoop() }
            }
        }
    }

    func stop() {
        loop?.cancel()
        loop = nil
    }

    func open() {
        presented = true
        minimized = false
        start()
    }

    func minimize() {
        minimized = true
        presented = false
        start()
    }

    /// The full view went away. A game this device is playing stays live as a mini board;
    /// anything else just stops following (the game itself is untouched and resumes on open).
    func closed() {
        presented = false
        if minimized { return }
        if !isLocal, !match.isOver, match.seat(of: me) != nil, match.record.ply > 0 {
            minimized = true
        } else {
            stop()
        }
    }

    /// Hide the mini board (the game goes on; the chess button brings it back).
    func dismissMini() {
        minimized = false
        if !presented { stop() }
    }

    // MARK: sync

    private var mayUseClient: Bool {
        guard let app else { return false }
        return app.chatModel?.spacesWorkspaceId == home
    }

    func syncOnce() async {
        guard let app, let channelId, mayUseClient else { return }
        let fetched = await GameSync(app: app, channelId: channelId).fetchChess()
        guard mayUseClient else { return }
        let have = Set(fetched)
        let before = pending.count
        pending.removeAll { have.contains($0) }
        // Nothing new (a chat message in the channel also wakes this): no refold.
        guard have != Set(events) || pending.count != before || !loaded else { return }
        events = fetched
        recompute()
    }

    private func recompute() {
        adopt(ChessMatch.resolve(events + pending, dispute: dispute))
    }

    /// While it is this device's player's turn and their own clock still shows time, a claim
    /// by the opponent that it ran out is not taken (`ChessDispute`).
    private var dispute: ChessDispute? {
        guard match.clockRunning, let mine = match.seat(of: me), mine == match.turn,
              match.white != match.black, shownClock(mine) > 0 else { return nil }
        return ChessDispute(color: mine)
    }

    private func adopt(_ next: ChessMatch) {
        let before = match
        let newGame = next.gid != before.gid || next.record.ply < before.record.ply || (before.isOver && !next.isOver)
        if seen?.seq != next.seq {
            seen = (next.seq, ContinuousClock.now, Self.wallNow)
        }
        if newGame {
            cursor.toLive(); selected = nil; promotion = nil
            if before.isOver || next.gid != before.gid { celebration = nil }
        }
        if next.record.ply != before.record.ply { selected = nil; promotion = nil }
        // The end, seen live (not a finished game found when opening the board).
        if loaded, !before.isOver, let result = next.result, next.gid == before.gid {
            let mine = next.seat(of: me)
            let solo = next.white != nil && next.white == next.black
            celebration = ChessCelebration(result: result, mine: solo ? nil : mine,
                                           winnerName: result.winner.flatMap { next.seatHolder($0) }.map(name(of:)))
        }
        match = next
        loaded = true
    }

    // MARK: clocks

    static var wallNow: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// How long the side to move has been thinking, as this device counts it.
    var thinkingMs: Int {
        guard let seen else { return 0 }
        let d = ContinuousClock.now - seen.at
        let ms = Int(d.components.seconds * 1000) + Int(d.components.attoseconds / 1_000_000_000_000_000)
        return ChessClockRule.elapsed(sinceSeenMs: ms, seenAtWallMs: seen.wall, movedAtWallMs: match.lastMoveAt)
    }

    /// The time to show on `color`'s clock now (nil = no clock in this game).
    func shownClock(_ color: PieceColor) -> Int {
        guard let c = match.clock else { return 0 }
        let running = match.clockRunning && match.turn == color
        return ChessClockRule.shown(remainingMs: c[color], running: running, elapsedMs: thinkingMs)
    }

    /// Four times a second while a clock runs: our own flag falls → say so; the opponent's clock
    /// is past zero by the grace period → claim the win.
    private func clockLoop() async {
        while !Task.isCancelled {
            try? await Task.sleep(for: .milliseconds(250))
            guard match.clockRunning else { continue }
            let toMove = match.turn
            guard flagSentForSeq != match.seq else { continue }
            let left = shownClock(toMove)
            let mine = isLocal ? toMove : match.seat(of: me)
            // (Solo: both seats are mine, and my own flag is the only one there is.)
            let isMyTurn = isLocal || (match.seatHolder(toMove) == me)
            let isOpponent = !isLocal && mine != nil && match.seatHolder(toMove) != me
            if (isMyTurn && left <= 0) || (isOpponent && left <= -ChessClockRule.claimGraceMs) {
                flagSentForSeq = match.seq
                guard let (_, snap) = match.flag(toMove, by: me, at: Self.wallNow) else { continue }
                commit(snap)
            }
        }
    }

    // MARK: playing

    var shownPly: Int { cursor.ply(total: match.record.ply) }
    var shownPosition: ChessPosition { match.record.positions[shownPly] }

    /// May this device touch the board now (live view, game on, a seat that is ours or open)?
    var canPlay: Bool {
        cursor.isLive && !match.isOver && (isLocal || match.mayMove(match.turn, as: me)) && !me.isEmpty
    }

    var legalTargets: [ChessMove] {
        guard let selected, canPlay else { return [] }
        return match.position.legalMoves(from: selected)
    }

    func tap(_ sq: Square) {
        guard canPlay else { selected = nil; return }
        let pos = match.position
        if let from = selected {
            let options = pos.legalMoves(from: from).filter { $0.to == sq }
            if options.count > 1 {
                promotion = (from, sq)
                return
            }
            if let m = options.first {
                play(m)
                return
            }
        }
        if let p = pos[sq], p.color == pos.turn, selected != sq {
            selected = sq
        } else {
            selected = nil
        }
    }

    func promote(to type: PieceType) {
        guard let (from, to) = promotion else { return }
        promotion = nil
        play(ChessMove(from: from, to: to, promotion: type))
    }

    func play(_ m: ChessMove) {
        selected = nil
        guard let (_, snap) = match.move(m, by: me, elapsedMs: thinkingMs, at: Self.wallNow) else {
            // Not taken: most likely our own time ran out between the tap and now.
            if match.clockRunning, match.seatHolder(match.turn) == me || isLocal, shownClock(match.turn) <= 0,
               let (_, flag) = match.flag(match.turn, by: me, at: Self.wallNow) {
                commit(flag)
            }
            return
        }
        commit(snap)
    }

    func resign() {
        guard let (_, snap) = match.resign(by: me, at: Self.wallNow) else { return }
        commit(snap)
    }

    /// Would "New game" end a game in progress as a resignation by me?
    var newGameResigns: Bool {
        !isLocal && !match.isOver && match.record.ply > 0 && match.seat(of: me) != nil
    }

    /// A spectator may not restart a game two others are playing.
    var mayStartNewGame: Bool {
        isLocal || match.isOver || match.record.ply == 0 || match.seat(of: me) != nil
            || match.white == nil || match.black == nil
    }

    func newGame(tc: TimeControl?) {
        if newGameResigns { resign() }
        let held = (events + pending).map(\.snapshot.seq).max()
        let (_, snap) = match.newGame(tc: tc, gid: UUID().uuidString.lowercased(), by: me, at: Self.wallNow, above: held)
        commit(snap)
    }

    /// Apply our own snapshot at once, and send it.
    private func commit(_ snap: ChessSnapshot) {
        pending.append(ChessEvent(snapshot: snap, author: me))
        recompute()
        guard let app, let channelId else { return }
        let sync = GameSync(app: app, channelId: channelId)
        let mine = ChessEvent(snapshot: snap, author: me)
        Task { [weak self] in
            let ok = await sync.send(snap)
            guard let self else { return }
            sendFailed = !ok
            // Not even queued: the other side will never see it, so neither does this board.
            if !ok { pending.removeAll { $0 == mine }; recompute() }
        }
    }

    // MARK: names

    func name(of userId: String) -> String {
        if userId == me { return "You" }
        if let app { return app.contacts.authorLabel(userId, claimedName: memberNames[userId]) }
        return memberNames[userId] ?? "Opponent"
    }

    /// "Alice", "You", or "White" for an open seat.
    func seatName(_ c: PieceColor) -> String {
        if isLocal { return c.name }
        return match.seatHolder(c).map(name(of:)) ?? c.name
    }

    /// The colour at the bottom of the board: mine (Black if I play Black), turned by `flipped`.
    var bottomColor: PieceColor {
        let mine = isLocal ? .white : (match.seat(of: me) ?? .white)
        let base: PieceColor = (match.white == me && match.black == me) ? .white : mine
        return flipped ? base.opposite : base
    }
}

/// Every chess session of this run of the app, by skwod and channel.
@MainActor @Observable
final class ChessHub {
    static let shared = ChessHub()
    private(set) var sessions: [String: ChessSession] = [:]
    /// The Play tab's local board (no channel, no sync).
    let local = ChessSession(channelId: nil, home: nil, app: nil)

    func session(channelId: String, app: AppState) -> ChessSession {
        let home = app.chatModel?.spacesWorkspaceId
        let key = "\(home ?? "")|\(channelId)"
        if let s = sessions[key] { return s }
        let s = ChessSession(channelId: channelId, home: home, app: app)
        sessions[key] = s
        return s
    }

    /// The existing session for a channel of the current skwod, if any.
    func existing(channelId: String, app: AppState) -> ChessSession? {
        sessions["\(app.chatModel?.spacesWorkspaceId ?? "")|\(channelId)"]
    }

    /// Minimized games of the current skwod (the sidebar's mini boards).
    func minimized(home: String?) -> [ChessSession] {
        sessions.values.filter { $0.minimized && $0.home == home }.sorted { $0.id < $1.id }
    }

    /// A game end to celebrate that no open full board is showing.
    func pendingCelebration(home: String?) -> ChessSession? {
        sessions.values.first { $0.celebration != nil && !$0.presented && $0.home == home }
    }
}
