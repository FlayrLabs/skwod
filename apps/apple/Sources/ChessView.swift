import SwiftUI

// In-channel chess: the board, the players with their clocks and captured pieces, the move list
// with step-through history, the new-game time controls, and the end-of-game banner.
//
// The game itself (rules, clocks, wire, agreement) is in ChessRules / ChessClock / ChessWire;
// one `ChessSession` per channel holds it while the app runs (ChessSession.swift), so the full
// board, the mini board and the banner all show the same live game. Without a channel (the Play
// tab) it is a local board for two people on one device.

// MARK: - Board colours (the Skwod logo's cyan-to-blue)

/// A matte checkerboard in the logo's colours: both square tones run from the logo's cyan in the
/// top-left corner to its blue in the bottom-right (fixed on screen, whichever side is at the
/// bottom). Muted, flat fills: no gloss, no shine.
enum ChessPalette {
    private typealias RGB = (r: Double, g: Double, b: Double)
    private static let lightCyan: RGB = (0.792, 0.945, 0.976)
    private static let lightBlue: RGB = (0.776, 0.843, 0.965)
    private static let darkCyan: RGB = (0.137, 0.643, 0.792)
    private static let darkBlue: RGB = (0.231, 0.384, 0.824)

    /// The fill for a square at screen column `col` and row `row` (0...7 each).
    static func square(light: Bool, col: Int, row: Int) -> Color {
        let t = Double(col + row) / 14
        let (a, b) = light ? (lightCyan, lightBlue) : (darkCyan, darkBlue)
        return Color(red: a.r + (b.r - a.r) * t, green: a.g + (b.g - a.g) * t, blue: a.b + (b.b - a.b) * t)
    }

    /// The middle of each tone, for places that show one swatch (the promotion picker).
    static let light = square(light: true, col: 3, row: 4)
    static let dark = square(light: false, col: 3, row: 4)
    static let lastMove = Color(red: 0.97, green: 0.86, blue: 0.33).opacity(0.5)
    static let selected = Color(red: 0.98, green: 0.80, blue: 0.25).opacity(0.62)
    static let hint = Color.black.opacity(0.2)
}

// MARK: - The board

/// The board for a session: squares, coordinates, highlights, legal-move dots and the pieces,
/// which slide from square to square. Read-only while an earlier position is shown.
struct ChessBoardView: View {
    @Bindable var session: ChessSession
    var showsCoordinates = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private struct Placed: Identifiable {
        let id: Int
        let piece: Piece
        let square: Square
    }

    var body: some View {
        GeometryReader { geo in
            let side = min(geo.size.width, geo.size.height)
            let cell = side / 8
            let ply = session.shownPly
            let pos = session.shownPosition
            let last = session.match.record.lastMove(atPly: ply)
            let targets = session.legalTargets
            let checked = pos.isCheck ? pos.kingSquare(pos.turn) : nil
            ZStack(alignment: .topLeading) {
                // Squares, highlights and taps.
                ForEach(Square.all, id: \.self) { sq in
                    square(sq, cell: cell, last: last, targets: targets, checked: checked, pos: pos)
                        .frame(width: cell, height: cell)
                        .position(center(sq, cell: cell))
                }
                // Pieces (not hit-testable: the squares take the taps).
                ForEach(placed(ply: ply, pos: pos)) { p in
                    Image(p.piece.assetName)
                        .resizable()
                        .interpolation(.high)
                        .aspectRatio(contentMode: .fit)
                        .frame(width: cell * 0.94, height: cell * 0.94)
                        .position(center(p.square, cell: cell))
                        .accessibilityHidden(true)
                }
                .allowsHitTesting(false)
                .animation(reduceMotion ? nil : .easeInOut(duration: 0.2), value: ply)
            }
            .frame(width: side, height: side)
            .clipShape(RoundedRectangle(cornerRadius: max(4, cell * 0.12), style: .continuous))
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .overlay {
                if let promo = session.promotion, session.cursor.isLive {
                    promotionPicker(promo.to, cell: cell, side: side)
                }
            }
        }
        .aspectRatio(1, contentMode: .fit)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Chess board")
    }

    private func placed(ply: Int, pos: ChessPosition) -> [Placed] {
        let ids = session.match.record.pieceIDs(atPly: ply)
        return Square.all.compactMap { sq in
            guard let piece = pos[sq] else { return nil }
            return Placed(id: ids[sq.index] ?? (1000 + sq.index), piece: piece, square: sq)
        }
    }

    /// Where a square is drawn, with the bottom colour at the bottom.
    private func center(_ sq: Square, cell: CGFloat) -> CGPoint {
        let white = session.bottomColor == .white
        let col = white ? sq.c : 7 - sq.c
        let row = white ? sq.r : 7 - sq.r
        return CGPoint(x: (CGFloat(col) + 0.5) * cell, y: (CGFloat(row) + 0.5) * cell)
    }

    @ViewBuilder
    private func square(_ sq: Square, cell: CGFloat, last: ChessMove?, targets: [ChessMove], checked: Square?, pos: ChessPosition) -> some View {
        let white = session.bottomColor == .white
        let isTarget = targets.contains { $0.to == sq }
        let screenCol = white ? sq.c : 7 - sq.c
        let screenRow = white ? sq.r : 7 - sq.r
        ZStack {
            Rectangle().fill(ChessPalette.square(light: sq.isLight, col: screenCol, row: screenRow))
            if last?.from == sq || last?.to == sq { Rectangle().fill(ChessPalette.lastMove) }
            if session.selected == sq { Rectangle().fill(ChessPalette.selected) }
            if checked == sq {
                RadialGradient(colors: [Color.red.opacity(0.9), Color.red.opacity(0.45), .clear],
                               center: .center, startRadius: 0, endRadius: cell * 0.62)
            }
            if isTarget {
                if pos[sq] != nil {
                    Circle().strokeBorder(ChessPalette.hint, lineWidth: max(2, cell * 0.09)).padding(cell * 0.02)
                } else {
                    Circle().fill(ChessPalette.hint).frame(width: cell * 0.3, height: cell * 0.3)
                }
            }
            if showsCoordinates {
                let ink = ChessPalette.square(light: !sq.isLight, col: screenCol, row: screenRow)
                let bottomRow = white ? sq.r == 7 : sq.r == 0
                let leftCol = white ? sq.c == 0 : sq.c == 7
                if leftCol {
                    Text("\(sq.rank)").font(.system(size: max(8, cell * 0.2), weight: .semibold))
                        .foregroundStyle(ink).padding(cell * 0.05)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                }
                if bottomRow {
                    Text(String(sq.file)).font(.system(size: max(8, cell * 0.2), weight: .semibold))
                        .foregroundStyle(ink).padding(cell * 0.05)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomTrailing)
                }
            }
        }
        .contentShape(Rectangle())
        .onTapGesture { session.tap(sq) }
        .accessibilityElement()
        .accessibilityLabel(squareLabel(sq, pos: pos))
        .accessibilityAddTraits(.isButton)
    }

    private func squareLabel(_ sq: Square, pos: ChessPosition) -> String {
        guard let p = pos[sq] else { return sq.name }
        return "\(sq.name), \(p.color.name) \(p.type.rawValue)"
    }

    /// The four pieces a pawn may become, over the board.
    private func promotionPicker(_ to: Square, cell: CGFloat, side: CGFloat) -> some View {
        let color = session.match.turn
        return ZStack {
            Color.black.opacity(0.35).onTapGesture { session.promotion = nil }
            HStack(spacing: 6) {
                ForEach(PieceType.promotions, id: \.self) { t in
                    Button { session.promote(to: t) } label: {
                        Image(Piece(color: color, type: t).assetName).resizable().aspectRatio(contentMode: .fit)
                            .frame(width: cell * 0.95, height: cell * 0.95)
                            .padding(4)
                            .background(ChessPalette.light, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Promote to \(t.rawValue)")
                }
            }
            .padding(8)
            .glassEffect(.regular, in: .rect(cornerRadius: 14, style: .continuous))
        }
        .frame(width: side, height: side)
    }
}

// MARK: - A player's row

/// Name, the pieces they took (+N when ahead), and their clock.
struct ChessPlayerBar: View {
    let session: ChessSession
    let color: PieceColor
    var compact = false

    var body: some View {
        let caps = session.match.record.captures(atPly: session.shownPly)
        let took = color == .white ? caps.byWhite : caps.byBlack
        let lead = color == .white ? caps.balance : -caps.balance
        let toMove = session.match.turn == color && !session.match.isOver
        HStack(spacing: 8) {
            Circle().fill(color == .white ? Color.white : Color.black)
                .overlay(Circle().strokeBorder(.white.opacity(0.5), lineWidth: 1))
                .frame(width: compact ? 8 : 10, height: compact ? 8 : 10)
            Text(session.seatName(color))
                .font(compact ? .skCaption : .skHeadline)
                .foregroundStyle(.white.opacity(toMove ? 1 : 0.7))
                .lineLimit(1)
            if !compact || !took.isEmpty {
                HStack(spacing: -4) {
                    ForEach(Array(took.enumerated()), id: \.offset) { _, t in
                        Image(Piece(color: color.opposite, type: t).assetName).resizable().aspectRatio(contentMode: .fit)
                            .frame(width: compact ? 11 : 16, height: compact ? 11 : 16)
                    }
                }
                .accessibilityLabel(took.isEmpty ? "" : "Took \(took.map(\.rawValue).joined(separator: ", "))")
                if lead > 0 {
                    Text("+\(lead)").font(.skCaption).foregroundStyle(.white.opacity(0.6))
                }
            }
            Spacer(minLength: 4)
            if session.match.clocksOn {
                ChessClockLabel(session: session, color: color, compact: compact)
            }
        }
    }
}

struct ChessClockLabel: View {
    let session: ChessSession
    let color: PieceColor
    var compact = false

    var body: some View {
        let running = session.match.clockRunning && session.match.turn == color
        Group {
            if running {
                TimelineView(.periodic(from: .now, by: 0.1)) { _ in label(running: true) }
            } else {
                label(running: false)
            }
        }
    }

    private func label(running: Bool) -> some View {
        let ms = session.shownClock(color)
        let low = ms < 20_000
        return Text(ChessClockRule.format(ms))
            .font(.system(size: compact ? 12 : 17, weight: .semibold, design: .monospaced))
            .foregroundStyle(running ? (low ? Color.white : Color.black) : .white.opacity(0.75))
            .padding(.horizontal, compact ? 6 : 10).padding(.vertical, compact ? 2 : 5)
            .background(running ? (low ? Color.red.opacity(0.85) : Color.white) : Color.white.opacity(0.1),
                        in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .accessibilityLabel("\(color.name) clock \(ChessClockRule.format(ms))")
    }
}

// MARK: - The moves

/// Numbered SAN rows; tap a move to see that position.
struct ChessMoveList: View {
    let session: ChessSession
    var maxHeight: CGFloat? = nil

    var body: some View {
        let rec = session.match.record
        let shown = session.shownPly
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    if rec.sans.isEmpty {
                        Text("No moves yet").font(.skCaption).foregroundStyle(.white.opacity(0.4)).padding(8)
                    }
                    ForEach(Array(rec.numberedRows.enumerated()), id: \.offset) { _, row in
                        HStack(spacing: 4) {
                            Text("\(row.number).").font(.system(size: 13, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.4)).frame(width: 34, alignment: .trailing)
                            cell(row.white ?? (ply: -1, san: "…"), shown: shown)
                            cell(row.black ?? (ply: -1, san: ""), shown: shown)
                        }
                        .id(row.number)
                    }
                }
                .padding(.vertical, 4)
            }
            .frame(maxHeight: maxHeight)
            .onChange(of: shown) { _, ply in
                if let row = rec.numberedRows.first(where: { $0.white?.ply == ply || $0.black?.ply == ply }) {
                    withAnimation(.snappy) { proxy.scrollTo(row.number, anchor: .center) }
                }
            }
        }
    }

    @ViewBuilder
    private func cell(_ m: (ply: Int, san: String), shown: Int) -> some View {
        let on = m.ply == shown && m.ply > 0
        Text(m.san)
            .font(.system(size: 13, weight: on ? .bold : .regular, design: .monospaced))
            .foregroundStyle(.white.opacity(on ? 1 : 0.8))
            .padding(.horizontal, 6).padding(.vertical, 3)
            .frame(width: 78, alignment: .leading)
            .background(on ? Color.skAccent.opacity(0.35) : .clear, in: RoundedRectangle(cornerRadius: 5))
            .contentShape(Rectangle())
            .onTapGesture { if m.ply > 0 { session.cursor.select(m.ply, total: session.match.record.ply) } }
            .accessibilityAddTraits(m.ply > 0 ? .isButton : [])
    }
}

/// Start / back / forward / end, and "Back to live" while looking back.
struct ChessHistoryControls: View {
    @Bindable var session: ChessSession

    var body: some View {
        let total = session.match.record.ply
        let ply = session.shownPly
        HStack(spacing: 6) {
            step("backward.end.fill", "First move", disabled: ply == 0) { session.cursor.toStart(total: total) }
            step("chevron.backward", "Previous move", disabled: ply == 0) { session.cursor.back(total: total) }
            step("chevron.forward", "Next move", disabled: session.cursor.isLive) { session.cursor.forward(total: total) }
            step("forward.end.fill", "Latest move", disabled: session.cursor.isLive) { session.cursor.toLive() }
        }
    }

    private func step(_ icon: String, _ label: String, disabled: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: { withAnimation(.snappy(duration: 0.15)) { action() } }) {
            Image(systemName: icon).font(.system(size: 14, weight: .semibold)).frame(width: 34, height: 28)
        }
        .buttonStyle(.glass)
        .disabled(disabled)
        .help(label)
        .accessibilityLabel(label)
    }
}

// MARK: - New game

struct ChessNewGameSheet: View {
    let resigns: Bool
    let start: (TimeControl?) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var minutes: Int? = 5
    @State private var increment = 0

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Text("Time control").font(.skHeadline).foregroundStyle(.white)
                    chips([nil] + TimeControl.minuteChoices.map(Optional.some), selection: $minutes) { $0.map { "\($0) min" } ?? "None" }
                    if minutes != nil {
                        Text("Increment per move").font(.skHeadline).foregroundStyle(.white)
                        chips(TimeControl.incrementChoices, selection: $increment) { $0 == 0 ? "None" : "+\($0) s" }
                    }
                    Text(summary).font(.skCaption).foregroundStyle(.white.opacity(0.6))
                    if resigns {
                        Label("This resigns the game in progress.", systemImage: "flag.fill")
                            .font(.skCaption).foregroundStyle(.orange)
                    }
                    Button {
                        start(minutes.map { TimeControl(base: $0 * 60, inc: increment) })
                        dismiss()
                    } label: {
                        Text("Start game").font(.skHeadline).frame(maxWidth: .infinity).padding(.vertical, 6)
                    }
                    .buttonStyle(.glassProminent)
                }
                .padding(20)
            }
            .navigationTitle("New game")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
        .presentationBackground(.ultraThinMaterial)
        #if os(macOS)
        .frame(minWidth: 380, minHeight: 360)
        #endif
    }

    private var summary: String {
        guard let minutes else { return "No clock. Take as long as you like." }
        let tc = TimeControl(base: minutes * 60, inc: increment)
        return "\(tc.label): \(minutes) minute\(minutes == 1 ? "" : "s") each" + (increment > 0 ? ", plus \(increment) s after every move." : ".")
            + " Clocks start after each side's first move."
    }

    private func chips<T: Hashable>(_ values: [T], selection: Binding<T>, label: @escaping (T) -> String) -> some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 72), spacing: 8)], spacing: 8) {
            ForEach(values, id: \.self) { v in
                let on = selection.wrappedValue == v
                Button { selection.wrappedValue = v } label: {
                    Text(label(v)).font(.skSubhead).frame(maxWidth: .infinity).padding(.vertical, 8)
                        .foregroundStyle(on ? .black : .white)
                        .background(on ? Color.skAccent : Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
    }
}

// MARK: - The full view

struct ChessView: View {
    /// The channel this game plays in — nil for the local board (Play tab, previews).
    var channelId: String? = nil
    /// Server usernames by id, for the players' names (from the channel that opened the game).
    var memberNames: [String: String] = [:]
    /// Open an existing session (the sidebar's mini board expanding).
    var existing: ChessSession? = nil
    /// Opened from the iPhone's board above the chat: closing this view goes back to that board
    /// (the game stays open), unless it was minimized here.
    var keepsOpen = false

    @EnvironmentObject private var app: AppState
    @State private var session: ChessSession?

    var body: some View {
        ZStack {
            SkwodBackground()
            if let session {
                ChessScreen(session: session)
            }
        }
        .navigationTitle("Chess")
        #if os(macOS)
        .frame(minWidth: 720, minHeight: 640)
        #endif
        .onAppear {
            let s = existing ?? (channelId.map { ChessHub.shared.session(channelId: $0, app: app) } ?? ChessHub.shared.local)
            if !memberNames.isEmpty { s.memberNames.merge(memberNames) { _, new in new } }
            s.open()
            session = s
        }
        .onDisappear { if !keepsOpen { session?.closed() } }
    }
}

/// The full game screen for a session.
private struct ChessScreen: View {
    @Bindable var session: ChessSession
    @State private var showNewGame = false
    @State private var confirmResign = false
    @FocusState private var focused: Bool
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        GeometryReader { geo in
            let wide = geo.size.width > 700
            Group {
                if wide {
                    HStack(alignment: .top, spacing: 20) {
                        boardColumn.frame(maxWidth: min(geo.size.height - 120, geo.size.width - 300))
                        sidePanel.frame(width: 260)
                    }
                    .padding(20)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        VStack(spacing: 12) {
                            boardColumn
                            ChessHistoryControls(session: session)
                            ChessNotices(session: session)
                            ChessMoveList(session: session, maxHeight: 132)
                                .padding(6)
                                .glassEffect(.regular, in: .rect(cornerRadius: 14, style: .continuous))
                            actions
                        }
                        .padding(14)
                        .frame(maxWidth: 560)
                        .frame(maxWidth: .infinity)
                    }
                }
            }
        }
        .overlay {
            if let c = session.celebration, session.presented {
                ChessCelebrationOverlay(celebration: c) { session.celebration = nil }
            }
        }
        .focusable()
        .focused($focused)
        .focusEffectDisabled()
        .onAppear { focused = true }
        .onKeyPress(.leftArrow) { session.cursor.back(total: session.match.record.ply); return .handled }
        .onKeyPress(.rightArrow) { session.cursor.forward(total: session.match.record.ply); return .handled }
        .onKeyPress(.upArrow) { session.cursor.toStart(total: session.match.record.ply); return .handled }
        .onKeyPress(.downArrow) { session.cursor.toLive(); return .handled }
        .sheet(isPresented: $showNewGame) {
            ChessNewGameSheet(resigns: session.newGameResigns) { session.newGame(tc: $0) }
        }
        .confirmationDialog("Resign this game?", isPresented: $confirmResign, titleVisibility: .visible) {
            Button("Resign", role: .destructive) { session.resign() }
            Button("Keep playing", role: .cancel) {}
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button { withAnimation(.snappy) { session.flipped.toggle() } } label: {
                    Image(systemName: "arrow.up.arrow.down")
                }
                .help("Flip board").accessibilityLabel("Flip board")
                if !session.isLocal {
                    Button { session.minimize(); dismiss() } label: {
                        Image(systemName: "pip.enter")
                    }
                    .help(minimizeHelp).accessibilityLabel(minimizeHelp)
                }
            }
        }
    }

    private var minimizeHelp: String {
        #if os(macOS)
        "Minimize to the sidebar"
        #else
        "Minimize to a mini board"
        #endif
    }

    private var top: PieceColor { session.bottomColor.opposite }

    private var boardColumn: some View {
        VStack(spacing: 10) {
            ChessPlayerBar(session: session, color: top)
            ChessBoardView(session: session)
                .simultaneousGesture(
                    DragGesture(minimumDistance: 40).onEnded { v in
                        // Swipe right = back, swipe left = forward (iPhone).
                        guard abs(v.translation.width) > abs(v.translation.height) * 2 else { return }
                        let total = session.match.record.ply
                        withAnimation(.snappy(duration: 0.15)) {
                            if v.translation.width > 0 { session.cursor.back(total: total) } else { session.cursor.forward(total: total) }
                        }
                    }
                )
                .overlay(alignment: .bottom) { ChessLiveBanner(session: session) }
            ChessPlayerBar(session: session, color: session.bottomColor)
            ChessStatusLine(session: session)
        }
    }

    private var sidePanel: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Moves").font(.skHeadline).foregroundStyle(.white)
                Spacer()
                if let tc = session.match.tc, session.match.clocksOn {
                    Label(tc.label, systemImage: "clock").font(.skCaption).foregroundStyle(.white.opacity(0.6))
                }
            }
            ChessMoveList(session: session)
                .frame(maxHeight: .infinity)
                .padding(6)
                .glassEffect(.regular, in: .rect(cornerRadius: 14, style: .continuous))
            ChessHistoryControls(session: session)
            ChessNotices(session: session)
            actions
        }
    }

    private var actions: some View {
        HStack(spacing: 10) {
            if !session.isLocal, !session.match.isOver, session.match.seat(of: session.me) != nil {
                Button { confirmResign = true } label: { Label("Resign", systemImage: "flag") }
                    .buttonStyle(.glass)
            }
            Button { showNewGame = true } label: { Label("New game", systemImage: "plus") }
                .buttonStyle(.glass)
                .disabled(!session.mayStartNewGame)
            Spacer()
        }
    }
}

// MARK: - Shared pieces of the full view and the iPhone's board above the chat

/// While looking back: the board is read-only, and this brings it back.
struct ChessLiveBanner: View {
    let session: ChessSession

    var body: some View {
        if !session.cursor.isLive {
            Button { withAnimation(.snappy) { session.cursor.toLive() } } label: {
                Label("Viewing move \(session.shownPly) — back to live", systemImage: "dot.radiowaves.left.and.right")
                    .font(.skCaption.weight(.semibold))
                    .padding(.horizontal, 12).padding(.vertical, 7)
            }
            .buttonStyle(.glassProminent)
            .padding(10)
            .transition(.move(edge: .bottom).combined(with: .opacity))
        }
    }
}

/// Whose move it is, or how the game ended.
struct ChessStatusLine: View {
    let session: ChessSession

    var body: some View {
        let m = session.match
        Group {
            if let r = m.result {
                Text(resultLine(r)).foregroundStyle(.skAccent)
            } else if session.isLocal {
                Text("\(m.turn.name) to move" + (m.position.isCheck ? " — check" : ""))
                    .foregroundStyle(.white.opacity(0.7))
            } else if let mine = m.prospectiveSeat(of: session.me) {
                if m.turn == mine && m.mayMove(mine, as: session.me) {
                    Text("Your move" + (m.position.isCheck ? " — you're in check" : "") + (m.seat(of: session.me) == nil ? " (you'll play \(mine.name))" : ""))
                        .foregroundStyle(.skAccent)
                } else {
                    Text("Waiting for \(session.seatName(m.turn))" + (m.position.isCheck ? " — check" : ""))
                        .foregroundStyle(.white.opacity(0.6))
                }
            } else {
                Text("Watching — \(m.turn.name) to move").foregroundStyle(.white.opacity(0.5))
            }
        }
        .font(.skCaption)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func resultLine(_ r: ChessResult) -> String {
        guard let w = r.winner else { return "Draw " + r.reasonText }
        if !session.isLocal, session.match.seatHolder(w) == session.me, session.match.white != session.match.black {
            return "You won " + r.reasonText
        }
        return "\(session.seatName(w)) won " + r.reasonText
    }
}

/// An older app on the other side, a board taken over, a move that couldn't be sent.
struct ChessNotices: View {
    let session: ChessSession

    var body: some View {
        let m = session.match
        VStack(alignment: .leading, spacing: 6) {
            if m.olderPeer, m.tc != nil {
                notice("clock.badge.exclamationmark", "The other player's app is older and can't keep a clock, so this game has none.")
            } else if m.olderPeer {
                notice("info.circle", "The other player's app is older: it has no clock, and its pawns always promote to a queen.")
            }
            if m.rebased {
                notice("arrow.uturn.backward", "The board was taken over from an older app's move; the list starts there.")
            }
            if session.sendFailed {
                notice("exclamationmark.triangle", "Your last move couldn't be sent. Check the connection.")
            }
        }
    }

    private func notice(_ icon: String, _ text: String) -> some View {
        Label(text, systemImage: icon).font(.skCaption).foregroundStyle(.white.opacity(0.65))
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - iPhone: the board above the chat

/// iPhone: the open game at the top of the conversation, the chat (its newest messages and the
/// composer) under it. Compact player rows with their clocks, the board as big as the room allows
/// (`ChessSplitLayout`: the chat keeps about two messages; the keyboard shrinks the board, then
/// the panel scrolls), and one row of controls: step through the moves, the full view with the
/// move list, flip, minimize to the mini board, close.
struct ChessSplitPanel: View {
    @Bindable var session: ChessSession
    /// The height this panel and the message list share.
    let shared: CGFloat
    /// Open the full view (move list, new game, resign).
    let onExpand: () -> Void

    @ScaledMetric(relativeTo: .body) private var minChat: CGFloat = ChessSplitLayout.minChatBase
    @State private var width: CGFloat = 0
    @State private var topRow: CGFloat = 0
    @State private var bottomRows: CGFloat = 0

    private static let spacing: CGFloat = 6
    private static let vPad: CGFloat = 8

    var body: some View {
        let chrome = topRow + bottomRows + 2 * Self.spacing + 2 * Self.vPad
        let plan = ChessSplitLayout.plan(width: width, shared: shared, chrome: chrome, minChat: minChat)
        ScrollView(.vertical) {
            VStack(spacing: Self.spacing) {
                ChessPlayerBar(session: session, color: session.bottomColor.opposite, compact: true)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { topRow = $0 }
                ChessBoardView(session: session, showsCoordinates: plan.side >= 200)
                    .frame(width: plan.side, height: plan.side)
                    .simultaneousGesture(
                        DragGesture(minimumDistance: 40).onEnded { v in
                            // Swipe right = back, swipe left = forward (as in the full view).
                            guard abs(v.translation.width) > abs(v.translation.height) * 2 else { return }
                            let total = session.match.record.ply
                            withAnimation(.snappy(duration: 0.15)) {
                                if v.translation.width > 0 { session.cursor.back(total: total) } else { session.cursor.forward(total: total) }
                            }
                        }
                    )
                    .overlay(alignment: .bottom) { ChessLiveBanner(session: session) }
                VStack(spacing: Self.spacing) {
                    ChessPlayerBar(session: session, color: session.bottomColor, compact: true)
                    controls
                    ChessNotices(session: session)
                }
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { bottomRows = $0 }
            }
            .padding(.horizontal, ChessSplitLayout.margin)
            .padding(.vertical, Self.vPad)
        }
        .scrollDisabled(!plan.scrolls)
        .scrollBounceBehavior(.basedOnSize)
        .scrollIndicators(plan.scrolls ? .automatic : .hidden)
        .frame(height: plan.panelHeight)
        .frame(maxWidth: .infinity)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
        .overlay(alignment: .bottom) { Divider().overlay(.white.opacity(0.08)) }
        .onAppear { session.start() }
    }

    private var controls: some View {
        let total = session.match.record.ply
        let ply = session.shownPly
        return HStack(spacing: 6) {
            ChessStatusLine(session: session).lineLimit(1).minimumScaleFactor(0.8)
            step("chevron.backward", "Previous move", disabled: ply == 0) { session.cursor.back(total: total) }
            step("chevron.forward", "Next move", disabled: session.cursor.isLive) { session.cursor.forward(total: total) }
            icon("list.number", "Moves and full board", action: onExpand)
            icon("arrow.up.arrow.down", "Flip board") { withAnimation(.snappy) { session.flipped.toggle() } }
            icon("pip.enter", "Minimize to a mini board") { withAnimation(.snappy) { session.minimize() } }
            icon("xmark", "Close the board") { withAnimation(.snappy) { session.closed() } }
        }
    }

    private func step(_ name: String, _ label: String, disabled: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: { withAnimation(.snappy(duration: 0.15)) { action() } }) {
            Image(systemName: name).font(.system(size: 13, weight: .semibold)).frame(width: 30, height: 26)
        }
        .buttonStyle(.glass)
        .disabled(disabled)
        .accessibilityLabel(label)
    }

    private func icon(_ name: String, _ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: name).font(.system(size: 14, weight: .semibold))
                .foregroundStyle(.white.opacity(0.8))
                .frame(width: 30, height: 30)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }
}

/// iPhone: the result of a game whose board is open above the chat, over the whole chat screen.
struct ChessSplitCelebration: View {
    let channelId: String
    /// The full view is up and shows the banner itself.
    var hidden = false
    @EnvironmentObject private var app: AppState

    var body: some View {
        if !hidden, let s = ChessHub.shared.existing(channelId: channelId, app: app), s.presented, let c = s.celebration {
            ChessCelebrationOverlay(celebration: c) { s.celebration = nil }
                .transition(.opacity)
        }
    }
}

// MARK: - Mini board (sidebar, and the iPhone's floating one)

/// A small live board: the same game, playable, with both clocks. Tap the expand button to open
/// the full board; hiding it never ends the game.
struct ChessMiniBoard: View {
    @Bindable var session: ChessSession
    var width: CGFloat = 188
    let onExpand: () -> Void

    var body: some View {
        VStack(spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "checkerboard.rectangle").foregroundStyle(.skAccent)
                Text(header).font(.skCaption.weight(.semibold)).foregroundStyle(.white).lineLimit(1)
                Spacer(minLength: 0)
                Button(action: onExpand) { Image(systemName: "arrow.up.left.and.arrow.down.right") }
                    .buttonStyle(.plain).foregroundStyle(.white.opacity(0.8)).help("Open the full board")
                    .accessibilityLabel("Open the full board")
                Button { session.dismissMini() } label: { Image(systemName: "xmark") }
                    .buttonStyle(.plain).foregroundStyle(.white.opacity(0.6)).help("Hide (the game goes on)")
                    .accessibilityLabel("Hide the mini board")
            }
            ChessPlayerBar(session: session, color: session.bottomColor.opposite, compact: true)
            ChessBoardView(session: session, showsCoordinates: false)
                .frame(width: width - 16, height: width - 16)
            ChessPlayerBar(session: session, color: session.bottomColor, compact: true)
        }
        .padding(8)
        .frame(width: width)
        .glassEffect(.regular, in: .rect(cornerRadius: 16, style: .continuous))
        .shadow(color: .black.opacity(0.35), radius: 12, y: 4)
        .onAppear { session.start() }
    }

    private var header: String {
        let m = session.match
        if let r = m.result {
            if r.isDraw { return "Draw" }
            if let w = r.winner, m.seatHolder(w) == session.me, m.white != m.black { return "You won!" }
            return "\(session.seatName(r.winner!)) won"
        }
        if let mine = m.seat(of: session.me), mine == m.turn { return "Your move" }
        return "\(m.turn.name) to move"
    }
}

/// iPhone and iPad: the minimized game of this channel as a floating mini board inside the chat,
/// dragged anywhere within it (picture-in-picture style).
struct ChessFloatingHost: View {
    let channelId: String
    let onExpand: () -> Void
    @EnvironmentObject private var app: AppState
    @GestureState private var drag: CGSize = .zero

    var body: some View {
        GeometryReader { geo in
            if let s = ChessHub.shared.existing(channelId: channelId, app: app), s.minimized, !s.presented {
                let size = CGSize(width: 176, height: 176 + 72)
                let base = clamp(CGSize(width: s.floatingOffset.width + drag.width, height: s.floatingOffset.height + drag.height),
                                 size: size, in: geo.size)
                ChessMiniBoard(session: s, width: size.width, onExpand: onExpand)
                    .position(x: geo.size.width - size.width / 2 - 12 + base.width,
                              y: geo.size.height - size.height / 2 - 96 + base.height)
                    .gesture(
                        DragGesture(minimumDistance: 8)
                            .updating($drag) { v, state, _ in state = v.translation }
                            .onEnded { v in
                                s.floatingOffset = clamp(CGSize(width: s.floatingOffset.width + v.translation.width,
                                                                height: s.floatingOffset.height + v.translation.height),
                                                         size: size, in: geo.size)
                            }
                    )
                    .transition(.scale.combined(with: .opacity))
            }
        }
    }

    /// Keep the board inside the chat (offsets are from the bottom-trailing resting place).
    private func clamp(_ o: CGSize, size: CGSize, in area: CGSize) -> CGSize {
        let minX = -(area.width - size.width - 24), maxX: CGFloat = 0
        let minY = -(area.height - size.height - 96 - 12), maxY: CGFloat = 96 - 12
        return CGSize(width: min(maxX, max(minX, o.width)), height: min(maxY, max(minY, o.height)))
    }
}

/// Mac: minimized games of the current skwod, at the bottom of the sidebar.
struct ChessSidebarDock: View {
    /// Room left for what floats over the sidebar's bottom (the user panel on macOS).
    var bottomInset: CGFloat = 0
    @EnvironmentObject private var app: AppState
    @State private var expanded: ChessSession?

    var body: some View {
        let games = ChessHub.shared.minimized(home: app.chatModel?.spacesWorkspaceId)
        VStack(spacing: 8) {
            ForEach(games) { s in
                ChessMiniBoard(session: s, width: 228) { expanded = s }
            }
        }
        .padding(.horizontal, 12)
        .padding(.top, games.isEmpty ? 0 : 8)
        .padding(.bottom, games.isEmpty ? 0 : 8 + bottomInset)
        .animation(.snappy, value: games.map(\.id))
        .sheet(item: $expanded) { s in DismissableSheet { ChessView(existing: s) } }
    }
}

// MARK: - The end of a game

/// "You won!" with confetti across the screen, or the result for the other player / a draw.
/// With Reduce Motion: the same banner, no confetti.
struct ChessCelebrationOverlay: View {
    let celebration: ChessCelebration
    let onDone: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var appeared = false

    var body: some View {
        ZStack {
            Color.black.opacity(0.25).ignoresSafeArea().onTapGesture(perform: onDone)
            if celebration.iWon && !reduceMotion {
                ConfettiBurst().ignoresSafeArea().allowsHitTesting(false)
            }
            VStack(spacing: 8) {
                Image(systemName: icon).font(.system(size: 40)).foregroundStyle(tint)
                Text(celebration.title).font(.system(size: 30, weight: .heavy, design: .rounded)).foregroundStyle(.white)
                Text(celebration.subtitle).font(.skSubhead).foregroundStyle(.white.opacity(0.75)).multilineTextAlignment(.center)
                Button("OK", action: onDone).buttonStyle(.glassProminent).padding(.top, 6)
            }
            .padding(28)
            .glassEffect(.regular, in: .rect(cornerRadius: 24, style: .continuous))
            .scaleEffect(appeared || reduceMotion ? 1 : 0.85)
            .opacity(appeared || reduceMotion ? 1 : 0)
        }
        .onAppear { withAnimation(.spring(duration: 0.35)) { appeared = true } }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isModal)
    }

    private var icon: String {
        if celebration.result.isDraw { return "equal.circle.fill" }
        return celebration.iWon ? "trophy.fill" : (celebration.mine == nil ? "flag.checkered" : "flag.fill")
    }
    private var tint: Color {
        celebration.result.isDraw ? .white : (celebration.iWon ? .yellow : .white.opacity(0.8))
    }
}

/// A one-shot confetti burst: pieces thrown up from the bottom corners and the centre, falling
/// across the whole screen. Drawn in one Canvas; it ends by itself after a few seconds.
struct ConfettiBurst: View {
    private struct Bit {
        let x0: Double, vx: Double, vy: Double, spin: Double, sway: Double, size: Double, hue: Color, delay: Double, rect: Bool
    }

    @State private var start = Date()
    private let bits: [Bit] = {
        var rng = SystemRandomNumberGenerator()
        let colors: [Color] = [.yellow, .pink, .orange, .mint, .cyan, .purple, .red, .green, .white]
        return (0..<180).map { i in
            let origin = [0.08, 0.5, 0.92][i % 3]
            return Bit(x0: origin + Double.random(in: -0.04...0.04, using: &rng),
                       vx: Double.random(in: -0.45...0.45, using: &rng) + (origin < 0.3 ? 0.25 : origin > 0.7 ? -0.25 : 0),
                       vy: Double.random(in: 1.0...1.65, using: &rng),
                       spin: Double.random(in: -9...9, using: &rng), sway: Double.random(in: 0...6.28, using: &rng),
                       size: Double.random(in: 6...12, using: &rng), hue: colors.randomElement(using: &rng)!,
                       delay: Double.random(in: 0...0.35, using: &rng), rect: Bool.random(using: &rng))
        }
    }()

    var body: some View {
        TimelineView(.animation) { tl in
            Canvas { ctx, size in
                let t = tl.date.timeIntervalSince(start)
                for b in bits {
                    let s = t - b.delay
                    guard s > 0, s < 4.2 else { continue }
                    // Normalised units: thrown up at vy (screen heights per second), gravity 1.1.
                    let x = (b.x0 + b.vx * s + 0.02 * sin(b.sway + s * 4)) * size.width
                    let y = (1.02 - b.vy * s + 0.55 * s * s) * size.height
                    guard y < size.height + 20 else { continue }
                    var c = ctx
                    c.translateBy(x: x, y: y)
                    c.rotate(by: .radians(b.spin * s))
                    c.opacity = s > 3.4 ? max(0, (4.2 - s) / 0.8) : 1
                    let r = CGRect(x: -b.size / 2, y: -b.size / 4, width: b.size, height: b.rect ? b.size / 2 : b.size)
                    c.fill(b.rect ? Path(r) : Path(ellipseIn: r), with: .color(b.hue))
                }
            }
        }
        .onAppear { start = Date() }
    }
}

/// The banner for a game that ended while its full board was not open (minimized, or on another
/// screen). Sits over the whole window.
struct ChessCelebrationLayer: View {
    @EnvironmentObject private var app: AppState

    var body: some View {
        if let s = ChessHub.shared.pendingCelebration(home: app.chatModel?.spacesWorkspaceId), let c = s.celebration {
            ChessCelebrationOverlay(celebration: c) { s.celebration = nil }
                .transition(.opacity)
        }
    }
}
