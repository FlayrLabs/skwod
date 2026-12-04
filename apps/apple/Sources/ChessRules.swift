import Foundation

// The rules of chess, Foundation only (SkwodLogicTests compiles this file as it is).
//
// Board coordinates: `Square(r:c:)` with r = 0 the top row (rank 8, Black's back rank) and c = 0
// the a-file, the layout the wire's 64 `cells` have always used (row-major from a8 to h1).
// Everything here is a value type: a position, a move, a game record. The view and the sync
// keep one `ChessGameRecord` and ask it what is legal, what was played and how it ended.

enum PieceColor: String, Codable, Hashable, CaseIterable {
    case white, black
    var opposite: PieceColor { self == .white ? .black : .white }
    var name: String { self == .white ? "White" : "Black" }
}

enum PieceType: String, CaseIterable, Hashable {
    case pawn, knight, bishop, rook, queen, king

    /// The letter standard algebraic notation and FEN use (upper case); a pawn has "P" in FEN
    /// and no letter in SAN.
    var letter: Character {
        switch self {
        case .pawn: "P"; case .knight: "N"; case .bishop: "B"
        case .rook: "R"; case .queen: "Q"; case .king: "K"
        }
    }

    /// Material value for the "+N" beside a player's name.
    var value: Int {
        switch self {
        case .pawn: 1; case .knight, .bishop: 3; case .rook: 5; case .queen: 9; case .king: 0
        }
    }

    init?(letter: Character) {
        switch Character(letter.lowercased()) {
        case "p": self = .pawn; case "n": self = .knight; case "b": self = .bishop
        case "r": self = .rook; case "q": self = .queen; case "k": self = .king
        default: return nil
        }
    }

    /// What a pawn may become.
    static let promotions: [PieceType] = [.queen, .rook, .bishop, .knight]
}

struct Piece: Hashable {
    var color: PieceColor
    var type: PieceType

    init(color: PieceColor, type: PieceType) { self.color = color; self.type = type }

    /// Two-char wire code, e.g. "wp", "bk" (the `cells` of a snapshot).
    var code: String { (color == .white ? "w" : "b") + String(type.letter).lowercased() }

    init?(code: String) {
        let chars = Array(code)
        guard chars.count == 2, chars[0] == "w" || chars[0] == "b", let t = PieceType(letter: chars[1]) else { return nil }
        self.init(color: chars[0] == "w" ? .white : .black, type: t)
    }

    /// FEN letter: upper case White, lower case Black.
    var fen: Character {
        color == .white ? type.letter : Character(String(type.letter).lowercased())
    }

    init?(fen: Character) {
        guard let t = PieceType(letter: fen) else { return nil }
        self.init(color: fen.isUppercase ? .white : .black, type: t)
    }

    /// The bundled vector art's asset name (Resources/Assets.xcassets/Chess/…).
    var assetName: String { "chess-\(code)" }
}

struct Square: Hashable, Comparable {
    var r: Int
    var c: Int

    init(r: Int, c: Int) { self.r = r; self.c = c }
    init(index: Int) { self.init(r: index / 8, c: index % 8) }

    var index: Int { r * 8 + c }
    var isValid: Bool { (0..<8).contains(r) && (0..<8).contains(c) }
    /// "e4".
    var name: String { "\(Square.files[c])\(8 - r)" }
    var file: Character { Square.files[c] }
    var rank: Int { 8 - r }
    var isLight: Bool { (r + c).isMultiple(of: 2) }

    init?(name: String) {
        let ch = Array(name)
        guard ch.count == 2, let c = Square.files.firstIndex(of: ch[0]), let rank = ch[1].wholeNumberValue,
              (1...8).contains(rank) else { return nil }
        self.init(r: 8 - rank, c: c)
    }

    static let files: [Character] = Array("abcdefgh")
    static func < (a: Square, b: Square) -> Bool { a.index < b.index }
    static let all: [Square] = (0..<64).map(Square.init(index:))
}

/// A move in "long algebraic" form, what travels on the wire: from, to and, for a pawn reaching
/// the last rank, what it becomes. Castling is the king's two-square move ("e1g1").
struct ChessMove: Hashable {
    var from: Square
    var to: Square
    var promotion: PieceType?

    init(from: Square, to: Square, promotion: PieceType? = nil) {
        self.from = from; self.to = to; self.promotion = promotion
    }

    /// "e2e4", "e7e8q".
    var uci: String { from.name + to.name + (promotion.map { String($0.letter).lowercased() } ?? "") }

    init?(uci: String) {
        let ch = Array(uci)
        guard ch.count == 4 || ch.count == 5,
              let from = Square(name: String(ch[0...1])), let to = Square(name: String(ch[2...3])) else { return nil }
        var promo: PieceType?
        if ch.count == 5 {
            guard let p = PieceType(letter: ch[4]), PieceType.promotions.contains(p) else { return nil }
            promo = p
        }
        self.init(from: from, to: to, promotion: promo)
    }
}

struct CastlingRights: Hashable {
    var whiteKing = true, whiteQueen = true, blackKing = true, blackQueen = true
    static let none = CastlingRights(whiteKing: false, whiteQueen: false, blackKing: false, blackQueen: false)

    func kingSide(_ c: PieceColor) -> Bool { c == .white ? whiteKing : blackKing }
    func queenSide(_ c: PieceColor) -> Bool { c == .white ? whiteQueen : blackQueen }
}

/// One position: the pieces, whose turn, and what the history allows next (castling, en passant,
/// the fifty-move count).
struct ChessPosition: Hashable {
    var cells: [Piece?]
    var turn: PieceColor
    var castling: CastlingRights
    var enPassant: Square?
    /// Plies since the last capture or pawn move (fifty-move rule).
    var halfmove: Int
    var fullmove: Int

    subscript(_ sq: Square) -> Piece? {
        get { cells[sq.index] }
        set { cells[sq.index] = newValue }
    }

    static let start: ChessPosition = ChessPosition(fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1")!

    init(cells: [Piece?], turn: PieceColor, castling: CastlingRights, enPassant: Square?, halfmove: Int, fullmove: Int) {
        self.cells = cells; self.turn = turn; self.castling = castling
        self.enPassant = enPassant; self.halfmove = halfmove; self.fullmove = fullmove
    }

    /// A position from a v1 snapshot's cells, which say nothing about castling or en passant:
    /// castling is kept for every king and rook still on its home square, en passant is never
    /// available.
    init(wireCells: [String], turn: PieceColor) {
        var cells = [Piece?](repeating: nil, count: 64)
        for i in 0..<min(64, wireCells.count) { cells[i] = Piece(code: wireCells[i]) }
        func at(_ name: String) -> Piece? { cells[Square(name: name)!.index] }
        let wk = at("e1") == Piece(color: .white, type: .king), bk = at("e8") == Piece(color: .black, type: .king)
        let rights = CastlingRights(
            whiteKing: wk && at("h1") == Piece(color: .white, type: .rook),
            whiteQueen: wk && at("a1") == Piece(color: .white, type: .rook),
            blackKing: bk && at("h8") == Piece(color: .black, type: .rook),
            blackQueen: bk && at("a8") == Piece(color: .black, type: .rook))
        self.init(cells: cells, turn: turn, castling: rights, enPassant: nil, halfmove: 0, fullmove: 1)
    }

    /// The wire's 64 cells ("" empty, "wp" …).
    var wireCells: [String] { cells.map { $0?.code ?? "" } }

    // MARK: FEN

    init?(fen: String) {
        let parts = fen.split(separator: " ").map(String.init)
        guard parts.count >= 2 else { return nil }
        let rows = parts[0].split(separator: "/", omittingEmptySubsequences: false)
        guard rows.count == 8 else { return nil }
        var cells = [Piece?](repeating: nil, count: 64)
        for (r, row) in rows.enumerated() {
            var c = 0
            for ch in row {
                if let n = ch.wholeNumberValue, (1...8).contains(n) { c += n; continue }
                guard c < 8, let p = Piece(fen: ch) else { return nil }
                cells[r * 8 + c] = p; c += 1
            }
            guard c == 8 else { return nil }
        }
        guard parts[1] == "w" || parts[1] == "b" else { return nil }
        var rights = CastlingRights.none
        if parts.count > 2, parts[2] != "-" {
            for ch in parts[2] {
                switch ch {
                case "K": rights.whiteKing = true; case "Q": rights.whiteQueen = true
                case "k": rights.blackKing = true; case "q": rights.blackQueen = true
                default: return nil
                }
            }
        }
        let ep = parts.count > 3 && parts[3] != "-" ? Square(name: parts[3]) : nil
        if parts.count > 3, parts[3] != "-", ep == nil { return nil }
        let half = parts.count > 4 ? Int(parts[4]) ?? 0 : 0
        let full = parts.count > 5 ? Int(parts[5]) ?? 1 : 1
        self.init(cells: cells, turn: parts[1] == "w" ? .white : .black, castling: rights, enPassant: ep,
                  halfmove: max(0, half), fullmove: max(1, full))
    }

    var fen: String { placementFEN + " " + tailFEN(includeEnPassant: enPassant) + " \(halfmove) \(fullmove)" }

    private var placementFEN: String {
        var out = ""
        for r in 0..<8 {
            var empty = 0
            for c in 0..<8 {
                if let p = cells[r * 8 + c] {
                    if empty > 0 { out += "\(empty)"; empty = 0 }
                    out.append(p.fen)
                } else { empty += 1 }
            }
            if empty > 0 { out += "\(empty)" }
            if r < 7 { out += "/" }
        }
        return out
    }

    private func tailFEN(includeEnPassant ep: Square?) -> String {
        var castle = ""
        if castling.whiteKing { castle += "K" }; if castling.whiteQueen { castle += "Q" }
        if castling.blackKing { castle += "k" }; if castling.blackQueen { castle += "q" }
        return (turn == .white ? "w" : "b") + " " + (castle.isEmpty ? "-" : castle) + " " + (ep?.name ?? "-")
    }

    /// What makes two positions "the same" for repetition: the pieces, the side to move, the
    /// castling rights, and an en-passant square only when a capture there is actually legal.
    var repetitionKey: String {
        let epLive = enPassant.flatMap { ep in legalMoves().contains { $0.to == ep && self[$0.from]?.type == .pawn } ? ep : nil }
        return placementFEN + " " + tailFEN(includeEnPassant: epLive)
    }

    // MARK: attacks

    func kingSquare(_ color: PieceColor) -> Square? {
        cells.firstIndex { $0 == Piece(color: color, type: .king) }.map(Square.init(index:))
    }

    /// Is `sq` attacked by any piece of `color`?
    func isAttacked(_ sq: Square, by color: PieceColor) -> Bool {
        // Pawns: a white pawn attacks up (towards r - 1), so it sits one row BELOW the square.
        let pawnRow = color == .white ? sq.r + 1 : sq.r - 1
        for dc in [-1, 1] {
            let s = Square(r: pawnRow, c: sq.c + dc)
            if s.isValid, self[s] == Piece(color: color, type: .pawn) { return true }
        }
        for (dr, dc) in Self.knightSteps {
            let s = Square(r: sq.r + dr, c: sq.c + dc)
            if s.isValid, self[s] == Piece(color: color, type: .knight) { return true }
        }
        for (dr, dc) in Self.kingSteps {
            let s = Square(r: sq.r + dr, c: sq.c + dc)
            if s.isValid, self[s] == Piece(color: color, type: .king) { return true }
        }
        for (dirs, sliders) in [(Self.diagonals, [PieceType.bishop, .queen]), (Self.orthogonals, [PieceType.rook, .queen])] {
            for (dr, dc) in dirs {
                var s = Square(r: sq.r + dr, c: sq.c + dc)
                while s.isValid {
                    if let p = self[s] {
                        if p.color == color, sliders.contains(p.type) { return true }
                        break
                    }
                    s = Square(r: s.r + dr, c: s.c + dc)
                }
            }
        }
        return false
    }

    func inCheck(_ color: PieceColor) -> Bool {
        guard let k = kingSquare(color) else { return false }
        return isAttacked(k, by: color.opposite)
    }

    var isCheck: Bool { inCheck(turn) }

    // MARK: moves

    static let knightSteps = [(-2, -1), (-2, 1), (-1, -2), (-1, 2), (1, -2), (1, 2), (2, -1), (2, 1)]
    static let kingSteps = [(-1, -1), (-1, 0), (-1, 1), (0, -1), (0, 1), (1, -1), (1, 0), (1, 1)]
    static let diagonals = [(-1, -1), (-1, 1), (1, -1), (1, 1)]
    static let orthogonals = [(-1, 0), (1, 0), (0, -1), (0, 1)]

    /// Moves that follow each piece's pattern, before the "own king not left in check" filter.
    private func pseudoMoves(from sq: Square) -> [ChessMove] {
        guard let p = self[sq], p.color == turn else { return [] }
        var out: [ChessMove] = []
        func add(_ to: Square) {
            if p.type == .pawn, to.r == 0 || to.r == 7 {
                for promo in PieceType.promotions { out.append(ChessMove(from: sq, to: to, promotion: promo)) }
            } else {
                out.append(ChessMove(from: sq, to: to))
            }
        }
        func slide(_ dirs: [(Int, Int)], once: Bool) {
            for (dr, dc) in dirs {
                var s = Square(r: sq.r + dr, c: sq.c + dc)
                while s.isValid {
                    if let t = self[s] { if t.color != p.color { add(s) }; break }
                    add(s)
                    if once { break }
                    s = Square(r: s.r + dr, c: s.c + dc)
                }
            }
        }
        switch p.type {
        case .pawn:
            let dir = p.color == .white ? -1 : 1
            let startRow = p.color == .white ? 6 : 1
            let one = Square(r: sq.r + dir, c: sq.c)
            if one.isValid, self[one] == nil {
                add(one)
                let two = Square(r: sq.r + 2 * dir, c: sq.c)
                if sq.r == startRow, self[two] == nil { add(two) }
            }
            for dc in [-1, 1] {
                let t = Square(r: sq.r + dir, c: sq.c + dc)
                guard t.isValid else { continue }
                if let victim = self[t], victim.color != p.color { add(t) }
                else if t == enPassant, self[t] == nil { add(t) }
            }
        case .knight: slide(Self.knightSteps, once: true)
        case .bishop: slide(Self.diagonals, once: false)
        case .rook: slide(Self.orthogonals, once: false)
        case .queen: slide(Self.diagonals + Self.orthogonals, once: false)
        case .king:
            slide(Self.kingSteps, once: true)
            // Castling: rights kept, the squares between empty, and the king neither in check
            // nor passing through or landing on an attacked square.
            let home = p.color == .white ? 7 : 0
            if sq == Square(r: home, c: 4), !inCheck(p.color) {
                let them = p.color.opposite
                if castling.kingSide(p.color), self[Square(r: home, c: 7)] == Piece(color: p.color, type: .rook),
                   self[Square(r: home, c: 5)] == nil, self[Square(r: home, c: 6)] == nil,
                   !isAttacked(Square(r: home, c: 5), by: them), !isAttacked(Square(r: home, c: 6), by: them) {
                    out.append(ChessMove(from: sq, to: Square(r: home, c: 6)))
                }
                if castling.queenSide(p.color), self[Square(r: home, c: 0)] == Piece(color: p.color, type: .rook),
                   self[Square(r: home, c: 1)] == nil, self[Square(r: home, c: 2)] == nil, self[Square(r: home, c: 3)] == nil,
                   !isAttacked(Square(r: home, c: 3), by: them), !isAttacked(Square(r: home, c: 2), by: them) {
                    out.append(ChessMove(from: sq, to: Square(r: home, c: 2)))
                }
            }
        }
        return out
    }

    /// The legal moves of the piece on `sq` (empty if it is not that side's turn).
    func legalMoves(from sq: Square) -> [ChessMove] {
        pseudoMoves(from: sq).filter { !applying($0).inCheck(turn) }
    }

    func legalMoves() -> [ChessMove] {
        Square.all.flatMap { legalMoves(from: $0) }
    }

    func hasLegalMove() -> Bool {
        Square.all.contains { !legalMoves(from: $0).isEmpty }
    }

    func isLegal(_ m: ChessMove) -> Bool { legalMoves(from: m.from).contains(m) }

    /// The position after `m`. Assumes `m` is at least pseudo-legal (`isLegal` checks).
    func applying(_ m: ChessMove) -> ChessPosition {
        var next = self
        guard let p = self[m.from] else { return next }
        let captured = self[m.to]
        next[m.from] = nil
        next[m.to] = m.promotion.map { Piece(color: p.color, type: $0) } ?? p
        var epCapture = false
        if p.type == .pawn, m.to == enPassant, captured == nil, m.from.c != m.to.c {
            next[Square(r: m.from.r, c: m.to.c)] = nil   // the pawn taken en passant
            epCapture = true
        }
        if p.type == .king, abs(m.to.c - m.from.c) == 2 {
            let row = m.from.r
            if m.to.c == 6 { next[Square(r: row, c: 5)] = next[Square(r: row, c: 7)]; next[Square(r: row, c: 7)] = nil }
            else { next[Square(r: row, c: 3)] = next[Square(r: row, c: 0)]; next[Square(r: row, c: 0)] = nil }
        }
        // Castling rights fall with a king move, a rook move, or a rook taken on its corner.
        for sq in [m.from, m.to] {
            switch sq.name {
            case "e1": next.castling.whiteKing = false; next.castling.whiteQueen = false
            case "e8": next.castling.blackKing = false; next.castling.blackQueen = false
            case "h1": next.castling.whiteKing = false
            case "a1": next.castling.whiteQueen = false
            case "h8": next.castling.blackKing = false
            case "a8": next.castling.blackQueen = false
            default: break
            }
        }
        next.enPassant = (p.type == .pawn && abs(m.to.r - m.from.r) == 2) ? Square(r: (m.from.r + m.to.r) / 2, c: m.from.c) : nil
        next.halfmove = (p.type == .pawn || captured != nil || epCapture) ? 0 : halfmove + 1
        if turn == .black { next.fullmove += 1 }
        next.turn = turn.opposite
        return next
    }

    /// The piece `m` takes, if any (en passant included).
    func captured(by m: ChessMove) -> Piece? {
        if let t = self[m.to] { return t }
        if let p = self[m.from], p.type == .pawn, m.to == enPassant, m.from.c != m.to.c {
            return Piece(color: p.color.opposite, type: .pawn)
        }
        return nil
    }

    // MARK: material

    /// Could `color` ever deliver mate with what it has? Used to turn a loss on time into a draw.
    /// The approximation the popular sites use: a pawn, rook or queen always can; two minor pieces
    /// can; a lone knight or bishop can only when the other side has something to block with.
    func hasMatingMaterial(_ color: PieceColor) -> Bool {
        let mine = cells.compactMap { $0 }.filter { $0.color == color && $0.type != .king }
        if mine.contains(where: { [.pawn, .rook, .queen].contains($0.type) }) { return true }
        if mine.count >= 2 { return true }
        if mine.isEmpty { return false }
        let theirs = cells.compactMap { $0 }.filter { $0.color == color.opposite && $0.type != .king }
        return !theirs.isEmpty
    }

    /// Neither side can mate: K v K, K+minor v K, or only bishops all on one square colour.
    var insufficientMaterial: Bool {
        let pieces = Square.all.compactMap { sq in self[sq].map { (sq, $0) } }.filter { $0.1.type != .king }
        if pieces.contains(where: { [.pawn, .rook, .queen].contains($0.1.type) }) { return false }
        if pieces.count <= 1 { return true }
        if pieces.allSatisfy({ $0.1.type == .bishop }) {
            let shades = Set(pieces.map { $0.0.isLight })
            return shades.count == 1
        }
        return false
    }

    /// Material on the board, White minus Black.
    var materialBalance: Int {
        cells.compactMap { $0 }.reduce(0) { $0 + ($1.color == .white ? $1.type.value : -$1.type.value) }
    }

    // MARK: notation

    /// Standard algebraic notation for a legal move in this position: "Nbd7", "exd5", "O-O",
    /// "e8=Q+", "Qh7#".
    func san(_ m: ChessMove) -> String {
        guard let p = self[m.from] else { return m.uci }
        var s: String
        if p.type == .king, abs(m.to.c - m.from.c) == 2 {
            s = m.to.c == 6 ? "O-O" : "O-O-O"
        } else {
            let capture = captured(by: m) != nil
            if p.type == .pawn {
                s = capture ? "\(m.from.file)x\(m.to.name)" : m.to.name
                if let promo = m.promotion { s += "=\(promo.letter)" }
            } else {
                s = String(p.type.letter)
                // Disambiguation: another piece of the same kind that can also go there.
                let rivals = legalMoves().filter { $0.to == m.to && $0.from != m.from && self[$0.from] == p }.map(\.from)
                if !rivals.isEmpty {
                    if !rivals.contains(where: { $0.c == m.from.c }) { s.append(m.from.file) }
                    else if !rivals.contains(where: { $0.r == m.from.r }) { s += "\(m.from.rank)" }
                    else { s += m.from.name }
                }
                if capture { s += "x" }
                s += m.to.name
            }
        }
        let after = applying(m)
        if after.isCheck { s += after.hasLegalMove() ? "+" : "#" }
        return s
    }
}

// MARK: - Results

/// How a game ended. The raw values are the wire's `result.reason`.
enum ChessEndReason: String, Codable, Hashable {
    case checkmate, resign, time, stalemate, insufficient, repetition, fiftyMove = "fifty"
    /// A board from an older app on which a king was taken (that app does not stop a move into
    /// check). The side with a king left wins.
    case kingCaptured = "king"
}

struct ChessResult: Hashable {
    /// nil = a draw.
    var winner: PieceColor?
    var reason: ChessEndReason

    var isDraw: Bool { winner == nil }

    /// "by checkmate", "on time", "by stalemate" … for "<name> won by checkmate" / "Draw by …".
    var reasonText: String {
        switch reason {
        case .checkmate: "by checkmate"
        case .resign: "by resignation"
        case .time: winner == nil ? "— time ran out, but no mating material is left" : "on time"
        case .stalemate: "by stalemate"
        case .insufficient: "— insufficient material"
        case .repetition: "by threefold repetition"
        case .fiftyMove: "by the fifty-move rule"
        case .kingCaptured: "— the king was taken"
        }
    }

    /// The wire form (`{"winner": "white"|null, "reason": "checkmate"}`).
    var wire: WireResult { WireResult(winner: winner?.rawValue, reason: reason.rawValue) }

    init(winner: PieceColor?, reason: ChessEndReason) { self.winner = winner; self.reason = reason }

    init?(wire: WireResult?) {
        guard let wire, let reason = ChessEndReason(rawValue: wire.reason) else { return nil }
        self.init(winner: wire.winner.flatMap(PieceColor.init(rawValue:)), reason: reason)
    }
}

struct WireResult: Codable, Hashable {
    var winner: String?
    var reason: String
}

// MARK: - A game record

/// A game as it was played: where it started, every move, and every position along the way.
/// The move list, the history viewer and the end-of-game rules all read from here, so a result
/// is a pure function of the moves: two devices holding the same moves always agree on it.
struct ChessGameRecord: Equatable {
    let start: ChessPosition
    private(set) var moves: [ChessMove] = []
    /// positions[0] = start; positions[i] = after i moves.
    private(set) var positions: [ChessPosition]
    /// SAN of each move, in order.
    private(set) var sans: [String] = []
    /// `repetitionKey` of each position, kept as the game is played (it costs a move search).
    private var keys: [String]

    init(start: ChessPosition = .start) {
        self.start = start
        positions = [start]
        keys = [start.repetitionKey]
    }

    var current: ChessPosition { positions[positions.count - 1] }
    var ply: Int { moves.count }

    /// Play `m` if it is legal here. Returns false (and changes nothing) otherwise.
    @discardableResult
    mutating func play(_ m: ChessMove) -> Bool {
        let pos = current
        guard pos.isLegal(m) else { return false }
        sans.append(pos.san(m))
        moves.append(m)
        let next = pos.applying(m)
        positions.append(next)
        keys.append(next.repetitionKey)
        return true
    }

    /// Rebuild a record from the wire: a starting FEN (nil = the standard start) and UCI moves.
    /// nil if the FEN is malformed or any move is illegal.
    static func replay(startFEN: String?, uci: [String]) -> ChessGameRecord? {
        guard let start = startFEN.map({ ChessPosition(fen: $0) }) ?? ChessPosition.start else { return nil }
        var rec = ChessGameRecord(start: start)
        for u in uci {
            guard let m = ChessMove(uci: u), rec.play(m) else { return nil }
        }
        return rec
    }

    var uci: [String] { moves.map(\.uci) }
    /// The start as FEN, or nil for the standard start (what the wire omits).
    var startFEN: String? { start == .start ? nil : start.fen }

    /// How many times the current position has occurred (threefold repetition).
    func repetitionCount() -> Int {
        let key = keys[keys.count - 1]
        // Only positions since the last capture or pawn move can repeat it.
        let window = min(current.halfmove, keys.count - 1)
        return keys.suffix(window + 1).filter { $0 == key }.count
    }

    /// The result the board itself decides: checkmate, stalemate, insufficient material,
    /// threefold repetition, the fifty-move rule. nil while the game goes on. (Resignation and
    /// time are decided by messages, not by the board: `ChessMatch`.)
    var boardResult: ChessResult? {
        let pos = current
        if pos.kingSquare(.white) == nil || pos.kingSquare(.black) == nil {
            let survivor: PieceColor? = pos.kingSquare(.white) != nil ? .white : (pos.kingSquare(.black) != nil ? .black : nil)
            return ChessResult(winner: survivor, reason: .kingCaptured)
        }
        if !pos.hasLegalMove() {
            return pos.isCheck ? ChessResult(winner: pos.turn.opposite, reason: .checkmate) : ChessResult(winner: nil, reason: .stalemate)
        }
        if pos.insufficientMaterial { return ChessResult(winner: nil, reason: .insufficient) }
        if repetitionCount() >= 3 { return ChessResult(winner: nil, reason: .repetition) }
        if pos.halfmove >= 100 { return ChessResult(winner: nil, reason: .fiftyMove) }
        return nil
    }

    /// The move that led to the position after `ply` moves (nil at the start).
    func lastMove(atPly ply: Int) -> ChessMove? { ply > 0 && ply <= moves.count ? moves[ply - 1] : nil }

    /// Stable identities for the pieces on the board after `ply` moves, so the view can slide a
    /// piece from its old square to its new one instead of redrawing the board.
    func pieceIDs(atPly ply: Int) -> [Int?] {
        var ids: [Int?] = start.cells.indices.map { start.cells[$0] == nil ? nil : $0 }
        for i in 0..<min(ply, moves.count) {
            let m = moves[i], pos = positions[i]
            let id = ids[m.from.index]
            if pos[m.from]?.type == .pawn, m.to == pos.enPassant, pos[m.to] == nil, m.from.c != m.to.c {
                ids[Square(r: m.from.r, c: m.to.c).index] = nil
            }
            if pos[m.from]?.type == .king, abs(m.to.c - m.from.c) == 2 {
                let row = m.from.r
                let (rf, rt) = m.to.c == 6 ? (7, 5) : (0, 3)
                ids[Square(r: row, c: rt).index] = ids[Square(r: row, c: rf).index]
                ids[Square(r: row, c: rf).index] = nil
            }
            ids[m.from.index] = nil
            ids[m.to.index] = id
        }
        return ids
    }

    /// The pieces each side has taken by `ply` (pieces missing from a non-standard start count
    /// as taken), most valuable first, and the material balance on the board (White minus Black).
    func captures(atPly ply: Int) -> (byWhite: [PieceType], byBlack: [PieceType], balance: Int) {
        var byWhite: [PieceType] = [], byBlack: [PieceType] = []
        // A start with pieces already gone (a board taken over from an older app).
        let full: [PieceType: Int] = [.pawn: 8, .knight: 2, .bishop: 2, .rook: 2, .queen: 1]
        for color in PieceColor.allCases {
            for (t, n) in full {
                let have = start.cells.filter { $0 == Piece(color: color, type: t) }.count
                let missing = max(0, n - have)
                for _ in 0..<missing { if color == .white { byBlack.append(t) } else { byWhite.append(t) } }
            }
        }
        for i in 0..<min(ply, moves.count) {
            if let taken = positions[i].captured(by: moves[i]) {
                if taken.color == .black { byWhite.append(taken.type) } else { byBlack.append(taken.type) }
            }
        }
        let order: (PieceType, PieceType) -> Bool = { $0.value != $1.value ? $0.value > $1.value : $0.rawValue < $1.rawValue }
        let pos = positions[min(ply, positions.count - 1)]
        return (byWhite.sorted(by: order), byBlack.sorted(by: order), pos.materialBalance)
    }

    /// The move list as numbered rows: (1, "e4", "e5"), (2, "Nf3", nil) … A game that starts with
    /// Black to move begins with (n, nil, "…").
    var numberedRows: [(number: Int, white: (ply: Int, san: String)?, black: (ply: Int, san: String)?)] {
        var rows: [(number: Int, white: (ply: Int, san: String)?, black: (ply: Int, san: String)?)] = []
        var number = start.fullmove
        var i = 0
        if start.turn == .black, !sans.isEmpty {
            rows.append((number, nil, (1, sans[0])))
            number += 1; i = 1
        }
        while i < sans.count {
            let w = (ply: i + 1, san: sans[i])
            let b = i + 1 < sans.count ? (ply: i + 2, san: sans[i + 1]) : nil
            rows.append((number, w, b))
            number += 1; i += 2
        }
        return rows
    }
}

// MARK: - Looking back through the moves

/// Which position the board shows: the live one, or an earlier one while stepping through the
/// moves. While it shows an earlier one, the board is read-only.
struct ChessHistoryCursor: Equatable {
    /// nil = live (follows the game).
    private(set) var viewing: Int?

    var isLive: Bool { viewing == nil }

    func ply(total: Int) -> Int { min(viewing ?? total, total) }

    mutating func back(total: Int) { set(ply(total: total) - 1, total: total) }
    mutating func forward(total: Int) { set(ply(total: total) + 1, total: total) }
    mutating func toStart(total: Int) { set(0, total: total) }
    mutating func toLive() { viewing = nil }
    mutating func select(_ ply: Int, total: Int) { set(ply, total: total) }

    /// Reaching the last move is being live again.
    private mutating func set(_ ply: Int, total: Int) {
        let p = max(0, min(ply, total))
        viewing = p >= total ? nil : p
    }
}
