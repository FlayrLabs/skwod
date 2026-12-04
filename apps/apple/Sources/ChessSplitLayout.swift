import CoreGraphics

/// iPhone chess in the chat: the board sits at the top of the conversation and the chat (the
/// newest messages and the composer) stays under it. How big the board may be, from the room the
/// board and the message list share (the chat screen minus its header and the composer, which is
/// already lifted onto the keyboard, so the keyboard is counted). Pure, so it is tested
/// (`ChessSplitLayoutTests`).
enum ChessSplitLayout {
    /// Space either side of the board.
    static let margin: CGFloat = 12
    /// The message list keeps at least this much (about two messages at the default text size;
    /// the view scales it with Dynamic Type).
    static let minChatBase: CGFloat = 132
    /// The board never gets smaller than this; below it the panel scrolls instead.
    static let minBoard: CGFloat = 120

    struct Plan: Equatable {
        /// The board's side.
        let side: CGFloat
        /// The height the panel takes above the message list.
        let panelHeight: CGFloat
        /// The panel holds more than it shows (scroll it to see the rest of the board).
        let scrolls: Bool
    }

    /// - Parameters:
    ///   - width: the panel's width.
    ///   - shared: the height the panel and the message list share.
    ///   - chrome: everything in the panel but the board (player rows, the control row, padding).
    ///   - minChat: what the message list keeps.
    static func plan(width: CGFloat, shared: CGFloat, chrome: CGFloat, minChat: CGFloat = minChatBase) -> Plan {
        let room = max(0, shared - minChat)
        let byWidth = max(0, width - 2 * margin)
        let side = min(byWidth, max(room - chrome, minBoard))
        let natural = side + chrome
        return Plan(side: side, panelHeight: min(natural, room), scrolls: natural > room + 0.5)
    }
}
