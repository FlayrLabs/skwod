# In-channel games: the wire format

Games (chess, the whiteboard) travel as ordinary end-to-end encrypted channel messages. The
server cannot tell them from chat. This file specifies the **chess** messages, so that every app
(iPhone/iPad/Mac, Android, and older builds of either) plays the same game and shows the same
result. The Apple implementation is `apps/apple/Sources/ChessWire.swift` (messages and agreement),
`ChessRules.swift` (rules, SAN, FEN) and `ChessClock.swift` (clocks), with tests in
`apps/apple/Tests/ChessTests.swift`.

## Transport

- A game message is a channel message whose plaintext body is `"\u0002skwod/game|"` followed by
  one JSON object. `\u0002` is the STX control character.
- After decryption, the core files every body with that prefix under the local cache scope
  `aux:<channel>`, never in the chat history (`skwod_sync::Traffic`, `fetch_aux_messages`). Game
  messages are never notified.
- Each received message has an **authenticated author**: the sender the core decrypted it from.
  This account's own rows are authored `__me__`, which means "my own user id". Every
  permission check below uses that author. It never uses a user id that a message writes about
  itself (`by`).
- The whiteboard uses the same tag with its own JSON (`kind: "stroke" | "clear"`), which is not
  covered here. A chess decoder rejects it because there is no 64-entry `cells` array.
- In the other direction, both whiteboards (Apple and Android) also decode chess snapshots,
  because those have a string `kind` too. They act only on `"stroke"` and `"clear"`, and chess
  never uses those two values. Keep it that way: no chess `kind` may ever be `stroke` or `clear`.

## The snapshot (one message kind, two versions)

Every chess message is a full snapshot. Version 1 is what every app before this release sends.
Version 2 adds optional fields. A v1 decoder skips unknown keys: Swift `Codable` and Android's
`org.json` with `getInt`/`getString`/`optString` both do. So a v2 message is still a valid v1
message.

| Field | Type | v1 | v2 | Meaning |
|---|---|---|---|---|
| `seq` | int | ✓ | ✓ | Increasing counter. A move, resignation or flag uses the current game's `seq` + 1. A new game uses the highest `seq` the sender holds + 1, so it comes after any snapshot that was refused after the end. |
| `cells` | string[64] | ✓ | ✓ | The board, row by row from a8 to h1. `""` means empty, otherwise colour + piece: `wp wn wb wr wq wk bp …`. |
| `turn` | `"white"`/`"black"` | ✓ | ✓ | Side to move. |
| `white`, `black` | string or absent | ✓ | ✓ | User id in each seat. Absent or null means open. |
| `by` | string | ✓ | ✓ | The sender's user id. Used only to break ties (below). |
| `v` | int | | `2` | Format version. Absent means 1. |
| `kind` | string | | ✓ | `"new"`, `"move"`, `"resign"` or `"flag"`. Absent in v2 means `"move"`. |
| `gid` | string | | ✓ | Game id, a new random value for every new game. |
| `start` | FEN | | optional | Starting position. Absent means the standard start. |
| `moves` | string[] | | ✓ | Every move of the game so far, in UCI (`e2e4`, `e1g1` for castling, `e7e8q` for promotion). |
| `tc` | `{"base": s, "inc": s}` | | optional | Time control in seconds. Absent means no clock. A receiver ignores it unless `base` is 60–3600 and `inc` is 0–60. |
| `clock` | `{"w": ms, "b": ms}` | | optional | Remaining times after this snapshot. A receiver takes **only the sender's own side** (see Clocks). |
| `at` | int (ms since 1970) | | ✓ | The sender's wall clock at sending time. |
| `result` | `{"winner": "white"/"black"/null, "reason": r}` | | optional | How the game ended. Informational on moves: every receiver derives the result itself. |
| `flag` | `"white"`/`"black"` | | kind `flag` | The colour whose time ran out. |

`reason` is one of `checkmate`, `resign`, `time`, `stalemate`, `insufficient`, `repetition`,
`fifty`, `king`. `king` means a king was taken on a board from an older app; see below. A draw
has `winner: null`.

A v2 sender always fills the six v1 fields exactly as a v1 app would: the board after the
snapshot, the side to move, the seats, and itself in `by`. A resign or flag snapshot repeats the
current board unchanged. Seats are open in a new game, and the first player to move claims White.

Example (the reply 1…e5 in a 3+2 game):

```json
{"at":1764770000000,"black":"bob","by":"bob","cells":["br","bn","bb","bq","bk","bb","bn","br","bp","bp","bp","bp","","bp","bp","bp","","","","","","","","","","","","","bp","","","","","","","","wp","","","","","","","","","","","","wp","wp","wp","wp","","wp","wp","wp","wr","wn","wb","wq","wk","wb","wn","wr"],"clock":{"b":180000,"w":180000},"gid":"5c1e…","kind":"move","moves":["e2e4","e7e5"],"seq":3,"tc":{"base":180,"inc":2},"turn":"white","v":2,"white":"alice"}
```

## Agreement: turning received snapshots into one game

A device keeps every chess snapshot of the channel that it has received, its own included, and
computes the game from that **set**. The function is pure: the same set always gives the same
board, clocks and result, whatever order the snapshots arrived in. Both players therefore see the
same final result.

1. Group the snapshots by `seq`. Find the highest `seq` that holds a new game (below) and ignore
   everything before it.
2. Start from the standard start with no time control and `seq` = −∞. Walk the groups in
   increasing `seq`. In each group, try the candidates in this order and apply the **first one that
   is accepted**:
   - rank: new game (4) > `resign` (3) > `move`, or any v1 snapshot (2) > `flag` (1);
   - then the smallest `by` (v1's own tiebreak, so mixed games agree), or the author if `by` is
     missing;
   - then the smallest author, then the longer `moves`, then the cells as text (this only makes
     the order total).
3. A candidate is applied only if its `seq` is greater than the current one. A finished game
   accepts only a new game.

### A new game

- In v2, a new game is `kind: "new"`. Its state is the `start` position (or the standard start),
  open seats, `tc`, and both clocks at `base`.
- In v1, a reset has the start position, `turn: "white"` and both seats open. A move can never
  produce that, so it is unambiguous. A v1 reset starts an untimed game.
- Anyone in the channel may start a new game, as in v1. The apps let a spectator do it only when
  the game is over or a seat is open. In a game in progress, a player's "New game" sends a
  resignation first.

### A v2 move (`kind: "move"`)

- `moves` must be the current list plus exactly one move, with the same `start`, and that move
  must be legal in the current position. A list that rewrites or skips past moves already played
  is refused, since it could carry a made-up move for the other side.
- There is one exception: a device that never saw this game's start may receive a move first.
  Its state is the default start, with no `gid` and no older-app moves. It takes that move's list
  whole, if every move replays legally, along with `gid`, `tc` and `clock`.
- The mover is the side that was to move. The author must hold that seat, or the seat must be
  open, in which case the author takes it.
- When clocks are on, the mover's clock is set as described in Clocks. A move whose kept
  remaining time is ≤ 0, after the clocks have started, is not accepted: the flag decides.
- The result is then whatever the board says (below).

### Resignation (`kind: "resign"`)

The author must hold a seat. The other colour wins by `resign`. A player holding both seats (a
solo game) resigns for the side to move.

### Time (`kind: "flag"`, field `flag`)

Accepted only if clocks are on and have started, `flag` is the side to move, and the author
holds a seat: the flagged player, or the opponent claiming. The other colour wins on `time`. If
the other colour cannot possibly mate, the game is a **draw** (`time`, `winner: null`). It can't
mate with a bare king, or with a lone knight or bishop against a bare king. A lone minor piece
against any other material counts as mating material, the approximation the popular chess sites
use.

A device whose own player is to move, in a game between two different people, and whose own
clock for that player still shows time, does **not** accept a claim against that player from
anyone else. Its next move has the same `seq` as the claim and outranks it on every device. A
player's own flag is always accepted.

### A v1 snapshot (no `v`)

It is only a board. The author must hold the seat of the side to move, or the seat must be open,
in which case the author takes it. Then find the legal move from the current position that
produces exactly those `cells`. v1 always promotes to a queen. If one exists, append it. That keeps the move list,
castling rights and en passant. If none does (v1 allows moving into check, and lets a king be
taken), restart the history from that board. Castling stays available for each king and rook
still on its home square, en passant is not available, and the apps say that the list starts
there. An open opposite seat is filled from the snapshot. Once any v1 snapshot is applied in a game, **the game
has no clock**, and the apps say why.

### The result the board decides

This is derived identically by every receiver after every move:

- **checkmate**: the side to move is in check with no legal move;
- **stalemate**: not in check and no legal move (a draw);
- **insufficient**: neither side can mate (K v K, K+N or K+B v K, or only bishops all on one square
  colour);
- **repetition**: the same position (pieces, side to move, castling rights, and an en-passant
  square only if that capture is legal) occurs for the third time. It is a draw at once, with no
  claim needed;
- **fifty**: 100 plies without a capture or a pawn move. It is a draw at once;
- **king**: a board from a v1 app with a king missing. The side that still has its king wins.

## Version negotiation

There is none to do: every v2 message is also a v1 message.

- **v2 with v2**: full rules, move list, clocks, results.
- **v2 with v1**: the v1 app keeps working as before. It reads `cells`, `turn` and the seats, and
  plays on that board. The v2 app follows v1's moves by inferring them from the board (above),
  turns the clock off, and shows a notice.
  - The v1 app does not know about results. After a checkmate it still shows the board.
  - After a v2 resignation or flag, it sees an unchanged board. Moves it makes after that are
    ignored by v2 apps until somebody starts a new game.
- **A future v3**: a v2 app ignores a `kind` it does not know, and its `seq` is skipped. New
  fields must stay optional, and the v1 fields must stay filled.

## Clocks

- The time control is chosen when a game is started: none, or 1, 3, 5, 10 or 30 minutes per side,
  with an optional increment of 1, 2, 3, 5 or 10 s per move (e.g. 3|2, 10|5).
- **The clocks start after each side's first move**: the first two plies don't use time.
- **The mover reports its own time.** Its app measures the thinking time on its own monotonic
  clock, from when it received the opponent's move until it moves. It sends
  `clock[mover] = previous − thinking + increment`.
- **Late delivery is charged to the side to move.** An app may have been closed when the move
  arrived. If its wall clock when it first saw the move is more than 3 s past the move's `at`,
  the excess is added to the thinking time. Device clocks therefore matter only beyond that
  tolerance.
- **The receiver checks plausibility.** It keeps `min(reported, previous + increment)` for the
  mover. Remaining time can't increase except by the increment. It ignores whatever the
  snapshot says about the receiver's own side: the mover never sets the other clock. Before the
  clocks start, reports are ignored. A v2 move with no `clock` counts as no time used.
- **Display.** Each app shows the side to move counting down from that side's remaining time,
  from when that app saw the move (plus the late-delivery charge).
- **Flag fall.** When a player's own clock reaches 0 on their turn, their app sends
  `kind: "flag"` for them. The opponent's app claims when the clock it shows for the opponent is
  3 s past zero (room for a move on its way). If both happen, the results are identical. If a
  move for the same turn arrives, the move wins (rank) and play goes on.

### Limits (stated plainly)

- A modified app can **under-report its own thinking time**, down to "no time used". Each move
  it can keep up to its previous remaining time plus the increment. This is accepted for a casual
  game between friends: nothing in an encrypted chat can referee a clock that only the sender
  can observe.
- What a modified app **cannot** do:
  - give itself more than previous + increment;
  - touch the opponent's clock;
  - move or resign for someone else, since the author is authenticated;
  - end the opponent's game on time while the opponent's own app still shows time left.
- A player using an **older (v1) app, or an app modified to send v1 snapshots**, can still put
  any board on their own turn. v1 has no rules to check against, and refusing would split the two
  players' boards. The receiving app then restarts its history from that board and says so.
- If the two devices' wall clocks disagree by more than 3 s, a move that arrives late is charged
  using that difference. Phones and computers that set their time automatically are well within
  this.
- If the flagged player's device is closed and never comes back, the claim stands on the
  claimer's device. When the flagged player opens the game, their own clock has also run out
  (late delivery), so they see the same result.

## Android

Android implements this spec. The requests are in `apps/android/CHANGES-FOR-MAINTAINER-NEXT.md`
("Requests: chess").
