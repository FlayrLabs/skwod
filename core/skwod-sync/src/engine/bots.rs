//! 0.57: bots (docs/BOTS.md).
//!
//! A bot is an account of one skwod whose single device runs on its maker's machine
//! (`skwod-bot`). It is NEVER put on a roster (`Roster.members`): roster members may sign member
//! approvals, are provisioned with every channel's key and may ask to be provisioned. A bot gets
//! none of that. It passes four narrow gates instead, each through [`Engine::bot_gate`]:
//!
//! 1. **key handout** (`clear_devices`): a device of a bot gets our sender key for a channel only
//!    while a valid `bots` owner statement from the pinned owner says on; the bot's newest
//!    approval verifies under a trusted device of its creator; the creator is on our roster and
//!    among the channel's listed readers now; the channel is in the approval's signed list; and
//!    the approval's identity key is the key this device pinned for the bot's device. And only
//!    after "<creator> added the bot" was shown in the channel.
//! 2. **rotation** (`sync_channel_key`): a holder that no longer passes is rotated away from at
//!    the next send, even if the host still lists it.
//! 3. **speaking** (`SenderKey`, `channel_page`): a bot's sender key and posts count only in a
//!    channel its approval covers, under the same statement.
//! 4. **announcements** (`announce_clear`/`announce_delete`): a bot's devices are told about
//!    clears and deletions only for channels it may read.
//!
//! Approvals are kept per bot with the highest `seq` ever seen, even after the host stops listing
//! the bot, so a host cannot replay an older (wider) approval. State section `0xAA`.
//!
//! The bot's own side (`skwod-bot`): it pins its creator's device at setup (the approval's
//! signature plus the setup code's creator MAC, so it does not take the host's word) and takes
//! the skwod's space key from that device only.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use skwod_crypto::bot::{self as cbot, BotApproval};
use skwod_crypto::link::{self, OwnerStatement};
use skwod_crypto::DeviceAddress;

use super::{enc, now_ms, Content, Engine, EngineError, MAX_SERVER_ARRAY};
use crate::client::ClientError;

/// State section: verified bot approvals, highest seqs, bots statements, known bots, pending
/// setups (creator side) and the bot's own pins (bot side).
pub(super) const SECTION_BOTS: u8 = 0xAA;
/// State section: bots the skwod owner removed, per (server, bot). A section of its own so the
/// `0xAA` layout never changes (postcard is not self-describing: a changed layout would not read).
pub(super) const SECTION_BOTS_REMOVED: u8 = 0xAB;
/// State section (build 77): bots that are gone, per skwod, and since when ([`GoneBots`]). Its
/// own section for the same reason.
pub(super) const SECTION_BOTS_GONE: u8 = 0xAC;
/// State section (build 78): which skwod each replay record belongs to, and each skwod's floor
/// ([`BotBounds`]). Its own section for the same reason. (`0xAD` is the post-quantum anchors'.)
pub(super) const SECTION_BOTS_BOUNDS: u8 = 0xAE;

/// Replay records kept per skwod (build 78). Before, `max_seq`, `approvals`, `known` and
/// `pending` shared one cap over every skwod and dropped the alphabetically first id, so one
/// skwod's churn could push out another's replay protection.
///
/// The records are keyed by (skwod, bot): a host that names a bot of one skwod under another
/// creates a separate record there and never moves, shrinks or drops the first one. The frozen
/// `0xAA` section's `max_seq` (keyed by bot alone) is kept only as a mirror for older builds:
/// for each bot, the highest of its records here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct BotBounds {
    /// (skwod, bot) → the highest approval seq ever seen for that bot there. Only grows.
    pub seqs: BTreeMap<(String, String), u64>,
    /// bot → a record from before build 78 (or written by an older build) that nothing in the
    /// state ties to one skwod: it counts in every skwod and is never dropped.
    pub orphans: BTreeMap<String, u64>,
    /// skwod → the highest seq of a record dropped there to stay in bounds. Only grows (never
    /// clamped below a dropped seq). Fail closed: an approval there for a bot with no record, at
    /// or before it, is never taken.
    pub seq_floor: BTreeMap<String, u64>,
}

/// Bots this device knows are gone from a skwod, and since when (unix ms). A member approval
/// signed at or before that time never lets the id in — as `Roster::removed_at` does for a
/// removed member, which a bot never was — and after an owner's removal only the pinned owner's
/// later approval does (`apply_approvals`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct GoneBots {
    /// server → bot → the `at` of the pinned owner's `bot-removed` statement (or, for a removal
    /// stored before build 77, the time this device first loaded it: a floor, never none).
    /// Never evicted: it only grows by the owner's own signed statements.
    pub owner: BTreeMap<String, BTreeMap<String, i64>>,
    /// server → bot → when the host stopped listing it (this device's clock). At most
    /// `MAX_BOTS` per skwod: one skwod's churn never pushes out another's.
    pub host: BTreeMap<String, BTreeMap<String, i64>>,
    /// server → the newest time of a `host` entry dropped there to stay in bounds. Fail closed:
    /// no member approval for anyone not yet a member signed at or before it is taken.
    pub host_floor: BTreeMap<String, i64>,
    /// The stored section did not decode: what was gone since when is unknown, so no member
    /// approval for anyone not yet a member signed before this load is taken (fail closed).
    #[serde(skip)]
    pub unknown_since: Option<i64>,
}

impl GoneBots {
    /// The time before which no member approval for `user` in `server` is taken, and whether
    /// only the pinned owner's approval is.
    pub(super) fn floor(&self, server: &str, user: &str) -> (Option<i64>, bool) {
        let owner = self.owner.get(server).and_then(|m| m.get(user)).copied();
        let host = self.host.get(server).and_then(|m| m.get(user)).copied();
        let floor = [owner, host, self.host_floor.get(server).copied(), self.unknown_since].into_iter().flatten().max();
        (floor, owner.is_some())
    }

    /// A record for this very id (not a skwod-wide floor): it is never part of a roster's
    /// baseline (`ensure_roster`), it waits for an approval.
    pub(super) fn recorded(&self, server: &str, user: &str) -> bool {
        [&self.owner, &self.host].iter().any(|m| m.get(server).is_some_and(|m| m.contains_key(user)))
    }

    pub(super) fn note_owner(&mut self, server: &str, bot: &str, at: i64) {
        let e = self.owner.entry(server.to_string()).or_default().entry(bot.to_string()).or_insert(at);
        *e = (*e).max(at);
    }

    pub(super) fn note_host(&mut self, server: &str, bot: &str, at: i64) {
        let m = self.host.entry(server.to_string()).or_default();
        let e = m.entry(bot.to_string()).or_insert(at);
        *e = (*e).max(at);
        while m.len() > MAX_BOTS {
            // The oldest goes, and its time stays as the skwod's floor.
            let Some((k, t)) = m.iter().min_by_key(|(_, t)| **t).map(|(k, t)| (k.clone(), *t)) else { break };
            m.remove(&k);
            let f = self.host_floor.entry(server.to_string()).or_insert(t);
            *f = (*f).max(t);
        }
    }
}
/// Op name of a skwod owner's bots statement.
pub const BOTS_ENABLED_OP: &str = "bots-enabled";
/// Op name of the host's switch.
pub const HOST_BOTS_OP: &str = "host-bots";
/// A look at a skwod's bots that failed is made again after this long.
const BOTS_RETRY_MS: i64 = 5_000;
const BOTS_UNREAD: &str = "the skwod's bots could not be read just now";

/// Did a look at the bots fail without an answer (as opposed to "there are none")?
fn bots_unread(e: &EngineError) -> bool {
    matches!(e, EngineError::Protocol(BOTS_UNREAD)) || super::refused_or_unknown(e).is_none()
}

/// A skwod's bots are fetched at most this often unless asked explicitly.
const BOTS_SYNC_GAP_MS: i64 = 30_000;
/// A signed record dated further ahead than this is refused.
const SKEW_MS: i64 = 10 * 60 * 1000;
/// Bots kept per map, at most.
const MAX_BOTS: usize = 2048;
/// Kind of the system row shown in a channel before a bot is first keyed there.
pub const BOT_ADDED_EVENT: &str = "bot_added";
/// Bots remembered per skwod from the host's hints, at most.
const MAX_KNOWN_PER_SERVER: usize = 256;

/// A bot approval this device verified.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct VerifiedApproval {
    pub server_id: String,
    pub creator_id: String,
    pub creator_device: String,
    pub bot_identity_key: Vec<u8>,
    pub channels: Vec<String>,
    pub permissions: u32,
    pub seq: u64,
}

/// A setup this device started as the creator (the code never left it).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct PendingSetup {
    pub server_id: String,
    pub code: String,
    pub channels: Vec<String>,
    pub permissions: u32,
}

/// The bot's own pins (only on a `skwod-bot` device).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BotSelf {
    pub server_id: String,
    pub bot_id: String,
    pub creator_id: String,
    pub creator_device: String,
    pub creator_identity_key: Vec<u8>,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct BotsState {
    /// bot id → its newest verified approval.
    pub(super) approvals: BTreeMap<String, VerifiedApproval>,
    /// bot id → the highest approval seq ever seen (kept after the bot is gone). Since build 78
    /// a mirror of [`BotBounds::seqs`] for older builds; every check reads those.
    pub(super) max_seq: BTreeMap<String, u64>,
    /// server id → (seq, enabled) of the newest valid `bots` owner statement.
    pub(super) statements: BTreeMap<String, (u64, bool)>,
    /// server id → users the host listed or flagged as bots there. Never roster members.
    pub(super) known: BTreeMap<String, BTreeSet<String>>,
    /// bot id → a setup started here (creator side).
    pub(super) pending: BTreeMap<String, PendingSetup>,
    /// On a bot device: its own pins.
    pub(super) me: Option<BotSelf>,
    /// server id → last sync (memory only).
    #[serde(skip)]
    pub(super) synced_at: BTreeMap<String, i64>,
    /// Skwods whose last look failed, and when: asked again after [`BOTS_RETRY_MS`].
    #[serde(skip)]
    pub(super) failed_at: BTreeMap<String, i64>,
    /// This session told the host this app understands bots (memory only).
    #[serde(skip)]
    pub(super) caps_sent: bool,
    /// (server id, bot id) → the approval seq a valid `bot-removed` statement from that skwod's
    /// pinned owner named: that bot's approvals there are refused from then on, whatever the host
    /// lists. Persisted in [`SECTION_BOTS_REMOVED`] (skipped here: the `0xAA` layout is frozen).
    #[serde(skip)]
    pub(super) removed: BTreeMap<(String, String), u64>,
    /// Bots gone, and since when ([`GoneBots`]). Persisted in [`SECTION_BOTS_GONE`].
    #[serde(skip)]
    pub(super) gone: GoneBots,
    /// Which skwod each replay record belongs to, and each skwod's floor ([`BotBounds`]).
    /// Persisted in [`SECTION_BOTS_BOUNDS`].
    #[serde(skip)]
    pub(super) bounds: BotBounds,
    /// A stored section that would not decode (a damaged or future layout): kept as it was and
    /// written back unchanged, and while it is, no bot is trusted on this device (fail closed:
    /// the seqs that stop replays are in there).
    #[serde(skip)]
    pub(super) undecodable: Vec<(u8, Vec<u8>)>,
}

impl BotsState {
    /// The sections to store: `(tag, body)`. A section that did not decode is written back as
    /// it was read.
    pub(super) fn export(&self) -> Vec<(u8, Vec<u8>)> {
        let kept = |tag: u8| self.undecodable.iter().find(|(t, _)| *t == tag).map(|(_, b)| b.clone());
        let main = kept(SECTION_BOTS).unwrap_or_else(|| postcard::to_stdvec(self).expect("engine state serialization is infallible"));
        let removed = kept(SECTION_BOTS_REMOVED).unwrap_or_else(|| postcard::to_stdvec(&self.removed).expect("engine state serialization is infallible"));
        let gone = kept(SECTION_BOTS_GONE).unwrap_or_else(|| postcard::to_stdvec(&self.gone).expect("engine state serialization is infallible"));
        let bounds = kept(SECTION_BOTS_BOUNDS).unwrap_or_else(|| postcard::to_stdvec(&self.bounds).expect("engine state serialization is infallible"));
        vec![(SECTION_BOTS, main), (SECTION_BOTS_REMOVED, removed), (SECTION_BOTS_GONE, gone), (SECTION_BOTS_BOUNDS, bounds)]
    }

    /// Read both sections. Absent: nothing known yet. Present but not decodable: never reset to
    /// nothing (that would forget the seqs that stop replays); kept raw, and bots fail closed.
    pub(super) fn import(main: Option<&[u8]>, removed: Option<&[u8]>, gone: Option<&[u8]>, bounds: Option<&[u8]>) -> Self {
        let mut out = Self::default();
        match main.map(postcard::from_bytes::<BotsState>) {
            None => {}
            Some(Ok(s)) => out = s,
            Some(Err(_)) => out.undecodable.push((SECTION_BOTS, main.unwrap_or_default().to_vec())),
        }
        match removed.map(postcard::from_bytes::<BTreeMap<(String, String), u64>>) {
            None => {}
            Some(Ok(r)) => out.removed = r,
            Some(Err(_)) => out.undecodable.push((SECTION_BOTS_REMOVED, removed.unwrap_or_default().to_vec())),
        }
        // Absent (a state from before build 77): no bot known gone since a time.
        match gone.map(postcard::from_bytes::<GoneBots>) {
            None => {}
            Some(Ok(g)) => out.gone = g,
            Some(Err(_)) => {
                out.undecodable.push((SECTION_BOTS_GONE, gone.unwrap_or_default().to_vec()));
                out.gone.unknown_since = Some(now_ms() as i64);
            }
        }
        // A removal with no time (stored before build 77): its floor is now, the first load
        // that knows of floors, and is stored from then on — an approval signed before it, or
        // replayed from before it, is never taken.
        let now = now_ms() as i64;
        for (server, bot) in out.removed.keys() {
            if !out.gone.owner.get(server).is_some_and(|m| m.contains_key(bot)) {
                out.gone.note_owner(server, bot, now);
            }
        }
        // Absent (a state from before build 78): every record is kept, and each is put under
        // the skwod the rest of the state names for it. Nothing is dropped here: a skwod never
        // held more than the old shared cap, which is the per-skwod cap now.
        match bounds.map(postcard::from_bytes::<BotBounds>) {
            None => {}
            Some(Ok(b)) => out.bounds = b,
            Some(Err(_)) => out.undecodable.push((SECTION_BOTS_BOUNDS, bounds.unwrap_or_default().to_vec())),
        }
        out.attribute_seqs();
        out
    }

    /// The highest of `bot`'s records over every skwod, unattributed ones included.
    fn highest(&self, bot: &str) -> Option<u64> {
        let tied = self.bounds.seqs.iter().filter(|((_, b), _)| b == bot).map(|(_, q)| *q).max();
        tied.into_iter().chain(self.bounds.orphans.get(bot).copied()).max()
    }

    /// Keep the frozen section's mirror of `bot` current.
    fn mirror(&mut self, bot: &str) {
        match self.highest(bot) {
            Some(q) => {
                self.max_seq.insert(bot.to_string(), q);
            }
            None => {
                self.max_seq.remove(bot);
            }
        }
    }

    /// Bring the frozen section's `max_seq` in. A value higher than anything recorded here (every
    /// value of a state from before build 78, or one an older build raised since) is kept
    /// unattributed: it counts in every skwod and is never dropped. No guess is made about which
    /// skwod it belonged to (a host's hint must never choose that). Nothing is lost.
    fn attribute_seqs(&mut self) {
        let legacy: Vec<(String, u64)> = self.max_seq.iter().map(|(b, q)| (b.clone(), *q)).collect();
        for (bot, seq) in legacy {
            if self.highest(&bot).is_some_and(|h| h >= seq) {
                continue;
            }
            let o = self.bounds.orphans.entry(bot).or_insert(seq);
            *o = (*o).max(seq);
        }
        let bots: BTreeSet<String> = self.bounds.seqs.keys().map(|(_, b)| b.clone()).chain(self.bounds.orphans.keys().cloned()).collect();
        for bot in bots {
            self.mirror(&bot);
        }
    }

    /// `bot`'s replay record in `server`: its own there, or an unattributed one. A readout only:
    /// every check uses [`Self::bound_of`].
    #[cfg(test)]
    pub(super) fn seq_of(&self, server: &str, bot: &str) -> Option<u64> {
        self.bounds.seqs.get(&(server.to_string(), bot.to_string())).copied().into_iter().chain(self.bounds.orphans.get(bot).copied()).max()
    }

    /// Is `bot`'s replay record in `server` one that is never dropped:
    /// - the bot of this very device;
    /// - a bot with a live approval verified here (anchored under its creator's device);
    /// - one the skwod's pinned owner removed (owner-signed);
    /// - one the host stopped listing that is still on record as gone there;
    /// - one whose seq is beyond this device's clock (plus skew): dropping it could only leave a
    ///   floor below it, which would let it be replayed.
    fn seq_protected(&self, server: &str, bot: &str, seq: u64) -> bool {
        self.me.as_ref().is_some_and(|me| me.bot_id == bot && me.server_id == server)
            || self.approvals.get(bot).is_some_and(|a| a.server_id == server)
            || self.removed.contains_key(&(server.to_string(), bot.to_string()))
            || [&self.gone.owner, &self.gone.host].iter().any(|m| m.get(server).is_some_and(|m| m.contains_key(bot)))
            || seq > (now_ms() as i64 + SKEW_MS) as u64
    }

    /// An approval with `seq` for `bot` of `server` verified: its record there only ever grows,
    /// and `server` is kept in bounds.
    pub(super) fn note_seq(&mut self, server: &str, bot: &str, seq: u64) {
        let e = self.bounds.seqs.entry((server.to_string(), bot.to_string())).or_insert(seq);
        *e = (*e).max(seq);
        self.mirror(bot);
        self.bound_server(server);
    }

    /// The bound every replay check uses for `bot` of `server`, the max of every one that
    /// applies: its record there and any unattributed record; with no record there, the
    /// unattributed record and the skwod's floor (records only drop below the floor).
    pub(super) fn bound_of(&self, server: &str, bot: &str) -> u64 {
        let orphan = self.bounds.orphans.get(bot).copied().unwrap_or(0);
        match self.bounds.seqs.get(&(server.to_string(), bot.to_string())) {
            Some(r) => (*r).max(orphan),
            None => orphan.max(self.bounds.seq_floor.get(server).copied().unwrap_or(0)),
        }
    }

    /// A newly seen approval with `seq` for `bot` of `server` is not a replay: strictly above
    /// [`Self::bound_of`].
    pub(super) fn seq_is_new(&self, server: &str, bot: &str, seq: u64) -> bool {
        seq > self.bound_of(server, bot)
    }

    /// Keep `server`'s records in bounds, never touching another skwod's.
    ///
    /// - `approvals`: at most [`MAX_BOTS`]; the lowest seq goes first (fail closed: that bot is
    ///   keyed by no one here until a newer approval verifies; its replay record stays).
    /// - replay records: at most [`MAX_BOTS`]; protected ones ([`Self::seq_protected`]) never
    ///   go; of the rest the lowest seq goes first and the skwod's floor rises to it.
    /// - `pending` (setups this device started) and `known` (the host's hints): at most
    ///   [`MAX_BOTS`] and [`MAX_KNOWN_PER_SERVER`]; a hint for a bot verified or set up here is
    ///   never the one dropped.
    pub(super) fn bound_server(&mut self, server: &str) {
        let mut mine: Vec<(u64, String)> = self.approvals.iter().filter(|(_, a)| a.server_id == server).map(|(b, a)| (a.seq, b.clone())).collect();
        if mine.len() > MAX_BOTS {
            mine.sort();
            for (_, bot) in mine.iter().take(mine.len() - MAX_BOTS) {
                self.approvals.remove(bot);
            }
        }
        let in_server: Vec<(u64, String)> = self.bounds.seqs.iter().filter(|((s, _), _)| s == server).map(|((_, b), q)| (*q, b.clone())).collect();
        if in_server.len() > MAX_BOTS {
            let over = in_server.len() - MAX_BOTS;
            let mut droppable: Vec<(u64, String)> = in_server.into_iter().filter(|(q, b)| !self.seq_protected(server, b, *q)).collect();
            droppable.sort();
            for (seq, bot) in droppable.into_iter().take(over) {
                self.bounds.seqs.remove(&(server.to_string(), bot.clone()));
                let f = self.bounds.seq_floor.entry(server.to_string()).or_insert(seq);
                *f = (*f).max(seq);
                self.mirror(&bot);
            }
        }
        let pending: Vec<String> = self.pending.iter().filter(|(_, p)| p.server_id == server).map(|(b, _)| b.clone()).collect();
        for bot in pending.iter().take(pending.len().saturating_sub(MAX_BOTS)) {
            self.pending.remove(bot);
        }
        if let Some(set) = self.known.get(server) {
            let over = set.len().saturating_sub(MAX_KNOWN_PER_SERVER);
            let drop: Vec<String> = set
                .iter()
                .filter(|b| self.approvals.get(*b).is_none_or(|a| a.server_id != server) && self.pending.get(*b).is_none_or(|p| p.server_id != server))
                .take(over)
                .cloned()
                .collect();
            if let Some(set) = self.known.get_mut(server) {
                for b in drop {
                    set.remove(&b);
                }
            }
        }
    }

    /// Remember `bot` as a bot of `server` (set up or approved here), within bounds.
    pub(super) fn note_known(&mut self, server: &str, bot: &str) {
        self.known.entry(server.to_string()).or_default().insert(bot.to_string());
        self.bound_server(server);
    }

    /// A stored section did not decode: trust no bot.
    pub(super) fn locked(&self) -> bool {
        !self.undecodable.is_empty()
    }
}

/// What the app shows about one bot (`list_bots`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotView {
    pub bot_id: String,
    pub username: String,
    pub creator_id: String,
    pub created_at: i64,
    pub registered: bool,
    pub setup_pending: bool,
    /// Channels and permissions of the approval this device verified (empty: none yet).
    pub channels: Vec<String>,
    pub permissions: u32,
    /// The approval verified here under a trusted device of the creator.
    pub approved: bool,
    /// Short fingerprint of the bot device's key: of the APPROVED key once approved
    /// (`fingerprint_verified`), else of the key the host lists (unverified).
    pub fingerprint: Option<String>,
    pub fingerprint_verified: bool,
    pub last_seen_at: Option<i64>,
    /// This device started the setup and still holds its code.
    pub setup_here: bool,
}

/// The three switches as this device sees them (`bots_state`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotsAvailability {
    /// The host serves bots at all (`false` also on a host from before bots).
    pub host_supports: bool,
    pub host_enabled: bool,
    /// The host's switch is set by `SKWOD_BOTS` (the app cannot change it).
    pub host_forced: bool,
    /// A valid `bots` statement from the pinned owner says on.
    pub skwod_enabled: bool,
    /// This account is the skwod's pinned owner.
    pub is_owner: bool,
    /// So this account may create a bot now.
    pub can_create: bool,
}

/// A setup just started: the code to type into `skwod-bot init` (shown once).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotSetupInfo {
    pub bot_id: String,
    pub username: String,
    pub code: String,
    pub expires_at: i64,
}

fn b64(v: &serde_json::Value) -> Option<Vec<u8>> {
    v.as_str().filter(|s| s.len() <= 400).and_then(|s| B64.decode(s).ok())
}

impl Engine {
    // ---- who is a bot ----

    /// Does this device know `user_id` as a bot of `server_id` (listed or flagged by the host)?
    pub fn is_known_bot(&self, server_id: &str, user_id: &str) -> bool {
        self.bots.known.get(server_id).is_some_and(|s| s.contains(user_id)) || self.bots.approvals.get(user_id).is_some_and(|a| a.server_id == server_id)
    }

    /// Is `user_id` PROVEN a bot of `server_id`: an approval this device verified under a
    /// trusted device of its creator. The host's word (a listing, a flag) is only a hint
    /// ([`Self::is_known_bot`]): it never takes anyone off a roster or out of an approval.
    pub fn is_proven_bot(&self, server_id: &str, user_id: &str) -> bool {
        self.bots.approvals.get(user_id).is_some_and(|a| a.server_id == server_id)
    }

    /// The host flagged `user_id` as a bot in a member-device listing.
    pub(super) fn note_flagged_bot(&mut self, server_id: Option<&str>, user_id: &str) {
        match server_id {
            Some(s) => {
                let set = self.bots.known.entry(s.to_string()).or_default();
                if set.len() < MAX_KNOWN_PER_SERVER {
                    set.insert(user_id.to_string());
                }
            }
            None => {
                // A listing without a server (a per-user one): remembered under every server we
                // already know the bot from, else nowhere (it is only a hint).
            }
        }
    }

    /// Bots of `server_id` whose approval this device verified (the "BOT" label is shown for
    /// these, and for nobody on the host's word alone).
    pub fn verified_bots(&self, server_id: &str) -> Vec<String> {
        self.bots.approvals.iter().filter(|(_, a)| a.server_id == server_id).map(|(b, _)| b.clone()).collect()
    }

    /// Is a valid `bots` statement from the pinned owner of `server_id` held, saying on?
    pub fn bots_enabled_here(&self, server_id: &str) -> bool {
        self.bots.statements.get(server_id).is_some_and(|(_, on)| *on)
    }

    /// A verified approval of `bot` for `server_id` that covers `channel_id`, under an enabling
    /// statement, by a creator on this device's roster. (No reader or key check: see
    /// [`Self::bot_gate`].)
    pub(super) fn bot_covers(&self, server_id: &str, channel_id: &str, bot: &str) -> Option<&VerifiedApproval> {
        if !self.bots_enabled_here(server_id) {
            return None;
        }
        if self.bots.locked() || self.bots.removed.contains_key(&(server_id.to_string(), bot.to_string())) {
            return None;
        }
        let a = self.bots.approvals.get(bot)?;
        (a.server_id == server_id
            && a.channels.binary_search_by(|c| c.as_str().cmp(channel_id)).is_ok()
            && a.permissions & cbot::BOT_READ != 0
            && self.accepted_member(server_id, &a.creator_id)
            && !self.is_proven_bot(server_id, &a.creator_id))
        .then_some(a)
    }

    /// THE gate for keying a bot device: see the module notes. `readers` are the users the host
    /// lists as readers of `channel_id` now.
    pub(super) fn bot_gate(&self, server_id: &str, channel_id: &str, device: &DeviceAddress, readers: &BTreeSet<String>) -> bool {
        let Some(a) = self.bot_covers(server_id, channel_id, &device.user_id) else { return false };
        // Our own bot: `readers` leaves this very device out, so a maker with one device is not
        // in it. Only our own key for a channel we are in is ever handed out here.
        let creator_reads = readers.contains(&a.creator_id) || self.user_id.as_ref() == Some(&a.creator_id);
        creator_reads && self.pinned_identity(device).as_deref() == Some(a.bot_identity_key.as_slice())
    }

    /// May `sender` (a bot device) write in `channel_id`: its approval covers the channel and its
    /// key is the approved one.
    pub(super) fn bot_may_speak(&self, server_id: &str, channel_id: &str, sender: &DeviceAddress) -> bool {
        self.bot_covers(server_id, channel_id, &sender.user_id)
            .is_some_and(|a| a.permissions & cbot::BOT_SEND != 0 && self.pinned_identity(sender).as_deref() == Some(a.bot_identity_key.as_slice()))
    }

    /// A row (message or tombstone) in `channel_id` by `author` from `device` is shown: an
    /// accepted member's, or a bot's whose approval covers the channel with Send, from the
    /// device whose key the approval names.
    pub(super) fn accepted_row_author(&self, server_id: &str, channel_id: &str, author: &str, device: Option<&str>) -> bool {
        if self.accepted_member(server_id, author) {
            return true;
        }
        let Some(device) = device else { return false };
        self.bot_may_speak(server_id, channel_id, &DeviceAddress::new(author, device))
    }

    /// A reaction in `channel_id` by `user` is shown: an accepted member's, or a bot's whose
    /// approval covers the channel with Add Reactions.
    pub(super) fn accepted_reactor(&self, server_id: &str, channel_id: &str, user: &str) -> bool {
        self.accepted_member(server_id, user) || self.bot_covers(server_id, channel_id, user).is_some_and(|a| a.permissions & cbot::BOT_REACT != 0)
    }

    /// Of `devices` (who is to be told about a clear or deletion in `channel_id`), leave out the
    /// devices of bots that may not read it.
    pub(super) fn without_unscoped_bots(&self, server_id: &str, channel_id: &str, devices: Vec<DeviceAddress>) -> Vec<DeviceAddress> {
        devices
            .into_iter()
            .filter(|d| self.accepted_member(server_id, &d.user_id) || !self.is_known_bot(server_id, &d.user_id) || self.bot_covers(server_id, channel_id, &d.user_id).is_some())
            .collect()
    }

    /// Does any holder of our key for `scope` (in `server_id`) fail the gates now? Holders who
    /// are not on the roster can only be bots (or someone removed, whom the roster check
    /// already rotates away from).
    pub(super) fn bot_holder_revoked(&self, server_id: &str, channel_id: &str, scope: &str, readers: &BTreeSet<String>) -> bool {
        let local = self.user_id.clone().unwrap_or_default();
        self.send_keys.get(scope).is_some_and(|k| {
            k.holders.iter().any(|d| d.user_id != local && !self.accepted_member(server_id, &d.user_id) && !self.bot_gate(server_id, channel_id, d, readers))
        })
    }

    /// Tell the host, once per run, that this app understands bot accounts: only then does it
    /// list them (an older app's first look must never take a bot into its baseline). Errors
    /// are ignored (an older host has no such route, and lists no bots either).
    pub(super) async fn ensure_bot_capability(&mut self) {
        if self.bots.caps_sent {
            return;
        }
        // The whole list: the host replaces what the session said before (`dm_calls` too).
        match self.api.put("/api/auth/capabilities", serde_json::json!({ "capabilities": self.capability_list() })).await {
            Ok(_) | Err(ClientError::Status { status: 404, .. }) => self.bots.caps_sent = true,
            Err(_) => {}
        }
    }

    /// The maker of `bot`, per its verified approval.
    pub(super) fn bots_creator(&self, bot: &str) -> Option<String> {
        self.bots.approvals.get(bot).map(|a| a.creator_id.clone())
    }

    /// Remember the users a member-device listing of `server_id` flags as bots.
    pub(super) fn note_bot_flags(&mut self, server_id: &str, devices: &serde_json::Value) {
        let flagged: Vec<String> = devices
            .as_array()
            .into_iter()
            .flatten()
            .take(MAX_SERVER_ARRAY)
            .filter(|d| d["bot"].as_bool() == Some(true))
            .filter_map(|d| d["user_id"].as_str().map(str::to_string))
            .collect();
        for user in flagged {
            self.note_flagged_bot(Some(server_id), &user);
        }
    }

    /// A sender key from `sender` in `channel_id`, from someone off the roster: a bot allowed to
    /// write there?
    pub(super) async fn bot_speaker(&mut self, channel_id: &str, sender: &DeviceAddress) -> Option<bool> {
        let server_id = match self.channel_server(channel_id).await {
            Ok(s) => s,
            Err(e) => return super::refused_or_unknown(&e),
        };
        let mut unknown = false;
        if !self.is_known_bot(&server_id, &sender.user_id) {
            unknown = self.sync_bots(&server_id, false).await.is_err_and(|e| bots_unread(&e));
        }
        // Its approval may be newer than what was read: look again (at most every 5 seconds).
        if self.is_known_bot(&server_id, &sender.user_id) && !self.bot_may_speak(&server_id, channel_id, sender) {
            unknown = self.sync_bots_soon(&server_id).await.is_err_and(|e| bots_unread(&e));
        }
        match self.bot_may_speak(&server_id, channel_id, sender) {
            true => Some(true),
            false => (!unknown).then_some(false),
        }
    }

    // ---- reading what the host serves ----

    /// Fetch `server_id`'s `bots` statement and bots, and verify every approval. `force`: now;
    /// else at most every 30 seconds. An older host (404) has no bots: nothing is admitted.
    /// After a failed look the next unforced ones fail too, for a few seconds.
    pub async fn sync_bots(&mut self, server_id: &str, force: bool) -> Result<Vec<BotView>, EngineError> {
        let now = now_ms() as i64;
        if !force && self.bots.failed_at.get(server_id).is_some_and(|t| (0..BOTS_RETRY_MS).contains(&(now - t))) {
            return Err(EngineError::Protocol(BOTS_UNREAD));
        }
        let r = self.read_bots(server_id, force || self.bots.failed_at.contains_key(server_id), now).await;
        match &r {
            Err(EngineError::Client(e)) if super::worth_asking_again(e) => self.bots.failed_at.insert(server_id.to_string(), now),
            _ => self.bots.failed_at.remove(server_id),
        };
        r
    }

    async fn read_bots(&mut self, server_id: &str, force: bool, now: i64) -> Result<Vec<BotView>, EngineError> {
        if !force && self.bots.synced_at.get(server_id).is_some_and(|t| now - t < BOTS_SYNC_GAP_MS) {
            return Ok(Vec::new());
        }
        self.bots.synced_at.insert(server_id.to_string(), now);
        // The owner's statement.
        for kind in [cbot::STATEMENT_BOTS, cbot::STATEMENT_BOT_REMOVED] {
        match self.api.get(&format!("/api/servers/{}/statements?kind={}", enc(server_id), kind)).await {
            Ok(v) => {
                self.reconfirm_owner(server_id).await;
                let rows: Vec<serde_json::Value> = v["statements"].as_array().into_iter().flatten().take(MAX_SERVER_ARRAY).cloned().collect();
                if self.apply_bots_statements(server_id, &rows) {
                    if let Some(owner) = self.trusted_owner(server_id).cloned() {
                        let _ = self.refresh_devices_of(&owner).await;
                        self.apply_bots_statements(server_id, &rows);
                    }
                }
                self.pq_cosign_own_statements(server_id, &rows).await;
            }
            Err(ClientError::Status { status: 404, .. }) => {}
            Err(e) => return Err(e.into()),
        }
        }
        let v = match self.api.get(&format!("/api/servers/{}/bots", enc(server_id))).await {
            Ok(v) => v,
            Err(ClientError::Status { status: 404, .. }) => {
                self.bots.approvals.retain(|_, a| a.server_id != server_id);
                return Ok(Vec::new());
            }
            Err(e) => return Err(e.into()),
        };
        let _ = self.ensure_roster(server_id).await;
        let rows: Vec<serde_json::Value> = v["bots"].as_array().into_iter().flatten().take(MAX_SERVER_ARRAY).cloned().collect();
        let listed: BTreeSet<String> = rows.iter().filter_map(|r| r["bot_id"].as_str().map(str::to_string)).collect();
        // A bot the host no longer lists is gone: its approval goes, its highest seq stays, and
        // keys it held rotate (`forget_gone_bot`; the roster is left alone: no owner said so).
        let gone: Vec<String> = self.bots.approvals.iter().filter(|(b, a)| a.server_id == server_id && !listed.contains(*b)).map(|(b, _)| b.clone()).collect();
        self.bots.approvals.retain(|b, a| a.server_id != server_id || listed.contains(b));
        for bot in &gone {
            self.forget_gone_bot(server_id, bot, None);
        }
        // The hint set is rebuilt from this listing and the verified approvals (bounded per
        // skwod), so a bot the host no longer lists stops being treated as one.
        self.rebuild_known(server_id, &listed);
        let mut views = Vec::new();
        for r in &rows {
            let Some(bot) = r["bot_id"].as_str() else { continue };
            let Some(creator) = r["creator_id"].as_str() else { continue };
            if r["approval"].is_object() && !self.verify_listed_approval(server_id, bot, creator, &r["approval"]) {
                let _ = self.refresh_devices_of(creator).await;
                let _ = self.refresh_devices_of(bot).await;
                self.verify_listed_approval(server_id, bot, creator, &r["approval"]);
            }
            if creator == self.user_id.as_deref().unwrap_or_default() && r["approval"].is_object() {
                self.pq_cosign_own_bot_approval(server_id, bot, creator, &r["approval"]).await;
            }
            let fp = self.bot_fingerprint_of(bot, b64(&r["identity_key"]));
            let a = self.bots.approvals.get(bot);
            views.push(BotView {
                bot_id: bot.to_string(),
                username: r["username"].as_str().unwrap_or_default().to_string(),
                creator_id: creator.to_string(),
                created_at: r["created_at"].as_i64().unwrap_or_default(),
                registered: r["registered"].as_bool().unwrap_or(false),
                setup_pending: r["setup_pending"].as_bool().unwrap_or(false),
                channels: a.map(|a| a.channels.clone()).unwrap_or_default(),
                permissions: a.map_or(0, |a| a.permissions),
                approved: a.is_some(),
                // From the key this device verified in the approval; before that, the host's
                // claim, marked unverified.
                fingerprint: fp.0,
                fingerprint_verified: fp.1,
                last_seen_at: r["last_seen_at"].as_i64(),
                setup_here: self.bots.pending.contains_key(bot),
            });
        }
        self.bots.bound_server(server_id);
        Ok(views)
    }

    /// The hint set of `server_id`'s bots, rebuilt from the host's latest listing and the
    /// approvals verified here, at most [`MAX_KNOWN_PER_SERVER`].
    pub(super) fn rebuild_known(&mut self, server_id: &str, listed: &BTreeSet<String>) {
        let mut known: BTreeSet<String> = self.bots.approvals.iter().filter(|(_, a)| a.server_id == server_id).map(|(b, _)| b.clone()).collect();
        for b in listed {
            if known.len() >= MAX_KNOWN_PER_SERVER {
                break;
            }
            known.insert(b.clone());
        }
        self.bots.known.insert(server_id.to_string(), known);
    }

    /// The fingerprint to show for `bot`, and whether it is verified: of the approved key once
    /// an approval verified here, else of `host_key` (the host's claim, unverified).
    pub(super) fn bot_fingerprint_of(&self, bot: &str, host_key: Option<Vec<u8>>) -> (Option<String>, bool) {
        match self.bots.approvals.get(bot) {
            Some(a) => (Some(cbot::bot_fingerprint(&a.bot_identity_key)), true),
            None => (host_key.map(|k| cbot::bot_fingerprint(&k)), false),
        }
    }

    /// Read the skwod's bots again unless that was done in the last 5 seconds: for a bot the
    /// host lists that this device has no verified approval for yet (just approved, say).
    pub(super) async fn sync_bots_soon(&mut self, server_id: &str) -> Result<(), EngineError> {
        if self.bots.synced_at.get(server_id).is_none_or(|t| now_ms() as i64 - t >= 5_000) {
            return self.sync_bots(server_id, true).await.map(|_| ());
        }
        match self.bots.failed_at.contains_key(server_id) {
            true => Err(EngineError::Protocol(BOTS_UNREAD)),
            false => Ok(()),
        }
    }

    /// Take the newest valid `bots` statement of `rows`. Returns whether one named an owner
    /// device this device does not know yet.
    pub(super) fn apply_bots_statements(&mut self, server_id: &str, rows: &[serde_json::Value]) -> bool {
        let Some(owner) = self.trusted_owner(server_id).cloned() else { return false };
        let mut unknown = false;
        for v in rows {
            let Some(st) = (|| {
                Some(OwnerStatement {
                    v: u8::try_from(v["v"].as_u64()?).ok()?,
                    kind: v["kind"].as_str()?.to_string(),
                    server_id: v["server_id"].as_str()?.to_string(),
                    object: v["object"].as_str()?.to_string(),
                    body: v["body"].as_str()?.to_string(),
                    seq: v["seq"].as_u64()?,
                    at: v["at"].as_i64()?,
                    device_id: v["device_id"].as_str()?.to_string(),
                })
            })() else {
                continue;
            };
            let Some(sig) = b64(&v["signature"]) else { continue };
            if st.server_id != server_id || st.at > now_ms() as i64 + SKEW_MS {
                continue;
            }
            // The owner removed a bot: refused for good on this device.
            if st.kind == cbot::STATEMENT_BOT_REMOVED {
                let (Some(seq), true) = (cbot::parse_bot_removed_body(&st.body), !st.object.is_empty() && st.object.len() <= 128) else { continue };
                if self.bots.removed.get(&(server_id.to_string(), st.object.clone())).is_some_and(|s| *s >= seq) {
                    continue;
                }
                let Some(identity) = self.approver_identity(&owner, &st.device_id) else {
                    unknown = true;
                    continue;
                };
                if self.pq_statement_ok(&st, &identity, &sig, v) {
                    self.note_bot_removed(server_id, &st.object, seq, st.at);
                }
                continue;
            }
            if st.kind != cbot::STATEMENT_BOTS || !st.object.is_empty() {
                continue;
            }
            let Some(on) = cbot::parse_bots_body(&st.body) else { continue };
            if self.bots.statements.get(server_id).is_some_and(|(seq, _)| *seq >= st.seq) {
                continue;
            }
            let Some(identity) = self.approver_identity(&owner, &st.device_id) else {
                unknown = true;
                continue;
            };
            if self.pq_statement_ok(&st, &identity, &sig, v) {
                self.bots.statements.insert(server_id.to_string(), (st.seq, on));
            }
        }
        unknown
    }

    /// A bot removed by the skwod's owner (a valid statement): its approval goes, keys it held
    /// rotate, and no approval for it is ever taken again here.
    /// `at`: the statement's own time.
    ///
    /// Never evicted (build 77): before, the newest `MAX_BOTS` removals over every skwod were
    /// kept, so churn in one skwod could push out another's and its old approval verified again.
    /// It only grows by the owners' own signed statements.
    pub(super) fn note_bot_removed(&mut self, server_id: &str, bot: &str, seq: u64, at: i64) {
        let entry = self.bots.removed.entry((server_id.to_string(), bot.to_string())).or_insert(seq);
        *entry = (*entry).max(seq);
        if self.bots.approvals.get(bot).is_some_and(|a| a.server_id == server_id) {
            self.bots.approvals.remove(bot);
        }
        self.forget_gone_bot(server_id, bot, Some(at));
    }

    /// A bot of `server_id` is gone: the host stopped listing it after this device had
    /// verified it (`owner_at` None), or the skwod's pinned owner signed its removal at
    /// `owner_at`. Every key it held rotates either way, and the time is kept ([`GoneBots`]): no
    /// member approval signed until then lets that id in, and after an owner's removal only the
    /// pinned owner's later one does (`apply_approvals`).
    ///
    /// Only the owner's signed word takes an id out of the roster's lists: a bot approval is
    /// signed by any member, and with the host that is enough to name a real person waiting to
    /// be let in as a "bot" — which must not make them disappear from "Waiting to join" (they stay
    /// held, with the notice, and the app labels the entry a bot). Even then it is only no longer
    /// waiting and cleared for no key: an id that was only ever held was never a member and gets
    /// no `removed_at`. A person on the roster is never touched on a bot's account.
    pub(super) fn forget_gone_bot(&mut self, server_id: &str, bot: &str, owner_at: Option<i64>) {
        // The time is kept whoever the id is: it only ever refuses approvals from before (a
        // member is not touched by it, and one removed later still needs an approval after).
        match owner_at {
            Some(at) => self.bots.gone.note_owner(server_id, bot, at),
            None => self.bots.gone.note_host(server_id, bot, now_ms() as i64),
        }
        if !self.rosters.get(server_id).is_some_and(|r| r.members.contains(bot)) {
            // Whatever said so: none of its devices is cleared for a key any more, and nobody is
            // on record as having let it in — so a later admission is shown ("member_joined")
            // again. On the owner's word it is no longer waiting either.
            if let Some(roster) = self.rosters.get_mut(server_id) {
                roster.approved_by.remove(bot);
                for devices in roster.cleared.values_mut() {
                    devices.retain(|d| d.user_id != bot);
                }
                if owner_at.is_some() {
                    roster.held.remove(bot);
                }
            }
        }
        self.mark_bot_scopes_stale(server_id, Some(bot));
    }

    /// Verify one listed approval and keep it if it is the newest. `false` if it could not be
    /// verified (the caller may refresh devices and try once more).
    pub(super) fn verify_listed_approval(&mut self, server_id: &str, bot: &str, creator: &str, v: &serde_json::Value) -> bool {
        let parsed = (|| {
            let channels: Vec<String> = v["channel_ids"].as_array()?.iter().take(cbot::MAX_BOT_CHANNELS + 1).map(|c| c.as_str().map(str::to_string)).collect::<Option<_>>()?;
            Some(BotApproval {
                v: u8::try_from(v["v"].as_u64()?).ok()?,
                server_id: server_id.to_string(),
                bot_user_id: bot.to_string(),
                creator_user_id: creator.to_string(),
                bot_identity_key: b64(&v["bot_identity_key"])?,
                channel_ids: channels,
                permissions: u32::try_from(v["permissions"].as_u64()?).ok()?,
                seq: v["seq"].as_u64()?,
                at: v["at"].as_i64()?,
                device_id: v["device_id"].as_str()?.to_string(),
            })
        })();
        let (Some(a), Some(sig)) = (parsed, b64(&v["signature"])) else { return true };
        // A bot the skwod's owner removed (signed statement): never again, whatever is listed.
        if self.bots.locked() || self.bots.removed.contains_key(&(server_id.to_string(), bot.to_string())) {
            return true;
        }
        // Only a STRICTLY newer approval than any seen is taken: one the host stopped listing
        // (the bot removed) cannot be brought back by listing it again.
        // A dropped record (to stay in bounds) leaves the skwod's floor: fail closed. A seq
        // beyond this device's clock is refused like a time beyond it: an honest creator's seq is
        // its clock (or its last seq plus one), and a far-future one would outlive every floor.
        let ahead = (now_ms() as i64 + SKEW_MS) as u64;
        if !self.bots.seq_is_new(server_id, bot, a.seq) || a.at > now_ms() as i64 + SKEW_MS || a.seq > ahead {
            return true;
        }
        // An approval never turns someone this device already accepts as a PERSON into a bot:
        // not a roster member, not the pinned owner, not this account. (Any member can sign an
        // approval; only the host's register flow makes bot accounts, and a host is not trusted
        // with that either.)
        if self.user_id.as_deref() == Some(bot)
            || self.trusted_owner(server_id).is_some_and(|o| o == bot)
            || self.rosters.get(server_id).is_some_and(|r| r.members.contains(bot))
        {
            return true;
        }
        // The account's one device must be pinned here under exactly the approved key.
        match self.contacts.get(bot) {
            Some(c) if c.live.len() == 1 && c.live.iter().all(|d| c.vouched.get(d) == Some(&a.bot_identity_key)) => {}
            Some(c) if !c.live.is_empty() => return true,
            _ => return false, // not met yet: the caller reads the bot's devices and tries again
        }
        // The creator is a person on this device's roster (never another bot), and the signing
        // device is one this device trusts for them.
        if !self.accepted_member(server_id, creator) || self.is_proven_bot(server_id, creator) {
            return true;
        }
        let Some(identity) = self.approver_identity(creator, &a.device_id) else { return false };
        if !self.pq_bot_approval_ok(&a, &identity, &sig, v) {
            return true;
        }
        self.mark_bot_scopes_stale(server_id, Some(bot));
        self.bots.approvals.insert(
            bot.to_string(),
            VerifiedApproval {
                server_id: server_id.to_string(),
                creator_id: creator.to_string(),
                creator_device: a.device_id.clone(),
                bot_identity_key: a.bot_identity_key.clone(),
                channels: a.channel_ids.clone(),
                permissions: a.permissions,
                seq: a.seq,
            },
        );
        self.bots.note_seq(server_id, bot, a.seq);
        true
    }

    // ---- the switches ----

    /// The host's switch alone: (supported, enabled, forced by `SKWOD_BOTS`).
    pub async fn host_bots(&self) -> Result<(bool, bool, bool), EngineError> {
        match self.api.get("/api/instance/bots").await {
            Ok(v) => Ok((true, v["enabled"].as_bool().unwrap_or(false), v["forced"].as_bool().unwrap_or(false))),
            Err(ClientError::Status { status: 404, .. }) => Ok((false, false, false)),
            Err(e) => Err(e.into()),
        }
    }

    /// The three switches for `server_id` as this device sees them.
    pub async fn bots_state(&mut self, server_id: &str) -> Result<BotsAvailability, EngineError> {
        let (host_supports, host_enabled, host_forced) = match self.api.get("/api/instance/bots").await {
            Ok(v) => (true, v["enabled"].as_bool().unwrap_or(false), v["forced"].as_bool().unwrap_or(false)),
            Err(ClientError::Status { status: 404, .. }) => (false, false, false),
            Err(e) => return Err(e.into()),
        };
        if host_supports {
            self.sync_bots(server_id, true).await?;
        }
        self.reconfirm_owner(server_id).await;
        let is_owner = self.user_id.is_some() && self.trusted_owner(server_id) == self.user_id.as_ref();
        let skwod_enabled = self.bots_enabled_here(server_id);
        Ok(BotsAvailability { host_supports, host_enabled, host_forced, skwod_enabled, is_owner, can_create: host_enabled && skwod_enabled })
    }

    /// The instance owner's switch (from this device).
    pub async fn set_host_bots(&mut self, enabled: bool) -> Result<(), EngineError> {
        self.ensure_bound().await?;
        let payload: &[u8] = if enabled { b"on" } else { b"off" };
        let proof = self.device_proof(HOST_BOTS_OP, "instance", payload)?;
        self.api.signed(reqwest::Method::PUT, "/api/instance/bots", Some(serde_json::json!({ "enabled": enabled })), &proof).await?;
        Ok(())
    }

    /// The skwod owner turns bots on or off: sign a `bots` statement and send it with the
    /// `bots-enabled` op. Refused here for anyone but the pinned owner.
    pub async fn set_bots_enabled(&mut self, server_id: &str, enabled: bool) -> Result<(), EngineError> {
        let local = self.local()?;
        self.reconfirm_owner(server_id).await;
        if self.trusted_owner(server_id) != Some(&local.user_id) {
            return Err(EngineError::Protocol("only the skwod's owner can turn bots on or off"));
        }
        self.ensure_bound().await?;
        // Never below one the host already holds (it keeps the newest only).
        let _ = self.sync_bots(server_id, true).await;
        let now = now_ms() as i64;
        let seq = (now as u64).max(self.bots.statements.get(server_id).map_or(0, |(s, _)| s.saturating_add(1)));
        let st = OwnerStatement {
            v: link::OWNER_STATEMENT_V1,
            kind: cbot::STATEMENT_BOTS.into(),
            server_id: server_id.to_string(),
            object: String::new(),
            body: cbot::bots_body(enabled),
            seq,
            at: now,
            device_id: local.device_id.clone(),
        };
        let sig = self.store.sign_owner_statement(&st)?;
        let proof = self.device_proof(BOTS_ENABLED_OP, server_id, &st.message())?;
        let mut body = serde_json::json!({ "statement": {
            "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
            "seq": st.seq, "at": st.at, "device_id": st.device_id, "signature": B64.encode(&sig),
        }});
        if let Some(pq) = self.pq_cosign_b64(&st.message()) {
            body["statement"]["pq_signature"] = serde_json::Value::String(pq);
        }
        self.api.signed(reqwest::Method::POST, &format!("/api/servers/{}/bots/statement", enc(server_id)), Some(body), &proof).await?;
        self.bots.statements.insert(server_id.to_string(), (seq, enabled));
        if !enabled {
            self.mark_bot_scopes_stale(server_id, None);
        }
        Ok(())
    }

    /// Every channel key a bot of `server_id` (or just `bot`) holds rotates before the next send.
    fn mark_bot_scopes_stale(&mut self, server_id: &str, bot: Option<&str>) {
        let local = self.user_id.clone().unwrap_or_default();
        let stale: Vec<String> = self
            .send_keys
            .iter()
            .filter(|(scope, _)| scope.strip_prefix("channel:").is_some_and(|c| self.channel_servers.get(c).is_some_and(|s| s == server_id)))
            .filter(|(_, k)| {
                k.holders.iter().any(|d| d.user_id != local && bot.map_or_else(|| !self.accepted_member(server_id, &d.user_id), |b| d.user_id == b))
            })
            .map(|(s, _)| s.clone())
            .collect();
        self.stale_scopes.extend(stale);
    }

    // ---- creating and approving (the creator's device) ----

    /// Start a bot: a fresh 80-bit code stays here; the host gets its hash.
    pub async fn create_bot(&mut self, server_id: &str, username: &str, channel_ids: Vec<String>, permissions: u32) -> Result<BotSetupInfo, EngineError> {
        let channels = cbot::canonical_channels(channel_ids);
        if channels.len() > cbot::MAX_BOT_CHANNELS || permissions & !cbot::BOT_MAX_PERMISSIONS != 0 || permissions & cbot::BOT_READ == 0 {
            return Err(EngineError::Protocol("a bot reads at least, and does nothing else but send, react and attach"));
        }
        self.ensure_bound().await?;
        let code = link::generate_code();
        let v = self
            .api
            .post(&format!("/api/servers/{}/bots", enc(server_id)), serde_json::json!({ "username": username, "setup_id": cbot::bot_setup_id(&code) }))
            .await?;
        let bot_id = v["bot_id"].as_str().filter(|s| !s.is_empty() && s.len() <= 128).ok_or(EngineError::Protocol("bot response"))?.to_string();
        self.bots.pending.insert(bot_id.clone(), PendingSetup { server_id: server_id.to_string(), code: code.clone(), channels, permissions });
        self.bots.note_known(server_id, &bot_id);
        Ok(BotSetupInfo {
            bot_id,
            username: v["username"].as_str().unwrap_or(username).to_string(),
            code,
            expires_at: v["setup_expires_at"].as_i64().unwrap_or_default(),
        })
    }

    /// A new code for a bot that has not registered yet.
    pub async fn reissue_bot_code(&mut self, bot_id: &str) -> Result<BotSetupInfo, EngineError> {
        let pending = self.bots.pending.get(bot_id).cloned().ok_or(EngineError::Protocol("this bot was not set up from this device"))?;
        let code = link::generate_code();
        let v = self.api.post(&format!("/api/bots/{}/setup", enc(bot_id)), serde_json::json!({ "setup_id": cbot::bot_setup_id(&code) })).await?;
        self.bots.pending.insert(bot_id.to_string(), PendingSetup { code: code.clone(), ..pending });
        Ok(BotSetupInfo { bot_id: bot_id.to_string(), username: String::new(), code, expires_at: v["setup_expires_at"].as_i64().unwrap_or_default() })
    }

    /// After `skwod-bot init`: check the bot's key against the code (so the host cannot swap
    /// it), sign the approval with the channels chosen at creation, and key the bot. Returns the
    /// bot key's fingerprint. `Ok(None)`: the bot has not registered yet.
    pub async fn approve_bot(&mut self, server_id: &str, bot_id: &str) -> Result<Option<String>, EngineError> {
        let pending = self.bots.pending.get(bot_id).cloned().ok_or(EngineError::Protocol("this bot was not set up from this device"))?;
        if pending.server_id != server_id {
            return Err(EngineError::Protocol("this bot is in another skwod"));
        }
        let v = self.api.get(&format!("/api/servers/{}/bots", enc(server_id))).await?;
        let row = v["bots"].as_array().into_iter().flatten().find(|r| r["bot_id"].as_str() == Some(bot_id)).cloned().ok_or(EngineError::Protocol("no such bot"))?;
        let (Some(device), Some(ik), Some(mac)) = (row["device_id"].as_str(), b64(&row["identity_key"]), b64(&row["key_mac"])) else { return Ok(None) };
        if !cbot::verify_bot_key_mac(&pending.code, server_id, bot_id, &ik, &mac) {
            return Err(EngineError::Protocol("the bot's key does not match its setup code; remove the bot and add it again"));
        }
        // The key the directory gives for the bot's device must be the one the code vouched
        // for: sessions are built against what is pinned here.
        self.refresh_devices_of(bot_id).await?;
        let addr = DeviceAddress::new(bot_id, device);
        if self.pinned_identity(&addr).as_deref() != Some(ik.as_slice()) {
            return Err(EngineError::Protocol("the bot's key does not match its setup code; remove the bot and add it again"));
        }
        let code = pending.code.clone();
        self.sign_approval(server_id, bot_id, &ik, pending.channels.clone(), pending.permissions, Some(&code)).await?;
        // The space key goes to the bot's one device (only there), then its channels' keys. It is
        // sent this once: while it has not arrived the setup is not over, and approving again
        // sends it again (a bot without it can read and name nothing, for good).
        if let Some(key) = self.spaces.get(server_id).copied() {
            self.send_content(std::slice::from_ref(&addr), &Content::SpaceKey { server_id: server_id.to_string(), key }).await?;
        }
        self.bots.pending.remove(bot_id);
        for ch in pending.channels {
            let _ = self.sync_channel_key(&ch, server_id).await;
        }
        Ok(Some(cbot::bot_fingerprint(&ik)))
    }

    /// Change a bot's channels or permissions (its creator only): a newer approval. Channels it
    /// left rotate at the next send.
    pub async fn update_bot(&mut self, server_id: &str, bot_id: &str, channel_ids: Vec<String>, permissions: u32) -> Result<(), EngineError> {
        let _ = self.sync_bots(server_id, true).await?;
        let current = self.bots.approvals.get(bot_id).cloned().ok_or(EngineError::Protocol("this bot has no approval yet"))?;
        if Some(&current.creator_id) != self.user_id.as_ref() {
            return Err(EngineError::Protocol("only the bot's maker can change it"));
        }
        let channels = cbot::canonical_channels(channel_ids);
        self.sign_approval(server_id, bot_id, &current.bot_identity_key.clone(), channels.clone(), permissions, None).await?;
        self.mark_bot_scopes_stale(server_id, Some(bot_id));
        for ch in channels {
            let _ = self.sync_channel_key(&ch, server_id).await;
        }
        Ok(())
    }

    async fn sign_approval(&mut self, server_id: &str, bot_id: &str, ik: &[u8], channels: Vec<String>, permissions: u32, code: Option<&str>) -> Result<(), EngineError> {
        let local = self.local()?;
        self.ensure_bound().await?;
        let now = now_ms() as i64;
        // Above every bound that applies (a record, an unattributed one, the skwod's floor).
        let last = self.bots.bound_of(server_id, bot_id).max(self.bots.bounds.seq_floor.get(server_id).copied().unwrap_or(0));
        let seq = (now as u64).max(last.saturating_add(1));
        let a = BotApproval {
            v: cbot::BOT_APPROVAL_V1,
            server_id: server_id.to_string(),
            bot_user_id: bot_id.to_string(),
            creator_user_id: local.user_id.clone(),
            bot_identity_key: ik.to_vec(),
            channel_ids: channels,
            permissions,
            seq,
            at: now,
            device_id: local.device_id.clone(),
        };
        if !a.well_formed() {
            return Err(EngineError::Protocol("a bot reads at least, and does nothing else but send, react and attach"));
        }
        let sig = self.store.sign_bot_approval(&a)?;
        let creator_mac = code.map(|c| B64.encode(cbot::bot_creator_mac(c, server_id, bot_id, &local.user_id, &self.store.identity_key())));
        let mut body = serde_json::json!({
            "v": a.v, "device_id": a.device_id, "bot_identity_key": B64.encode(&a.bot_identity_key), "channel_ids": a.channel_ids,
            "permissions": a.permissions, "seq": a.seq, "at": a.at, "signature": B64.encode(&sig), "creator_mac": creator_mac,
        });
        if let Some(pq) = self.pq_cosign_b64(&a.message()) {
            body["pq_signature"] = serde_json::Value::String(pq);
        }
        self.api.put(&format!("/api/bots/{}/approval", enc(bot_id)), body).await?;
        self.bots.approvals.insert(
            bot_id.to_string(),
            VerifiedApproval {
                server_id: server_id.to_string(),
                creator_id: local.user_id.clone(),
                creator_device: local.device_id.clone(),
                bot_identity_key: a.bot_identity_key,
                channels: a.channel_ids,
                permissions,
                seq,
            },
        );
        self.bots.note_seq(server_id, bot_id, seq);
        self.bots.note_known(server_id, bot_id);
        Ok(())
    }

    /// Remove a bot (its creator, or the skwod's owner). The creator first signs an empty
    /// approval with a higher seq, so not even a host that kept the old one can bring its
    /// channels back. Every key the bot held rotates at the next send.
    pub async fn remove_bot(&mut self, server_id: &str, bot_id: &str) -> Result<(), EngineError> {
        let _ = self.sync_bots(server_id, true).await;
        let mine = self.bots.approvals.get(bot_id).is_some_and(|a| Some(&a.creator_id) == self.user_id.as_ref()) || self.bots.pending.contains_key(bot_id);
        if let Some(a) = self.bots.approvals.get(bot_id).cloned().filter(|_| mine) {
            let _ = self.sign_approval(server_id, bot_id, &a.bot_identity_key, Vec::new(), cbot::BOT_READ, None).await;
        }
        let path = format!("/api/bots/{}", enc(bot_id));
        let result = if mine {
            self.api.delete(&path).await
        } else {
            // The owner removing someone else's bot: a signed `bot-removed` statement that every
            // member's device keeps, so a host cannot bring the bot back to them.
            let local = self.local()?;
            self.reconfirm_owner(server_id).await;
            if self.trusted_owner(server_id) != Some(&local.user_id) {
                return Err(EngineError::Protocol("only the bot's maker or the skwod's owner can remove it"));
            }
            self.ensure_bound().await?;
            let now = now_ms() as i64;
            // Every approval at or below this is removed: the highest bound that applies (a
            // record dropped to the floor is covered too).
            let approval_seq = self.bots.bound_of(server_id, bot_id);
            let st = OwnerStatement {
                v: link::OWNER_STATEMENT_V1,
                kind: cbot::STATEMENT_BOT_REMOVED.into(),
                server_id: server_id.to_string(),
                object: bot_id.to_string(),
                body: cbot::bot_removed_body(approval_seq),
                seq: now as u64,
                at: now,
                device_id: local.device_id.clone(),
            };
            let sig = self.store.sign_owner_statement(&st)?;
            let proof = self.device_proof(cbot::STATEMENT_BOT_REMOVED, server_id, &st.message())?;
            let mut body = serde_json::json!({ "statement": {
                "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
                "seq": st.seq, "at": st.at, "device_id": st.device_id, "signature": B64.encode(&sig),
            }});
            if let Some(pq) = self.pq_cosign_b64(&st.message()) {
                body["statement"]["pq_signature"] = serde_json::Value::String(pq);
            }
            let r = self.api.signed(reqwest::Method::DELETE, &path, Some(body), &proof).await;
            if r.is_ok() {
                self.note_bot_removed(server_id, bot_id, approval_seq, now);
            }
            r
        };
        match result {
            Ok(_) | Err(ClientError::Status { status: 404, .. }) => {}
            Err(e) => return Err(e.into()),
        }
        self.bots.approvals.remove(bot_id);
        self.bots.pending.remove(bot_id);
        self.mark_bot_scopes_stale(server_id, Some(bot_id));
        self.member_removed(server_id, bot_id);
        Ok(())
    }

    // ---- the bot's own side (skwod-bot) ----

    /// On a bot device, after its device registered: send the key MAC under the code.
    pub async fn bot_send_key_proof(&mut self, server_id: &str, bot_id: &str, code: &str) -> Result<(), EngineError> {
        self.ensure_bound().await?;
        let mac = cbot::bot_key_mac(code, server_id, bot_id, &self.store.identity_key());
        self.api.put("/api/bots/me/key", serde_json::json!({ "key_mac": B64.encode(mac) })).await?;
        Ok(())
    }

    /// On a bot device during setup: is the creator's approval there yet? Checks the approval's
    /// signature under the creator device's key AND the creator MAC under the code, then pins
    /// that device. `Ok(false)`: not approved yet.
    pub async fn bot_accept_creator(&mut self, code: &str) -> Result<bool, EngineError> {
        let v = self.api.get("/api/bots/me").await?;
        let (Some(server_id), Some(bot_id), Some(creator)) = (v["server_id"].as_str(), v["bot_id"].as_str(), v["creator_id"].as_str()) else {
            return Err(EngineError::Protocol("bot record"));
        };
        let a = &v["approval"];
        let (Some(device), Some(mac)) = (a["device_id"].as_str(), b64(&a["creator_mac"])) else { return Ok(false) };
        let (server_id, bot_id, creator, device) = (server_id.to_string(), bot_id.to_string(), creator.to_string(), device.to_string());
        // The creator device's key as the directory lists it (chain-verified like any
        // contact's); the code decides whether it is really the creator's.
        let _ = self.refresh_devices_of(&creator).await;
        let Some(creator_ik) = self.pinned_identity(&DeviceAddress::new(&creator, &device)) else { return Ok(false) };
        if !cbot::verify_bot_creator_mac(code, &server_id, &bot_id, &creator, &creator_ik, &mac) {
            return Err(EngineError::Protocol("the approval is not from the device that made this bot's code"));
        }
        let channels: Vec<String> = a["channel_ids"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(str::to_string)).collect();
        let approval = BotApproval {
            v: a["v"].as_u64().and_then(|n| u8::try_from(n).ok()).unwrap_or(0),
            server_id: server_id.clone(),
            bot_user_id: bot_id.clone(),
            creator_user_id: creator.clone(),
            bot_identity_key: self.store.identity_key(),
            channel_ids: channels,
            permissions: a["permissions"].as_u64().and_then(|n| u32::try_from(n).ok()).unwrap_or(0),
            seq: a["seq"].as_u64().unwrap_or(0),
            at: a["at"].as_i64().unwrap_or(0),
            device_id: device.clone(),
        };
        let Some(sig) = b64(&a["signature"]) else { return Ok(false) };
        if !self.pq_bot_approval_ok(&approval, &creator_ik, &sig, a) {
            return Err(EngineError::Protocol("the approval does not verify"));
        }
        self.bots.me = Some(BotSelf { server_id, bot_id, creator_id: creator, creator_device: device, creator_identity_key: creator_ik });
        Ok(true)
    }

    /// On a bot device whose session ran out: a fresh one, by answering a one-time challenge with
    /// this device's key (`POST /api/bots/login`). No setup code and no new approval.
    pub async fn bot_login(&self, base_url: &str) -> Result<String, EngineError> {
        let (Some(bot_id), Some(device_id)) = (self.user_id.clone(), self.device_id.clone()) else { return Err(EngineError::NotRegistered) };
        if self.bots.me.is_none() {
            return Err(EngineError::Protocol("not a bot"));
        }
        let api = crate::client::ApiClient::new(base_url.to_string());
        let ch = api.post("/api/bots/login/challenge", serde_json::json!({ "bot_id": bot_id })).await?;
        let nonce = ch["nonce"].as_str().filter(|n| n.len() == 64).ok_or(EngineError::Protocol("login challenge"))?.to_string();
        let ts = now_ms();
        let sig = self.store.sign_device_op(cbot::BOT_LOGIN_OP, &bot_id, &nonce, ts, b"")?;
        let v = api
            .post("/api/bots/login", serde_json::json!({ "bot_id": bot_id, "device_id": device_id, "nonce": nonce, "ts": ts, "signature": B64.encode(sig) }))
            .await?;
        v["token"].as_str().map(str::to_string).ok_or(EngineError::Protocol("login response"))
    }

    /// On a bot device: its pins, once set up.
    pub fn bot_self(&self) -> Option<&BotSelf> {
        self.bots.me.as_ref()
    }

    /// On a bot device: the channels (and permissions) its newest approval grants, verified
    /// under a trusted device of its pinned creator. Empty while bots are off for the skwod.
    pub async fn bot_scope(&mut self) -> Result<(Vec<String>, u32), EngineError> {
        let me = self.bots.me.clone().ok_or(EngineError::Protocol("not a bot"))?;
        let _ = self.sync_bots(&me.server_id, false).await;
        let v = self.api.get("/api/bots/me").await?;
        let a = &v["approval"];
        if !a.is_object() {
            return Ok((Vec::new(), 0));
        }
        let parsed = (|| {
            let channels: Vec<String> = a["channel_ids"].as_array()?.iter().map(|c| c.as_str().map(str::to_string)).collect::<Option<_>>()?;
            Some(BotApproval {
                v: u8::try_from(a["v"].as_u64()?).ok()?,
                server_id: me.server_id.clone(),
                bot_user_id: me.bot_id.clone(),
                creator_user_id: me.creator_id.clone(),
                bot_identity_key: self.store.identity_key(),
                channel_ids: channels,
                permissions: u32::try_from(a["permissions"].as_u64()?).ok()?,
                seq: a["seq"].as_u64()?,
                at: a["at"].as_i64()?,
                device_id: a["device_id"].as_str()?.to_string(),
            })
        })();
        let (Some(appr), Some(sig)) = (parsed, b64(&a["signature"])) else { return Ok((Vec::new(), 0)) };
        let signer = if appr.device_id == me.creator_device { Some(me.creator_identity_key.clone()) } else { self.approver_identity(&me.creator_id, &appr.device_id) };
        // The same approval read again is fine (equal); an older one is a replay.
        let max = self.bots.bound_of(&me.server_id, &me.bot_id);
        if appr.seq < max || !signer.is_some_and(|k| self.pq_bot_approval_ok(&appr, &k, &sig, a)) {
            return Ok((Vec::new(), 0));
        }
        self.bots.note_seq(&me.server_id, &me.bot_id, appr.seq);
        Ok((appr.channel_ids, appr.permissions))
    }

    /// On a bot device: every channel key it sends with rotates, so the next
    /// `sync_channel_membership` hands a fresh one to every reader's device. An app that got a
    /// key before it had accepted this bot dropped it, while the bot counts that device as a
    /// holder and never sends it again: without this its messages stay unreadable there for good.
    pub fn bot_fresh_keys(&mut self) {
        if self.bots.me.is_some() {
            let channels: Vec<String> = self.send_keys.keys().filter(|s| s.starts_with("channel:")).cloned().collect();
            self.stale_scopes.extend(channels);
        }
    }

    /// On a bot device: may `sender` hand us `server_id`'s space key (our pinned creator's device,
    /// for our own skwod)?
    pub(super) fn space_key_from_creator(&self, server_id: &str, sender: &DeviceAddress) -> bool {
        self.bots.me.as_ref().is_some_and(|me| {
            me.server_id == server_id
                && me.creator_id == sender.user_id
                && self.pinned_identity(sender).is_some_and(|k| k == me.creator_identity_key || self.approver_identity(&me.creator_id, &sender.device_id).is_some_and(|a| a == k))
        })
    }
}

/// The session capability this core declares for bot accounts (`PUT /api/auth/capabilities`).
pub(super) const CAP_BOTS_NAME: &str = "bots";
