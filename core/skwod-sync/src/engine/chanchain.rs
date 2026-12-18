//! Channel authorship integrity: a per-channel hash chain of what each author device sealed,
//! with periodic ML-DSA-signed checkpoints (docs/SECURITY.md → "Channel authorship integrity";
//! primitives `skwod_crypto::pq::{chain_next, Checkpoint}`).
//!
//! A channel message is sealed under its author's sender key and signed with an EC key: with EC
//! taken as broken, anyone holding the channel's sender keys (every member) could make a
//! message that opens as another author's, and the host decides which rows a reader sees and in
//! what order. So every author device keeps a ledger of what it sealed in a channel (message id,
//! a hash of exactly the sealed body, and the sender-key position it was sealed at), recorded as
//! it seals, marked once the server took it as a post or an edit. The entries are chained
//! (`chain_next`), and every [`CHECKPOINT_EVERY`] entries or [`CHECKPOINT_AFTER_MS`] the device
//! posts a checkpoint: the entries since the last one, signed with its ML-DSA key over the
//! channel, its account, device and chain incarnation, identity key, sequence number and head.
//!
//! The checkpoint travels as an ordinary channel message whose text is
//! `\u{2}skwod/game|pqc1:<base64>`: a hidden, quiet kind for every build since 0.56 (filed apart
//! from the conversation; the apps' game decoders skip anything that is not JSON), so older
//! builds show nothing. This build reads it and never passes it on.
//!
//! A reader checks a checkpoint under the PQ key it anchored for the author device (none: the
//! author's messages are "classical", as before) and that it continues the last one it took in
//! that incarnation. Then, for that author device:
//! - **altered**: a message read at a listed position whose id or content hash differs;
//! - **inserted**: a message read at a sender-key position a checkpoint covers that is not
//!   listed (positions below what the reader still keeps are not judged);
//! - **removed**: a listed post the host left out between two listed posts it served, in a page
//!   of rows as written (a tombstone, a visible deletion, is served, so it is not a removal);
//! - **reordered**: listed posts served in another order than they were written;
//! - **withheld checkpoint**: one that does not continue the last (the chain broke).
//!
//! Any of these is told once per author device and channel (`channel_unconfirmed`, `user_id` =
//! the author, `device_id` = the channel), and the messages concerned read as `mismatch`
//! ([`Engine::channel_message_integrity`]). Messages not yet covered by a checkpoint read as
//! `unconfirmed`, covered ones as `confirmed`.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use skwod_crypto::pq::{chain_next, Checkpoint, PqSecret, CHAIN_START};
use skwod_crypto::DeviceAddress;

use super::{now_ms, Engine, SecurityNotice};

/// Engine-state section: this device's ledgers and what it learned about other authors.
pub(super) const SECTION_CHANNEL_CHAIN: u8 = 0xB4;
const SECTION_MAGIC: &[u8; 4] = b"SKCC";
const SECTION_V1: u8 = 1;

/// The text a checkpoint travels as.
pub const CHECKPOINT_PREFIX: &str = "\u{2}skwod/game|pqc1:";
const WIRE_V1: u8 = 1;
/// A checkpoint goes out after this many entries…
pub(super) const CHECKPOINT_EVERY: usize = 16;
/// …or this long after the oldest entry not yet covered (at the next send or sync).
pub(super) const CHECKPOINT_AFTER_MS: i64 = 10 * 60 * 1000;
/// At most this many entries in one checkpoint (a send failure lets them pile up).
const MAX_ENTRIES: usize = 64;
/// At most this many entries wait in a ledger; past it the oldest go unlisted.
pub(super) const MAX_PENDING: usize = 2 * MAX_ENTRIES;
/// A checkpoint that failed to go out is tried again after this long, doubling, up to a day;
/// after [`MAX_SEND_FAILS`] failures in a row the channel's ledger is dropped (this device can
/// no longer post there).
const RETRY_MS: i64 = 10 * 60 * 1000;
const MAX_SEND_FAILS: u8 = 8;
/// Bounds on what is kept per reader.
const MAX_SEEN_PER_CHANNEL: usize = 256;
pub(super) const MAX_LISTED_PER_AUTHOR: usize = 128;
const MAX_RANGES_PER_AUTHOR: usize = 32;
/// Per channel and per kind of flag (altered or inserted; removed or reordered): past this, the
/// author device's whole view is marked instead ([`AuthorView::tainted`]).
pub(super) const MAX_FLAGGED_PER_CHANNEL: usize = 32;
const MAX_CHANNELS: usize = 64;
const MAX_AUTHORS: usize = 256;

/// What a ledger entry says this device did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Op {
    /// Sealed; not known to have been stored (a send that failed, or whose answer was lost).
    Attempt,
    /// Stored as a new message.
    Post,
    /// Stored as an edit of the message.
    Edit,
}

/// One ledger entry: a body this device sealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Entry {
    pub op: Op,
    pub message_id: String,
    /// SHA-256 of the sealed plaintext (the channel body, exactly).
    pub body_hash: [u8; 32],
    /// Sender-key distribution and iteration it was sealed at.
    pub dist: [u8; 16],
    pub iteration: u32,
}

/// This device's ledger in one channel.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Ledger {
    /// This chain's incarnation (microseconds when the ledger began; only grows): a new one
    /// starts with a new ledger (after a repair or a restore). Signed in every checkpoint, so a
    /// reader takes a restart from the start, and never goes back to an older incarnation.
    pub incarnation: u64,
    /// Sequence number of the last entry covered by a checkpoint that went out.
    pub seq: u64,
    /// Chain head after it.
    pub head: [u8; 32],
    /// Entries since (not yet in a checkpoint that went out).
    pub pending: Vec<Entry>,
    /// When the oldest pending entry was made.
    pub pending_since: i64,
    /// Checkpoint sends that failed in a row, and when to try again.
    pub fails: u8,
    pub retry_at: i64,
    /// How many of `pending` (its first ones) a checkpoint already went out with, unanswered:
    /// the server may have stored it, and readers then hold it. The next try names exactly the
    /// same entries — one more under the same sequence number would read as a broken chain,
    /// i.e. as tampering, on every reader's screen. Stored after the ledger's own bytes
    /// ([`ledger_bytes`]), where an earlier build ignores it.
    #[serde(skip)]
    pub sent: u8,
}

/// A ledger's row: the ledger, then one byte more when a checkpoint of it is unanswered.
fn ledger_bytes(l: &Ledger) -> Vec<u8> {
    let mut out = row_bytes(l);
    if l.sent > 0 {
        out.push(l.sent);
    }
    out
}

fn ledger_value(bytes: &[u8]) -> Option<Ledger> {
    let body = bytes.strip_prefix(ROW_MAGIC.as_slice())?.strip_prefix(&[ROW_V1])?;
    let (mut l, rest) = postcard::take_from_bytes::<Ledger>(body).ok()?;
    l.sent = rest.first().copied().unwrap_or(0);
    Some(l)
}

/// The checkpoint as it travels (postcard, after the version byte).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Wire {
    pub incarnation: u64,
    pub seq_from: u64,
    pub prev: [u8; 32],
    pub entries: Vec<Entry>,
    pub sig: Vec<u8>,
}

/// What a reader read from an author device in a channel (under the row id it was served
/// as, which the sealed body named).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Seen {
    pub author: String,
    pub body_hash: [u8; 32],
    pub dist: [u8; 16],
    pub iteration: u32,
    /// When it was read (the section's own counter): the oldest go first.
    pub at: u64,
}

/// A body just opened, recorded once the row it was served as is known to be the one it names.
#[derive(Clone, Debug)]
pub(super) struct PendingRead {
    pub channel_id: String,
    pub author: DeviceAddress,
    pub body_id: String,
    pub body_hash: [u8; 32],
    pub dist: [u8; 16],
    pub iteration: u32,
}

/// What a reader knows of one author device's chain in one channel.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct AuthorView {
    /// The newest incarnation seen (0: none yet), and the last checkpoint taken in it: last
    /// sequence number and head.
    pub incarnation: u64,
    pub seq: u64,
    pub head: [u8; 32],
    /// Listed entries by sender-key position → (sequence number, entry).
    pub listed: BTreeMap<([u8; 16], u32), (u64, Entry)>,
    /// Per distribution: sender-key iteration ranges a checkpoint covered.
    pub ranges: BTreeMap<[u8; 16], Vec<(u32, u32)>>,
    /// Per distribution: positions at or below this are no longer judged (what listed them was
    /// dropped to stay in bounds).
    pub floor: BTreeMap<[u8; 16], u32>,
    /// Told the user (once).
    pub told: bool,
    /// More flags were raised against this author device here than are kept one by one: every
    /// message read from it in this channel reads as `mismatch` (a reset of the channel's
    /// checks, [`Engine::reset_channel_integrity`], keeps it).
    pub tainted: bool,
    /// A checkpoint the notification extension verified but could not keep in full was taken
    /// as its summary (the chain moved on exactly; its entries are not known): until the next
    /// full one is taken, nothing read from this device here confirms.
    /// a gap is not a break, and nothing read from it confirms, until its next incarnation.
    pub unsure: bool,
}

/// What a flag says: the content of a message (altered, inserted) or its place (removed,
/// reordered). Kept apart, so that one kind can never push the other out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Flag {
    Content,
    Place,
}

/// What this device keeps about channel chains, in memory. Stored as rows of their own
/// ([`ChainStore`]), one per own ledger, author view, read and channel's flags, written only
/// when they change: never as part of every state save.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct ChainPersist {
    /// Channel → this device's ledger there.
    pub own: BTreeMap<String, Ledger>,
    /// "channel|author address" → the author's chain as this device sees it.
    pub views: BTreeMap<String, AuthorView>,
    /// Channel → "row id|author device" → what was read.
    pub seen: BTreeMap<String, BTreeMap<String, Seen>>,
    /// Channel → "row id|author device" found altered or inserted against an author device's
    /// chain (kept apart from `seen`, whatever is evicted there).
    pub flagged: BTreeMap<String, Vec<String>>,
    /// Channel → "row id|author device" found removed or reordered.
    pub flagged_place: BTreeMap<String, Vec<String>>,
    /// The counter `Seen::at` reads.
    pub clock: u64,
}

/// A body the notification extension opened and its row: what `cc_commit_read` records (it
/// records, verifies and flags nothing itself: it does not load the chain rows).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ReadFact {
    pub row_id: String,
    pub author: String,
    pub body_hash: [u8; 32],
    pub dist: [u8; 16],
    pub iteration: u32,
}

/// Engine-state section `0xB4`: small, written with every state save.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Header {
    /// `ChainPersist::clock` as of the last save.
    pub clock: u64,
    /// How many chain rows the store holds as of this state: a different count when they are
    /// loaded means rows went missing (or came from elsewhere), and nothing is judged.
    pub rows: u64,
    /// What the notification extension saw, for the app to take in. Checkpoints (only ones that
    /// verified under the author device's anchored PQ key) per "channel|author device", in the
    /// order opened: each with its summary, and its text while that author device's own share
    /// has room ([`MAX_JOURNAL_CHECKPOINTS`], [`MAX_AUTHOR_BYTES`]); past it, the summary alone.
    /// Reads (per channel) have a budget of their own.
    pub checkpoints: BTreeMap<String, Vec<Kept>>,
    pub reads: BTreeMap<String, Vec<ReadFact>>,
    /// An engine with no row store (tools, tests, a client without a cache): the rows ride in
    /// the section, as they are.
    pub inline: Option<ChainPersist>,
}

/// A verified checkpoint's place in its chain: enough to follow the chain through it exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Summary {
    pub incarnation: u64,
    pub seq_from: u64,
    pub seq_to: u64,
    pub prev: [u8; 32],
    pub head: [u8; 32],
}

/// A checkpoint the notification extension kept: its summary, and its text if there was room.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Kept {
    pub summary: Summary,
    pub payload: Option<String>,
}

/// A change to the chain rows: `None` deletes; the key `*` (always first) deletes them all.
pub type ChainWrite = (String, Option<Vec<u8>>);

/// Where the application keeps the chain rows (its encrypted cache). Written in the same
/// transaction as the engine state ([`crate::StateSink`], `chain_writes`); read once, when
/// first needed, and never by the notification extension.
pub trait ChainStore: Send + Sync {
    fn load(&self) -> Result<Vec<(String, Vec<u8>)>, String>;
}

#[derive(Default)]
pub(super) struct ChainState {
    /// The rows, once loaded (`loaded`).
    pub p: ChainPersist,
    pub h: Header,
    /// The stored section did not decode: kept byte for byte until the user's repair. While
    /// set, nothing is recorded and no message reads as confirmed.
    pub raw: Option<Vec<u8>>,
    /// A stored row did not decode, or rows are missing: the same, for the rows.
    pub rows_bad: bool,
    /// The section was there (else the rows, if any, are taken as they are: an older build
    /// rewrote the state without it).
    pub had_header: bool,
    pub loaded: bool,
    /// Rows changed since the last save; `wipe`: all of them go first.
    pub dirty: BTreeSet<String>,
    pub wipe: bool,
    /// Channels gone from this device before the rows could be loaded: their rows go as soon as
    /// they are ([`Engine::cc_ready`]).
    pub forget: BTreeSet<String>,
    /// Keys the store holds (as of the last save).
    pub in_table: BTreeSet<String>,
    /// The body just sealed (`channel_ciphertext`): channel, message id and sender-key position.
    pub last_sealed: Option<(String, String, [u8; 16], u32)>,
    /// The body just opened (`open_channel_message`), until its row is known.
    pub pending_read: Option<PendingRead>,
    /// Behave as a build without checkpoints (interop tests only).
    pub off: bool,
}

const ROW_MAGIC: &[u8; 4] = b"SKCR";
const ROW_V1: u8 = 1;
/// The notification extension's journal. Per author device: checkpoint texts kept (and their
/// bytes), and summaries (contiguous ones are merged); author devices with texts, and with
/// summaries. Reads: per channel, and channels.
pub(super) const MAX_JOURNAL_CHECKPOINTS: usize = 4;
pub(super) const MAX_AUTHOR_BYTES: usize = 16 * 1024;
pub(super) const MAX_JOURNAL_SUMMARIES: usize = 8;
pub(super) const MAX_JOURNAL_AUTHORS: usize = 16;
pub(super) const MAX_JOURNAL_READS: usize = 32;
pub(super) const MAX_JOURNAL_CHANNELS: usize = 12;
/// A checkpoint text longer than this is not one (64 entries with long ids and a signature fit
/// well within it).
const MAX_PAYLOAD: usize = 48 * 1024;

fn row_bytes<T: Serialize>(t: &T) -> Vec<u8> {
    let mut out = ROW_MAGIC.to_vec();
    out.push(ROW_V1);
    out.extend(postcard::to_stdvec(t).expect("chain row serialization is infallible"));
    out
}

fn row_value<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    postcard::from_bytes(bytes.strip_prefix(ROW_MAGIC.as_slice())?.strip_prefix(&[ROW_V1])?).ok()
}

/// A row key: its kind, then each part as `<byte length>:<part>` (unambiguous whatever the
/// parts hold).
pub(super) fn row_key(kind: char, parts: &[&str]) -> String {
    let mut out = kind.to_string();
    for p in parts {
        out.push_str(&format!("{}:{p}", p.len()));
    }
    out
}

/// A row key's kind and parts (`None`: not one).
pub(super) fn key_parts(key: &str) -> Option<(char, Vec<&str>)> {
    let mut chars = key.chars();
    let kind = chars.next()?;
    let mut rest = chars.as_str();
    let mut parts = Vec::new();
    while !rest.is_empty() {
        let (len, tail) = rest.split_once(':')?;
        if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) || len.len() > 6 {
            return None;
        }
        let n: usize = len.parse().ok()?;
        if !tail.is_char_boundary(n.min(tail.len())) || tail.len() < n {
            return None;
        }
        parts.push(&tail[..n]);
        rest = &tail[n..];
    }
    Some((kind, parts))
}

/// An id that may be part of a chain key: not empty, not too long, and without the separator
/// the in-memory keys use. Anything else is not recorded (and so never confirmed).
pub(super) fn plain(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.contains('|')
}

impl ChainPersist {
    /// Take one stored row. `false`: it does not decode (or is no row this build knows).
    pub(super) fn take_row(&mut self, key: &str, bytes: &[u8]) -> bool {
        let Some((kind, parts)) = key_parts(key) else { return false };
        if !parts.iter().all(|p| plain(p)) {
            return false;
        }
        match (kind, parts.as_slice()) {
            ('o', [c]) => ledger_value(bytes).map(|l| self.own.insert(c.to_string(), l)).is_some(),
            ('v', [c, a]) => row_value(bytes).map(|v| self.views.insert(format!("{c}|{a}"), v)).is_some(),
            ('s', [c, r, a]) => row_value::<Seen>(bytes).map(|x| self.seen.entry(c.to_string()).or_default().insert(format!("{r}|{a}"), x)).is_some(),
            ('f', [c]) => row_value::<(Vec<String>, Vec<String>)>(bytes)
                .map(|(a, b)| {
                    if !a.is_empty() {
                        self.flagged.insert(c.to_string(), a);
                    }
                    if !b.is_empty() {
                        self.flagged_place.insert(c.to_string(), b);
                    }
                })
                .is_some(),
            _ => false,
        }
    }

    /// The stored form of row `key` now (`None`: it is gone).
    pub(super) fn row(&self, key: &str) -> Option<Vec<u8>> {
        let (kind, parts) = key_parts(key)?;
        match (kind, parts.as_slice()) {
            ('o', [c]) => self.own.get(*c).map(ledger_bytes),
            ('v', [c, a]) => self.views.get(&format!("{c}|{a}")).map(row_bytes),
            ('s', [c, r, a]) => self.seen.get(*c)?.get(&format!("{r}|{a}")).map(row_bytes),
            ('f', [c]) => {
                let a = self.flagged.get(*c).cloned().unwrap_or_default();
                let b = self.flagged_place.get(*c).cloned().unwrap_or_default();
                (!a.is_empty() || !b.is_empty()).then(|| row_bytes(&(a, b)))
            }
            _ => None,
        }
    }

    /// Every row key the rows in memory make.
    pub(super) fn keys(&self) -> BTreeSet<String> {
        let split = |k: &str| k.split_once('|').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or_default();
        let mut out: BTreeSet<String> = self.own.keys().map(|c| row_key('o', &[c])).collect();
        out.extend(self.views.keys().map(|k| {
            let (c, a) = split(k);
            row_key('v', &[&c, &a])
        }));
        for (c, s) in &self.seen {
            out.extend(s.keys().map(|k| {
                let (r, a) = split(k);
                row_key('s', &[c, &r, &a])
            }));
        }
        out.extend(self.flagged.iter().chain(&self.flagged_place).filter(|(_, f)| !f.is_empty()).map(|(c, _)| row_key('f', &[c])));
        out
    }
}

impl ChainState {
    pub fn export(&self, with_store: bool) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.clone();
        }
        let mut h = self.h.clone();
        if self.loaded && !self.rows_bad {
            h.clock = self.p.clock;
            if with_store {
                h.inline = None;
                h.rows = self.rows_after() as u64;
            } else {
                h.inline = Some(self.p.clone());
                h.rows = 0;
            }
        }
        let mut out = SECTION_MAGIC.to_vec();
        out.push(SECTION_V1);
        out.extend(postcard::to_stdvec(&h).expect("engine state serialization is infallible"));
        out
    }

    pub fn import(bytes: Option<&[u8]>) -> Self {
        let Some(bytes) = bytes else { return Self::default() };
        match bytes.strip_prefix(SECTION_MAGIC.as_slice()).and_then(|b| b.strip_prefix(&[SECTION_V1])).and_then(|b| postcard::from_bytes(b).ok()) {
            Some(h) => Self { h, had_header: true, ..Default::default() },
            None => Self { raw: Some(bytes.to_vec()), ..Default::default() },
        }
    }

    /// How many rows the store holds once the pending writes are in.
    fn rows_after(&self) -> usize {
        let mut n = if self.wipe { 0 } else { self.in_table.len() };
        for k in &self.dirty {
            let was = !self.wipe && self.in_table.contains(k);
            let is = self.p.row(k).is_some();
            n = n + usize::from(is) - usize::from(was);
        }
        n
    }

    pub(super) fn touch_own(&mut self, channel_id: &str) {
        self.dirty.insert(row_key('o', &[channel_id]));
    }

    /// `view_key`: "channel|author" (neither holds the separator: [`plain`]).
    pub(super) fn touch_view(&mut self, view_key: &str) {
        if let Some((c, a)) = view_key.split_once('|') {
            self.dirty.insert(row_key('v', &[c, a]));
        }
    }

    /// `seen_key`: "row|author".
    pub(super) fn touch_seen(&mut self, channel_id: &str, seen_key: &str) {
        if let Some((r, a)) = seen_key.split_once('|') {
            self.dirty.insert(row_key('s', &[channel_id, r, a]));
        }
    }

    pub(super) fn touch_flags(&mut self, channel_id: &str) {
        self.dirty.insert(row_key('f', &[channel_id]));
    }
}

/// How a channel message stands ([`Engine::channel_message_integrity`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Integrity {
    /// Listed, as read, in a checkpoint signed by its author device's anchored PQ key.
    Confirmed,
    /// Not covered by such a checkpoint yet.
    Unconfirmed,
    /// Altered, inserted, or part of a removal or reordering: not what its author wrote.
    Mismatch,
    /// Its author device has no anchored PQ key (an older app): as before.
    Classical,
}

impl Integrity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Unconfirmed => "unconfirmed",
            Self::Mismatch => "mismatch",
            Self::Classical => "classical",
        }
    }
}

fn entry_bytes(e: &Entry) -> Vec<u8> {
    postcard::to_stdvec(e).expect("entry serialization is infallible")
}

/// The chain id: the author device and the chain's incarnation.
fn chain_id(device_id: &str, incarnation: u64) -> Vec<u8> {
    let mut out = incarnation.to_be_bytes().to_vec();
    out.extend(device_id.as_bytes());
    out
}

fn seen_key(row_id: &str, author: &DeviceAddress) -> String {
    format!("{row_id}|{}", author.name().unwrap_or_default())
}

fn now_us() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_micros() as u64).max(1)
}

/// The head after `entries`, starting at `prev` with sequence number `seq_from`.
pub(super) fn fold(channel_id: &str, chain: &[u8], seq_from: u64, prev: [u8; 32], entries: &[Entry]) -> [u8; 32] {
    entries.iter().enumerate().fold(prev, |h, (i, e)| chain_next(channel_id, chain, seq_from + i as u64, &h, &entry_bytes(e)))
}

fn view_key(channel_id: &str, author: &DeviceAddress) -> String {
    format!("{channel_id}|{}", author.name().unwrap_or_default())
}

/// A checkpoint's payload, when `text` is one.
pub fn checkpoint_payload(text: &str) -> Option<&str> {
    text.strip_prefix(CHECKPOINT_PREFIX)
}

impl AuthorView {
    /// Is `(dist, iteration)` judged by this view: covered by a checkpoint and above the floor?
    pub(super) fn covers(&self, dist: &[u8; 16], iteration: u32) -> bool {
        self.floor.get(dist).is_none_or(|f| iteration > *f) && self.ranges.get(dist).is_some_and(|r| r.iter().any(|(lo, hi)| (*lo..=*hi).contains(&iteration)))
    }

    /// Take the entries of a verified checkpoint (sequence numbers from `seq_from`).
    pub(super) fn list(&mut self, seq_from: u64, entries: &[Entry]) {
        let mut spans: BTreeMap<[u8; 16], (u32, u32)> = BTreeMap::new();
        for (i, e) in entries.iter().enumerate() {
            let r = spans.entry(e.dist).or_insert((e.iteration, e.iteration));
            r.0 = r.0.min(e.iteration);
            r.1 = r.1.max(e.iteration);
            self.listed.insert((e.dist, e.iteration), (seq_from + i as u64, e.clone()));
        }
        for (d, r) in spans {
            self.ranges.entry(d).or_default().push(r);
        }
        // In bounds: drop the oldest; what they covered is no longer judged.
        while self.listed.len() > MAX_LISTED_PER_AUTHOR {
            let Some(oldest) = self.listed.iter().min_by_key(|(_, (s, _))| *s).map(|(k, _)| *k) else { break };
            self.listed.remove(&oldest);
            let f = self.floor.entry(oldest.0).or_insert(0);
            *f = (*f).max(oldest.1);
        }
        for (d, v) in self.ranges.iter_mut() {
            while v.len() > MAX_RANGES_PER_AUTHOR {
                let (_, hi) = v.remove(0);
                let f = self.floor.entry(*d).or_insert(0);
                *f = (*f).max(hi);
            }
        }
    }
}

impl Engine {
    // ---- storage ----

    /// Install the store the chain rows live in. The rows already in memory (none, unless an
    /// engine without one took them in) are loaded again from it when next needed.
    pub fn set_chain_store(&mut self, store: Box<dyn ChainStore>) {
        self.chain_store = Some(store);
    }

    /// Are the chain rows in memory and usable? Loads them on first use (not in the
    /// notification extension, which never loads them), then takes in what the extension saw.
    pub(super) fn cc_ready(&mut self) -> bool {
        if self.cc.loaded {
            return !self.cc.rows_bad && self.cc.raw.is_none();
        }
        if self.passive || self.cc.raw.is_some() {
            return false;
        }
        let mut p = ChainPersist::default();
        let mut keys = BTreeSet::new();
        let mut bad = false;
        if let Some(inline) = self.cc.h.inline.take() {
            // Carried in the section (an engine without a store): into the store, if there is
            // one now.
            p = inline;
            if self.chain_store.is_some() {
                self.cc.wipe = true;
                self.cc.dirty = p.keys();
            }
        } else {
            let rows = match &self.chain_store {
                Some(store) => match store.load() {
                    Ok(rows) => rows,
                    // Not readable now (the cache is busy): nothing judged, tried again later.
                    Err(_) => return false,
                },
                None => Vec::new(),
            };
            for (k, v) in &rows {
                keys.insert(k.clone());
                bad |= !p.take_row(k, v);
            }
            if self.cc.had_header && keys.len() as u64 != self.cc.h.rows {
                bad = true;
            }
            p.clock = if self.cc.had_header { self.cc.h.clock } else { p.seen.values().flat_map(|s| s.values().map(|x| x.at)).max().unwrap_or(0) };
        }
        self.cc.loaded = true;
        if bad {
            // Kept as they are (nothing is written over them) until the user's repair.
            self.cc.rows_bad = true;
            return false;
        }
        self.cc.in_table = keys;
        self.cc.p = p;
        self.cc_take_journal();
        // Wiped by an owner's deletion (kept on record), or asked for here while the rows were
        // not readable.
        let gone: BTreeSet<String> = std::mem::take(&mut self.cc.forget).into_iter().chain(self.chanops.statements.wiped.keys().cloned()).chain(self.chanops.statements.pending_wipes.iter().cloned()).collect();
        for c in &gone {
            self.cc_drop_rows(c);
        }
        true
    }

    /// The chain rows to write with the state being saved (in the same transaction).
    pub fn chain_writes(&self) -> Vec<ChainWrite> {
        if self.chain_store.is_none() || !self.cc.loaded || self.cc.rows_bad {
            return Vec::new();
        }
        let mut out = Vec::new();
        if self.cc.wipe {
            out.push(("*".to_string(), None));
        }
        out.extend(self.cc.dirty.iter().map(|k| (k.clone(), self.cc.p.row(k))));
        out
    }

    /// What [`Self::chain_writes`] returned is stored.
    pub fn chain_written(&mut self) {
        if self.chain_store.is_none() || !self.cc.loaded || self.cc.rows_bad {
            return;
        }
        if std::mem::take(&mut self.cc.wipe) {
            self.cc.in_table.clear();
        }
        for k in std::mem::take(&mut self.cc.dirty) {
            if self.cc.p.row(&k).is_some() {
                self.cc.in_table.insert(k);
            } else {
                self.cc.in_table.remove(&k);
            }
        }
    }

    /// The state section (with the row count the store holds once `chain_writes` are in).
    pub(super) fn cc_export(&self) -> Vec<u8> {
        self.cc.export(self.chain_store.is_some())
    }

    /// In the notification extension: a checkpoint that verified, kept for the app. Its text is
    /// kept while its author device's own share has room (no other device's checkpoints or
    /// reads count against it); past that, its summary alone, so the app still follows the
    /// chain through it exactly.
    pub(super) fn cc_journal_checkpoint(&mut self, channel_id: &str, author: &str, payload: &str, summary: Summary) {
        let key = format!("{channel_id}|{author}");
        let h = &mut self.cc.h;
        let with_text = |v: &Vec<Kept>| v.iter().any(|k| k.payload.is_some());
        let authors_with_text = h.checkpoints.values().filter(|v| with_text(v)).count();
        let Some(list) = (if h.checkpoints.contains_key(&key) || h.checkpoints.len() < MAX_AUTHORS { Some(h.checkpoints.entry(key).or_default()) } else { None }) else {
            return; // (Past that bound nothing is kept: a gap it leaves is a break.)
        };
        let texts: Vec<&String> = list.iter().filter_map(|k| k.payload.as_ref()).collect();
        let room = texts.len() < MAX_JOURNAL_CHECKPOINTS
            && texts.iter().map(|t| t.len()).sum::<usize>() + payload.len() <= MAX_AUTHOR_BYTES
            && (!texts.is_empty() || authors_with_text < MAX_JOURNAL_AUTHORS);
        if room {
            list.push(Kept { summary, payload: Some(payload.to_string()) });
            return;
        }
        // The summary alone; merged into the last one when it continues it exactly.
        if let Some(last) = list.last_mut().filter(|k| k.payload.is_none()) {
            let l = &mut last.summary;
            if l.incarnation == summary.incarnation && summary.seq_from == l.seq_to + 1 && summary.prev == l.head {
                l.seq_to = summary.seq_to;
                l.head = summary.head;
                return;
            }
        }
        if list.iter().filter(|k| k.payload.is_none()).count() < MAX_JOURNAL_SUMMARIES {
            list.push(Kept { summary, payload: None });
        }
    }

    /// In the notification extension: a read, kept for the app if there is room (one that is
    /// not is only never judged: it reads as unconfirmed).
    pub(super) fn cc_journal_read(&mut self, channel_id: &str, fact: ReadFact) {
        let h = &self.cc.h;
        let fits = h.reads.get(channel_id).map_or(h.reads.len() < MAX_JOURNAL_CHANNELS, |v| v.len() < MAX_JOURNAL_READS);
        if fits {
            self.cc.h.reads.entry(channel_id.to_string()).or_default().push(fact);
        }
    }

    /// The app takes in what the notification extension saw: its checkpoints (in order per
    /// author device: in full, or as their summary), then its reads. A view that took a summary
    /// is unsure until its next full checkpoint, and the user is told.
    fn cc_take_journal(&mut self) {
        for (key, kept) in std::mem::take(&mut self.cc.h.checkpoints) {
            let Some((c, a)) = key.split_once('|') else { continue };
            let Some(author) = DeviceAddress::parse(a) else { continue };
            let mut told = false;
            for k in kept {
                match k.payload {
                    Some(payload) => self.cc_take_checkpoint(c, &author, &payload),
                    None => {
                        if self.cc_take_summary(c, &author, &k.summary) && !told {
                            told = true;
                            self.notices.push(SecurityNotice { kind: "channel_unsure".into(), user_id: author.user_id.clone(), device_id: c.to_string(), at_ms: now_ms(), was_verified: false });
                        }
                    }
                }
            }
        }
        for (c, facts) in std::mem::take(&mut self.cc.h.reads) {
            for f in facts {
                if let Some(author) = DeviceAddress::parse(&f.author) {
                    self.cc_record_read(&c, &f.row_id, &author, f.body_hash, f.dist, f.iteration);
                }
            }
        }
    }

    /// A summary the notification extension verified: the view follows the chain through it
    /// exactly (a break is a break), lists nothing, and is unsure. Whether it was taken.
    pub(super) fn cc_take_summary(&mut self, channel_id: &str, author: &DeviceAddress, s: &Summary) -> bool {
        let Some(broken) = self.cc_advance(channel_id, author, s) else { return false };
        let key = view_key(channel_id, author);
        if let Some(v) = self.cc.p.views.get_mut(&key) {
            v.unsure = true;
        }
        if broken {
            self.cc_flag(channel_id, author, author, "", Flag::Content);
        }
        true
    }

    /// Move `author`'s view in `channel_id` to the end of a verified checkpoint (`s`). `None`:
    /// not taken (an older incarnation, one already taken, or no room for another view);
    /// else whether the chain broke: it must continue the last one taken in the incarnation, or
    /// start a new incarnation from the start (the first one a reader sees may start anywhere:
    /// it may have joined mid-chain).
    fn cc_advance(&mut self, channel_id: &str, author: &DeviceAddress, s: &Summary) -> Option<bool> {
        let key_name = view_key(channel_id, author);
        if !self.cc.p.views.contains_key(&key_name) && self.cc.p.views.len() >= MAX_AUTHORS {
            return None;
        }
        let view = self.cc.p.views.entry(key_name.clone()).or_default();
        if s.incarnation < view.incarnation {
            return None;
        }
        let broken = if s.incarnation > view.incarnation {
            let broken = view.incarnation != 0 && (s.seq_from != 1 || s.prev != CHAIN_START);
            view.incarnation = s.incarnation;
            view.seq = 0;
            view.head = [0; 32];
            broken
        } else {
            if view.seq != 0 && s.seq_to <= view.seq {
                return None;
            }
            view.seq != 0 && (s.seq_from != view.seq + 1 || s.prev != view.head)
        };
        view.seq = s.seq_to;
        view.head = s.head;
        self.cc.touch_view(&key_name);
        Some(broken)
    }

    // ---- writing ----

    /// A channel body was just sealed (`channel_ciphertext`): into the ledger as an attempt,
    /// before it leaves (so a crash or a lost answer still lists it).
    pub(super) fn cc_note_sealed(&mut self, channel_id: &str, message_id: &str, text: &str, plaintext: &[u8], wire_body: &[u8]) {
        self.cc.last_sealed = None;
        if self.cc.off || self.pq.id.seed.is_none() || checkpoint_payload(text).is_some() || !plain(channel_id) || !plain(message_id) || !self.cc_ready() {
            return;
        }
        let Ok((dist, _chain, iteration)) = skwod_crypto::SignalStore::group_message_position(wire_body) else { return };
        if !self.cc.p.own.contains_key(channel_id) && self.cc.p.own.len() >= MAX_CHANNELS {
            return;
        }
        let ledger = self.cc.p.own.entry(channel_id.to_string()).or_insert_with(|| Ledger { incarnation: now_us(), ..Default::default() });
        if ledger.pending.is_empty() {
            ledger.pending_since = now_ms() as i64;
        }
        if ledger.pending.len() >= MAX_PENDING {
            // (Never one a checkpoint already went out with: see `Ledger::sent`.)
            ledger.pending.remove(ledger.sent as usize);
        }
        let dist = *dist.as_bytes();
        ledger.pending.push(Entry { op: Op::Attempt, message_id: message_id.to_string(), body_hash: Sha256::digest(plaintext).into(), dist, iteration });
        self.cc.touch_own(channel_id);
        self.cc.last_sealed = Some((channel_id.to_string(), message_id.to_string(), dist, iteration));
    }

    /// The server took the body just sealed as `op` (a post or an edit).
    pub(super) fn cc_record(&mut self, channel_id: &str, op: Op, message_id: &str) {
        let Some((c, m, dist, iteration)) = self.cc.last_sealed.take() else { return };
        if c != channel_id || m != message_id {
            return;
        }
        if let Some(e) = self.cc.p.own.get_mut(channel_id).and_then(|l| l.pending.iter_mut().rev().find(|e| e.dist == dist && e.iteration == iteration)) {
            e.op = op;
            self.cc.touch_own(channel_id);
        }
    }

    /// The checkpoint text for `channel_id` if one is due (`force`: any pending entry), and what
    /// the ledger becomes once it went out.
    pub(super) fn cc_checkpoint_due(&mut self, channel_id: &str, force: bool) -> Option<(String, Ledger)> {
        if self.cc.off || !self.cc_ready() {
            return None;
        }
        let ledger = self.cc.p.own.get(channel_id)?;
        let now = now_ms() as i64;
        let due = ledger.pending.len() >= CHECKPOINT_EVERY || now - ledger.pending_since > CHECKPOINT_AFTER_MS;
        if ledger.pending.is_empty() || !(force || (due && now >= ledger.retry_at)) {
            return None;
        }
        let local = self.local().ok()?;
        let secret = PqSecret::from_seed(self.pq.id.seed?);
        let entries: Vec<Entry> = ledger.pending.iter().take(if ledger.sent > 0 { ledger.sent as usize } else { MAX_ENTRIES }).cloned().collect();
        let seq_from = ledger.seq + 1;
        let chain = chain_id(&local.device_id, ledger.incarnation);
        let head = fold(channel_id, &chain, seq_from, ledger.head, &entries);
        let seq_to = ledger.seq + entries.len() as u64;
        let cp = Checkpoint { channel_id: channel_id.into(), chain_id: chain, author_user_id: local.user_id.clone(), author_ec_ik: self.store.identity_key(), seq: seq_to, head };
        let wire = Wire { incarnation: ledger.incarnation, seq_from, prev: ledger.head, entries: entries.clone(), sig: secret.sign_checkpoint(&cp) };
        let mut bytes = vec![WIRE_V1];
        bytes.extend(postcard::to_stdvec(&wire).ok()?);
        let rest = ledger.pending[entries.len()..].to_vec();
        let next = Ledger { incarnation: ledger.incarnation, seq: seq_to, head, pending_since: if rest.is_empty() { 0 } else { ledger.pending_since }, pending: rest, fails: 0, retry_at: 0, sent: 0 };
        Some((format!("{CHECKPOINT_PREFIX}{}", B64.encode(bytes)), next))
    }

    /// Send the checkpoint for `channel_id` if one is due. A failure backs off; after
    /// [`MAX_SEND_FAILS`] in a row the ledger is dropped.
    pub(super) async fn cc_send_due(&mut self, channel_id: &str, force: bool) {
        let Some((text, next)) = self.cc_checkpoint_due(channel_id, force) else { return };
        // On record before it leaves (it is saved with the ratchets, ahead of the request): a
        // crash or a lost answer must not have the next one name other entries.
        if let Some(l) = self.cc.p.own.get_mut(channel_id) {
            l.sent = (l.pending.len() - next.pending.len()) as u8;
            self.cc.touch_own(channel_id);
        }
        let id = skwod_crypto::new_distribution_id().to_string();
        let sent = Box::pin(self.send_channel_message_as(channel_id, &id, &text, None, &[])).await.is_ok();
        // Entries sealed while it was on the wire (none: the engine is held) stay pending.
        self.cc.touch_own(channel_id);
        if sent {
            self.cc.p.own.insert(channel_id.to_string(), next);
        } else if let Some(l) = self.cc.p.own.get_mut(channel_id) {
            l.fails = l.fails.saturating_add(1);
            if l.fails >= MAX_SEND_FAILS {
                self.cc.p.own.remove(channel_id);
            } else {
                l.retry_at = now_ms() as i64 + (RETRY_MS << l.fails.min(7)).min(24 * 60 * 60 * 1000);
            }
        }
    }

    /// Checkpoints due in any channel (at sync).
    pub(super) async fn cc_maintain(&mut self) {
        // (The notification extension sends nothing of this: the app does, next time.)
        if self.passive || !self.cc_ready() {
            return;
        }
        let now = now_ms() as i64;
        let channels: Vec<String> = self.cc.p.own.iter().filter(|(_, l)| !l.pending.is_empty() && now >= l.retry_at).map(|(c, _)| c.clone()).collect();
        for c in channels.into_iter().take(16) {
            self.cc_send_due(&c, false).await;
        }
    }

    // ---- reading ----

    /// A channel body from `author` in `scope` just opened (`open_channel_message`): `plaintext`
    /// as sealed, `body_id` the message id it names, `text` its text. A checkpoint is taken now;
    /// anything else waits for [`Self::cc_commit_read`] (its row).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn cc_on_read(&mut self, scope: &str, author: &DeviceAddress, dist: [u8; 16], iteration: u32, body_id: &str, plaintext: &[u8], text: &str) {
        self.cc.pending_read = None;
        if self.cc.off || self.cc.raw.is_some() {
            return;
        }
        let Some(channel_id) = scope.strip_prefix("channel:") else { return };
        if let Some(payload) = checkpoint_payload(text) {
            if payload.len() > MAX_PAYLOAD {
                return;
            }
            if self.cc_ready() {
                self.cc_take_checkpoint(channel_id, author, payload);
            } else if self.passive {
                // Opened once only: kept for the app to take in.
                // Opened once only: kept for the app, if it is the author device's (verified
                // here: nothing unverified takes room).
                if let Some((wire, head, seq_to)) = self.cc_verify(channel_id, author, payload) {
                    let summary = Summary { incarnation: wire.incarnation, seq_from: wire.seq_from, seq_to, prev: wire.prev, head };
                    self.cc_journal_checkpoint(channel_id, &author.name().unwrap_or_default(), payload, summary);
                }
            }
            return;
        }
        self.cc.pending_read = Some(PendingRead { channel_id: channel_id.to_string(), author: author.clone(), body_id: body_id.to_string(), body_hash: Sha256::digest(plaintext).into(), dist, iteration });
    }

    /// The body just opened was served as row `row_id` of `channel_id` by `author`: recorded
    /// (only when the body names exactly that row) and checked. Whether it was recorded: then
    /// `author` is the author device decryption confirmed for that row.
    pub(super) fn cc_commit_read(&mut self, channel_id: &str, row_id: &str, author: &DeviceAddress) -> bool {
        let Some(r) = self.cc.pending_read.take() else { return false };
        if r.channel_id != channel_id || r.body_id != row_id || &r.author != author {
            return false;
        }
        if !self.cc_ready() {
            if self.passive && plain(channel_id) && plain(row_id) && author.name().is_ok_and(|n| plain(&n)) {
                self.cc_journal_read(channel_id, ReadFact { row_id: row_id.to_string(), author: author.name().unwrap_or_default(), body_hash: r.body_hash, dist: r.dist, iteration: r.iteration });
            }
            return false;
        }
        self.cc_record_read(channel_id, row_id, author, r.body_hash, r.dist, r.iteration)
    }

    /// Record (and check) a read: `row_id` of `channel_id` opened as `author`'s body.
    fn cc_record_read(&mut self, channel_id: &str, row_id: &str, author: &DeviceAddress, body_hash: [u8; 32], dist: [u8; 16], iteration: u32) -> bool {
        if !plain(channel_id) || !plain(row_id) || !author.name().is_ok_and(|n| plain(&n)) {
            return false;
        }
        if !self.cc.p.seen.contains_key(channel_id) && self.cc.p.seen.len() >= MAX_CHANNELS {
            return false;
        }
        self.cc.p.clock += 1;
        let at = self.cc.p.clock;
        let key = seen_key(row_id, author);
        let seen = self.cc.p.seen.entry(channel_id.to_string()).or_default();
        if !seen.contains_key(&key) && seen.len() >= MAX_SEEN_PER_CHANNEL {
            // The oldest read goes (a flag is kept apart, in `flagged`): the new one is always
            // recorded and checked.
            if let Some(oldest) = seen.iter().min_by_key(|(_, s)| s.at).map(|(k, _)| k.clone()) {
                seen.remove(&oldest);
                self.cc.touch_seen(channel_id, &oldest);
            }
        }
        let seen = self.cc.p.seen.entry(channel_id.to_string()).or_default();
        seen.insert(key.clone(), Seen { author: author.name().unwrap_or_default(), body_hash, dist, iteration, at });
        self.cc.touch_seen(channel_id, &key);
        if self.cc_check(channel_id, author, row_id) == Some(false) {
            self.cc_flag(channel_id, author, author, row_id, Flag::Content);
        }
        true
    }

    /// Does what `author` was read as under row `row_id` agree with its checkpoints? `None`: no
    /// checkpoint judges it.
    fn cc_check(&self, channel_id: &str, author: &DeviceAddress, row_id: &str) -> Option<bool> {
        let s = self.cc.p.seen.get(channel_id)?.get(&seen_key(row_id, author))?;
        let view = self.cc.p.views.get(&view_key(channel_id, author))?;
        if let Some((_, e)) = view.listed.get(&(s.dist, s.iteration)) {
            return Some(e.message_id == row_id && e.body_hash == s.body_hash);
        }
        // Covered and not listed: inserted. Not covered (or below what is kept): not judged.
        view.covers(&s.dist, s.iteration).then_some(false)
    }

    /// Row `row_id`, as read from `read_from`, is not what `author`'s chain says (`row_id`
    /// empty: the chain itself broke). A flag is never dropped to make room: past the bound the
    /// author's view is marked as a whole.
    fn cc_flag(&mut self, channel_id: &str, author: &DeviceAddress, read_from: &DeviceAddress, row_id: &str, kind: Flag) {
        let mut full = false;
        if !row_id.is_empty() {
            let key = seen_key(row_id, read_from);
            let store = match kind {
                Flag::Content => &mut self.cc.p.flagged,
                Flag::Place => &mut self.cc.p.flagged_place,
            };
            let f = store.entry(channel_id.to_string()).or_default();
            if !f.contains(&key) {
                if f.len() >= MAX_FLAGGED_PER_CHANNEL {
                    full = true;
                } else {
                    f.push(key);
                    self.cc.touch_flags(channel_id);
                }
            }
        }
        if full {
            // The view the integrity check consults for that read: the device it was read from
            // (made for this if there is none; a marked view holds nothing else).
            let rkey = view_key(channel_id, read_from);
            if self.cc.p.views.contains_key(&rkey) || self.cc.p.views.len() < 2 * MAX_AUTHORS {
                let v = self.cc.p.views.entry(rkey.clone()).or_default();
                if !v.tainted {
                    v.tainted = true;
                    self.cc.touch_view(&rkey);
                }
            }
        }
        let vkey = view_key(channel_id, author);
        let Some(view) = self.cc.p.views.get_mut(&vkey) else { return };
        let tell = !view.told;
        view.told = true;
        if tell {
            self.cc.touch_view(&vkey);
        }
        if tell {
            self.notices.push(SecurityNotice { kind: "channel_unconfirmed".into(), user_id: author.user_id.clone(), device_id: channel_id.to_string(), at_ms: now_ms(), was_verified: false });
        }
    }

    /// A checkpoint from `author` in `channel_id` (`payload`: base64 after the prefix).
    /// A checkpoint from `author` in `channel_id`, if it verifies under the PQ key anchored for
    /// that device: as it travels, its head and its last sequence number.
    fn cc_verify(&self, channel_id: &str, author: &DeviceAddress, payload: &str) -> Option<(Wire, [u8; 32], u64)> {
        if payload.len() > MAX_PAYLOAD || !plain(channel_id) || !author.name().is_ok_and(|n| plain(&n)) {
            return None;
        }
        let pin = self.pinned_identity(author)?;
        let key = self.pq_anchor(&pin)?;
        let bytes = B64.decode(payload).ok()?;
        let wire = bytes.strip_prefix(&[WIRE_V1]).and_then(|b| postcard::from_bytes::<Wire>(b).ok())?;
        if wire.entries.is_empty() || wire.entries.len() > MAX_ENTRIES || wire.seq_from == 0 {
            return None;
        }
        let chain = chain_id(&author.device_id, wire.incarnation);
        let head = fold(channel_id, &chain, wire.seq_from, wire.prev, &wire.entries);
        let seq_to = wire.seq_from + wire.entries.len() as u64 - 1;
        let cp = Checkpoint { channel_id: channel_id.into(), chain_id: chain, author_user_id: author.user_id.clone(), author_ec_ik: pin, seq: seq_to, head };
        // Not the author's: as if it never came (it is filed apart, never shown).
        key.verify_checkpoint(&cp, &wire.sig).then_some((wire, head, seq_to))
    }

    fn cc_take_checkpoint(&mut self, channel_id: &str, author: &DeviceAddress, payload: &str) {
        let Some((wire, head, seq_to)) = self.cc_verify(channel_id, author, payload) else { return };
        let summary = Summary { incarnation: wire.incarnation, seq_from: wire.seq_from, seq_to, prev: wire.prev, head };
        let Some(broken) = self.cc_advance(channel_id, author, &summary) else { return };
        let key_name = view_key(channel_id, author);
        let view = self.cc.p.views.get_mut(&key_name).expect("advanced");
        view.unsure = false;
        view.list(wire.seq_from, &wire.entries);
        // What was already read from this author in the channel, against the new checkpoint.
        let name = author.name().unwrap_or_default();
        let read: Vec<String> = self
            .cc
            .p
            .seen
            .get(channel_id)
            .map(|s| s.iter().filter(|(_, x)| x.author == name).filter_map(|(k, _)| k.split('|').next().map(str::to_string)).collect())
            .unwrap_or_default();
        let bad: Vec<String> = read.into_iter().filter(|m| self.cc_check(channel_id, author, m) == Some(false)).collect();
        for m in &bad {
            self.cc_flag(channel_id, author, author, m, Flag::Content);
        }
        if broken {
            self.cc_flag(channel_id, author, author, "", Flag::Content);
        }
    }

    /// A page of channel rows as the host served them, contiguous in written order, oldest
    /// first (NOT a catch-up page of changed rows). `rows`: every row's id, tombstones and rows
    /// from anyone included, with the author device decryption confirmed for it on this page
    /// (`None`: not opened now). The host's author fields are never used: a row not opened now
    /// is attributed by what this device read under that id before, or not at all (then it is
    /// only a position). For each author device's chain:
    /// - a listed post served only as a row another author device wrote is altered;
    /// - a listed post the host left out between two listed posts it served is removed;
    /// - listed posts served out of their written order are reordered.
    pub(super) fn cc_check_page(&mut self, channel_id: &str, rows: &[(String, Option<DeviceAddress>)]) {
        if self.cc.off || !self.cc_ready() {
            return;
        }
        // Who wrote each row, as far as decryption ever said.
        let written_by: Vec<Vec<String>> = rows
            .iter()
            .map(|(id, by)| match by {
                Some(a) => a.name().into_iter().collect(),
                None => {
                    let prefix = format!("{id}|");
                    self.cc.p.seen.get(channel_id).map(|s| s.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)).map(|(_, x)| x.author.clone()).collect()).unwrap_or_default()
                }
            })
            .collect();
        let prefix = format!("{channel_id}|");
        let views: Vec<(String, Vec<(u64, String)>)> = self
            .cc
            .p
            .views
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, v)| {
                let mut posts: Vec<(u64, String)> = v.listed.values().filter(|(_, e)| e.op == Op::Post).map(|(s, e)| (*s, e.message_id.clone())).collect();
                posts.sort();
                posts.dedup_by(|a, b| a.1 == b.1);
                (k[prefix.len()..].to_string(), posts)
            })
            .collect();
        for (author_name, posts) in views {
            let Some(author) = DeviceAddress::parse(&author_name) else { continue };
            let mut altered: Vec<(String, DeviceAddress)> = Vec::new();
            // Where each listed post was served: as this author's row, else as a row nobody is
            // known to have written (a position only), else as another author's (altered).
            let mut served: Vec<(usize, usize)> = Vec::new();
            for (i, (_, m)) in posts.iter().enumerate() {
                let at = |pick: &dyn Fn(&Vec<String>) -> bool| rows.iter().zip(&written_by).position(|((id, _), by)| id == m && pick(by));
                if let Some(p) = at(&|by| by.contains(&author_name)) {
                    served.push((i, p));
                } else if let Some(p) = at(&|by| by.is_empty()) {
                    served.push((i, p));
                } else if let Some(p) = at(&|_| true) {
                    if let Some(other) = written_by[p].first().and_then(|n| DeviceAddress::parse(n)) {
                        altered.push((m.clone(), other));
                    }
                    served.push((i, p));
                }
            }
            let mut bad = Vec::new();
            for w in served.windows(2) {
                // Removed: a listed post between two served ones is not served at all.
                for (_, m) in &posts[w[0].0 + 1..w[1].0] {
                    bad.push(m.clone());
                }
                // Reordered: served positions must rise with the written order.
                if w[1].1 < w[0].1 {
                    bad.push(posts[w[1].0].1.clone());
                }
            }
            for (m, other) in altered {
                self.cc_flag(channel_id, &author, &other, &m, Flag::Content);
            }
            for m in bad {
                self.cc_flag(channel_id, &author, &author, &m, Flag::Place);
            }
        }
    }

    // ---- reading the result ----

    /// How the channel message `message_id` this device read stands.
    pub fn channel_message_integrity(&mut self, channel_id: &str, message_id: &str) -> Integrity {
        if !self.cc_ready() {
            return Integrity::Unconfirmed;
        }
        // The latest read of this row (a sibling's edit names another device): judged only by
        // the chain of the author device it was read from.
        let prefix = format!("{message_id}|");
        let Some(s) = self.cc.p.seen.get(channel_id).and_then(|s| s.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)).max_by_key(|(_, s)| s.at).map(|(_, s)| s)) else {
            // The read itself was evicted since: a flag raised then still stands, and so does a
            // mark on any author device here (whose device it was is no longer known).
            let flagged = [&self.cc.p.flagged, &self.cc.p.flagged_place].iter().any(|store| store.get(channel_id).is_some_and(|f| f.iter().any(|k| k.starts_with(&prefix))));
            let cp = format!("{channel_id}|");
            let tainted = self.cc.p.views.range(cp.clone()..).take_while(|(k, _)| k.starts_with(&cp)).any(|(_, v)| v.tainted);
            return if flagged || tainted { Integrity::Mismatch } else { Integrity::Unconfirmed };
        };
        let Some(author) = DeviceAddress::parse(&s.author) else { return Integrity::Unconfirmed };
        let key = seen_key(message_id, &author);
        if [&self.cc.p.flagged, &self.cc.p.flagged_place].iter().any(|store| store.get(channel_id).is_some_and(|f| f.contains(&key))) {
            return Integrity::Mismatch;
        }
        if self.cc.p.views.get(&view_key(channel_id, &author)).is_some_and(|v| v.tainted) {
            return Integrity::Mismatch;
        }
        if self.pinned_identity(&author).and_then(|pin| self.pq_anchor(&pin)).is_none() {
            return Integrity::Classical;
        }
        let unsure = self.cc.p.views.get(&view_key(channel_id, &author)).is_some_and(|v| v.unsure);
        match self.cc_check(channel_id, &author, message_id) {
            Some(true) if !unsure => Integrity::Confirmed,
            Some(false) => Integrity::Mismatch,
            _ => Integrity::Unconfirmed,
        }
    }

    /// The user's reset of a channel's chain checks, after looking into a warning: each author
    /// device's place in its chain is forgotten (incarnation, sequence number, head, whether
    /// the user was told), so its next checkpoint is taken afresh, as if this device had just
    /// joined. What earlier checkpoints listed is forgotten with it and the view is unsure, so
    /// nothing from that device here confirms until a full verified checkpoint is taken again.
    /// Every mark already raised stays: flags for altered, inserted, removed or reordered
    /// messages, and the mark on a device that had more of them than are kept one by one.
    pub fn reset_channel_integrity(&mut self, channel_id: &str) {
        if !self.cc_ready() {
            return;
        }
        let prefix = format!("{channel_id}|");
        let mut touched = Vec::new();
        for (k, v) in self.cc.p.views.range_mut(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)) {
            v.incarnation = 0;
            v.seq = 0;
            v.head = [0; 32];
            v.told = false;
            v.unsure = true;
            v.listed.clear();
            v.ranges.clear();
            touched.push(k.clone());
        }
        for k in touched {
            self.cc.touch_view(&k);
        }
    }

    /// The channel is gone from this device (deleted by its owner, or "Delete my copy"): so is
    /// every record of its messages here (ids, hashes, authors), ours and others'. What was
    /// flagged there goes too: a channel an owner deleted is never shown again, and one whose
    /// copy the user deleted starts over if it comes back, like any channel just joined.
    pub(super) fn cc_forget_channel(&mut self, channel_id: &str) {
        let prefix = format!("{channel_id}|");
        self.cc.h.checkpoints.retain(|k, _| !k.starts_with(&prefix));
        self.cc.h.reads.remove(channel_id);
        if self.cc.last_sealed.as_ref().is_some_and(|(c, ..)| c == channel_id) {
            self.cc.last_sealed = None;
        }
        if self.cc.pending_read.as_ref().is_some_and(|r| r.channel_id == channel_id) {
            self.cc.pending_read = None;
        }
        if !self.cc_ready() {
            self.cc.forget.insert(channel_id.to_string());
            return;
        }
        self.cc_drop_rows(channel_id);
    }

    fn cc_drop_rows(&mut self, channel_id: &str) {
        let prefix = format!("{channel_id}|");
        let gone: Vec<String> = self.cc.p.keys().into_iter().filter(|k| key_parts(k).is_some_and(|(_, parts)| parts.first() == Some(&channel_id))).collect();
        self.cc.p.own.remove(channel_id);
        self.cc.p.views.retain(|k, _| !k.starts_with(&prefix));
        self.cc.p.seen.remove(channel_id);
        self.cc.p.flagged.remove(channel_id);
        self.cc.p.flagged_place.remove(channel_id);
        // Deleted from the store with the next save (`chain_writes`).
        self.cc.dirty.extend(gone);
    }

    /// Load the chain rows now if they are not yet (so that `pq_status` can say whether they
    /// read). Does nothing in the notification extension.
    pub fn load_channel_chains(&mut self) {
        self.cc_ready();
    }

    pub(super) fn cc_unreadable(&self) -> bool {
        self.cc.raw.is_some() || self.cc.rows_bad
    }

    /// The user's repair: the section and every row start over.
    pub(super) fn cc_reset_unreadable(&mut self) {
        if self.cc.raw.is_some() || self.cc.rows_bad {
            let off = self.cc.off;
            self.cc = ChainState { loaded: true, had_header: true, wipe: true, off, ..Default::default() };
        }
    }

    /// Behave as a build without checkpoints (interop tests).
    #[doc(hidden)]
    pub fn set_channel_checkpoints_off_for_test(&mut self, off: bool) {
        self.cc.off = off;
    }

    /// Send any pending checkpoint for `channel_id` now (tests).
    #[doc(hidden)]
    pub async fn flush_channel_checkpoint_for_test(&mut self, channel_id: &str) {
        self.cc_send_due(channel_id, true).await;
    }
}
