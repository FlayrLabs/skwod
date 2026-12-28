//! The outbox: nothing a person sends is lost because the network was not there.
//!
//! Every user-initiated write — a chat line, a feed post, a story, a comment, a game move, a
//! forward (all of them channel messages), an edit, a delete, a reaction, and their DM
//! counterparts — can be QUEUED instead of sent. Queueing is local and instant: the operation
//! is written to the encrypted cache, an own message appears in history at once, and
//! `flush_outbox` delivers the queue whenever it can (call it after queueing, on reconnect, at
//! launch and on a slow timer).
//!
//! **Exactly once.** A message's id is chosen here, before the first attempt, and is the same
//! on every retry. For a channel message the server files an author's id once and answers a
//! repeat with the original's answer (`messages.rs`, `resent`); for a DM the receiving device
//! files an id once (`insert_message_if_absent`). So "the request went out but the answer was
//! lost" — the case an outbox exists for — is retried without a duplicate.
//!
//! **Order.** Operations of one conversation are delivered in the order they were queued: while
//! one is waiting for the network, the ones behind it in the same conversation wait too. One
//! that FAILED for good (refused by the server, too large, …) steps aside — it is shown as
//! failed with the reason and the user retries or discards it — and does not hold the rest up.
//!
//! **Attachments** do not hold up the rest: a flush delivers everything that is ready first and
//! then uploads; only the conversation of the message that carries the attachment waits for it. A
//! flush that is uploading returns, between two chunks, as soon as something else is queued.
//!
//! **Changed on its way.** An entry is marked (`tried`) in the moment its request is about to
//! leave, and what is sent is the entry as it is THEN. Until that mark an edit changes what will
//! be sent and a delete takes it back; after it, both are operations of their own behind it.
//!
//! **States.** `sending` (queued or being retried), `held` and `failed` (needs the user). A
//! delivered operation simply leaves the queue.
//!
//! **On hold** (build 55). A direct-message operation to a contact whose security key changed
//! and who is not accepted yet (`Engine::contact_held`) is `held`: it is not encrypted to
//! anyone, it is not a failure and costs no attempt, and what comes after it in the same
//! conversation waits behind it. Once the user accepts (or verifies) — here or on one of their
//! own other devices — the next flush sends it, in order. If the user blocks the new key
//! instead, it is no longer held and goes to the contact's trusted devices, or fails ("Not
//! sent") when they have none.

use skwod_sync::cache::OutboxItem;
use skwod_sync::{ClientError, EngineError, SELF_AUTHOR};

use crate::{now_ms, CoreError, SkwodClient};

const MAX_QUEUED: usize = 2_000;
/// Non-network errors get this many tries before the operation is marked failed (a sender key
/// that has not arrived yet, a device list mid-change).
const SOFT_TRIES: u32 = 3;
const MAX_BACKOFF_MS: i64 = 5 * 60 * 1000;

/// A queued operation, for the UI.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingSend {
    /// The queue entry (pass to `retry_send` / `discard_send`).
    pub local_id: String,
    /// `channel:<id>` or `dm:<id>`.
    pub scope: String,
    /// The message this operation sends or changes — match it against history rows.
    pub message_id: String,
    /// `send`, `edit`, `delete` or `reaction`.
    pub kind: String,
    /// `sending`, `held` (waiting for the user to accept `held_for`'s new key), `confirming`
    /// (waiting for `confirming_for`'s device to confirm its session) or `failed`.
    pub state: String,
    /// For `failed`: a sentence to show.
    pub error: Option<String>,
    pub attempts: u32,
    pub created_at: i64,
    /// For `held`: the contact whose new security key it waits for. Show "On hold — waiting
    /// for you to accept <Name>'s new key".
    #[uniffi(default = None)]
    pub held_for: Option<String>,
    /// 0.57: held back on purpose until this time (ms; `queue_*_after`), 0 for none. Show "in a
    /// moment" for it, not a stuck send.
    #[uniffi(default = 0)]
    pub not_before: i64,
    /// 0.57: not held back itself, but queued behind an entry of the same conversation that is
    /// (its message id): it goes out right after that one. Show "Waiting to send".
    #[uniffi(default = None)]
    pub waiting_behind: Option<String>,
    /// For `confirming`: the contact whose device has not yet confirmed its session (it is
    /// waiting, not failed). Show "Waiting to confirm <Name>'s device…".
    #[uniffi(default = None)]
    pub confirming_for: Option<String>,
    /// 0.57: for a `reaction`, the emoji queued and whether it removes it, so the app can show
    /// a reaction that has not gone out yet (a staggered like) as it will be.
    #[uniffi(default = None)]
    pub reaction: Option<String>,
    #[uniffi(default = false)]
    pub remove: bool,
}

/// What a flush did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, uniffi::Record)]
pub struct OutboxReport {
    /// Delivered by this flush.
    pub sent: u32,
    /// Still waiting (no network, or behind something that is).
    pub pending: u32,
    /// Need the user (`retry_send` / `discard_send`).
    pub failed: u32,
    /// On hold for a contact's new security key (build 55).
    #[uniffi(default = 0)]
    pub held: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Op {
    ChannelSend { text: String, reply_to_id: Option<String>, blob_ids: Vec<String>, uploads: Vec<String> },
    ChannelEdit { text: String },
    ChannelDelete,
    ChannelReaction { emoji: String, remove: bool },
    DmSend { peers: Vec<String>, text: String, reply_to_id: Option<String>, uploads: Vec<String> },
    DmEdit { peers: Vec<String>, text: String },
    /// `blobs`: the files the message carried, which go from the host once it is deleted.
    DmDelete { peers: Vec<String>, blobs: Vec<String> },
    DmReaction { peers: Vec<String>, emoji: String, remove: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub local_id: String,
    /// `channel:<id>` / `dm:<id>`.
    pub scope: String,
    pub message_id: String,
    pub op: Op,
    pub failed: bool,
    pub attempts: u32,
    pub error: Option<String>,
    /// Not before this time (ms).
    pub next_at: i64,
    pub created_at: i64,
    /// On hold for this contact's new security key (build 55; absent in older entries).
    pub held: Option<String>,
    /// 0.57: held back on purpose until this time (ms; `queue_*_after`). Unlike `next_at`, which
    /// edits, retries and a released hold reset, nothing clears it: no flush delivers the entry
    /// before it. 0 (absent in older entries) for none.
    pub not_before: i64,
    /// Waiting for this contact's device to confirm its session (post-quantum session proof),
    /// since this time (ms): not a failure, no attempt counted, until [`CONFIRM_DEADLINE_MS`].
    pub confirming: Option<(String, i64)>,
    /// A request for it left this device (or was about to), and nothing says it did not arrive.
    pub tried: bool,
    /// For an edit or a delete: the row it changed, as it was (absent in older entries).
    pub before: Option<Before>,
}

/// What an edit or a delete changed on this device when it was queued, to put back if it is
/// refused. The server then has nothing new, so no sync would ever bring it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Before {
    /// Where the row is (`channel:`, `aux:` or `dm:`).
    pub scope: String,
    pub content: Option<String>,
    pub is_edited: bool,
    pub is_pinned: bool,
}

fn strings(v: &serde_json::Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(str::to_string)).collect()
}

impl Entry {
    fn kind(&self) -> &'static str {
        match self.op {
            Op::ChannelSend { .. } | Op::DmSend { .. } => "send",
            Op::ChannelEdit { .. } | Op::DmEdit { .. } => "edit",
            Op::ChannelDelete | Op::DmDelete { .. } => "delete",
            Op::ChannelReaction { .. } | Op::DmReaction { .. } => "reaction",
        }
    }

    /// The attachments it carries that this device uploads.
    fn uploads(&self) -> &[String] {
        match &self.op {
            Op::ChannelSend { uploads, .. } | Op::DmSend { uploads, .. } => uploads,
            _ => &[],
        }
    }

    fn target(&self) -> &str {
        self.scope.split_once(':').map(|(_, id)| id).unwrap_or_default()
    }

    fn to_item(&self) -> OutboxItem {
        let (kind, mut body) = match &self.op {
            Op::ChannelSend { text, reply_to_id, blob_ids, uploads } => {
                ("channel_send", serde_json::json!({ "text": text, "reply_to_id": reply_to_id, "blob_ids": blob_ids, "uploads": uploads }))
            }
            Op::ChannelEdit { text } => ("channel_edit", serde_json::json!({ "text": text })),
            Op::ChannelDelete => ("channel_delete", serde_json::json!({})),
            Op::ChannelReaction { emoji, remove } => ("channel_reaction", serde_json::json!({ "emoji": emoji, "remove": remove })),
            Op::DmSend { peers, text, reply_to_id, uploads } => ("dm_send", serde_json::json!({ "peers": peers, "text": text, "reply_to_id": reply_to_id, "uploads": uploads })),
            Op::DmEdit { peers, text } => ("dm_edit", serde_json::json!({ "peers": peers, "text": text })),
            Op::DmDelete { peers, blobs } => ("dm_delete", serde_json::json!({ "peers": peers, "blobs": blobs })),
            Op::DmReaction { peers, emoji, remove } => ("dm_reaction", serde_json::json!({ "peers": peers, "emoji": emoji, "remove": remove })),
        };
        body["kind"] = kind.into();
        body["message_id"] = self.message_id.clone().into();
        body["failed"] = self.failed.into();
        body["attempts"] = self.attempts.into();
        body["error"] = self.error.clone().into();
        body["next_at"] = self.next_at.into();
        body["tried"] = self.tried.into();
        if self.not_before > 0 {
            body["not_before"] = self.not_before.into();
        }
        if let Some(b) = &self.before {
            body["before"] = serde_json::json!({ "scope": b.scope, "content": b.content, "is_edited": b.is_edited, "is_pinned": b.is_pinned });
        }
        if let Some(user) = &self.held {
            body["held_for"] = user.clone().into();
        }
        if let Some((user, since)) = &self.confirming {
            body["confirming_for"] = user.clone().into();
            body["confirming_since"] = (*since).into();
        }
        OutboxItem { local_id: self.local_id.clone(), scope: self.scope.clone(), content: body.to_string(), reply_to_id: None, created_at: self.created_at }
    }

    fn from_item(item: &OutboxItem) -> Option<Entry> {
        let v: serde_json::Value = serde_json::from_str(&item.content).ok()?;
        let s = |k: &str| v[k].as_str().map(str::to_string);
        let text = || s("text").unwrap_or_default();
        let peers = || strings(&v["peers"]);
        let emoji = || s("emoji").unwrap_or_default();
        let remove = v["remove"].as_bool().unwrap_or(false);
        let op = match v["kind"].as_str()? {
            "channel_send" => Op::ChannelSend { text: text(), reply_to_id: s("reply_to_id"), blob_ids: strings(&v["blob_ids"]), uploads: strings(&v["uploads"]) },
            "channel_edit" => Op::ChannelEdit { text: text() },
            "channel_delete" => Op::ChannelDelete,
            "channel_reaction" => Op::ChannelReaction { emoji: emoji(), remove },
            "dm_send" => Op::DmSend { peers: peers(), text: text(), reply_to_id: s("reply_to_id"), uploads: strings(&v["uploads"]) },
            "dm_edit" => Op::DmEdit { peers: peers(), text: text() },
            "dm_delete" => Op::DmDelete { peers: peers(), blobs: strings(&v["blobs"]) },
            "dm_reaction" => Op::DmReaction { peers: peers(), emoji: emoji(), remove },
            _ => return None,
        };
        Some(Entry {
            local_id: item.local_id.clone(),
            scope: item.scope.clone(),
            message_id: s("message_id")?,
            op,
            failed: v["failed"].as_bool().unwrap_or(false),
            attempts: v["attempts"].as_u64().unwrap_or(0) as u32,
            error: s("error"),
            next_at: v["next_at"].as_i64().unwrap_or(0),
            created_at: item.created_at,
            held: s("held_for"),
            not_before: v["not_before"].as_i64().unwrap_or(0),
            confirming: s("confirming_for").map(|u| (u, v["confirming_since"].as_i64().unwrap_or(0))),
            // An entry of an older build that was attempted may have arrived.
            tried: v["tried"].as_bool().unwrap_or(v["attempts"].as_u64().unwrap_or(0) > 0),
            before: v["before"]["scope"].as_str().map(|scope| Before {
                scope: scope.to_string(),
                content: v["before"]["content"].as_str().map(str::to_string),
                is_edited: v["before"]["is_edited"].as_bool().unwrap_or(false),
                is_pinned: v["before"]["is_pinned"].as_bool().unwrap_or(false),
            }),
        })
    }
}

/// What a failed attempt means for the entry.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The network or the server was not there: keep trying, however long it takes. Everything
    /// queued waits for the next pass (there is no point knocking for each entry).
    Wait,
    /// Not now for THIS operation's target — a rate limit on it (429: e.g. the per-target prekey
    /// bundle limit, shared by all of the account's devices), a 425 or a 500: keep trying, with a
    /// backoff, while only its own conversation waits behind it. Everything else goes ahead.
    WaitScope,
    /// Might pass on another try (keys in flight); becomes `Fatal` after [`SOFT_TRIES`].
    Soft(String),
    /// It will not go through as it is: show the sentence, let the user decide.
    Fatal(String),
    /// The thing is already as asked (deleting what is gone): done.
    Done,
}

/// The most of the host's own sentence shown as the reason a send failed (audit L8).
const MAX_SERVER_SENTENCE_CHARS: usize = 160;

/// The host's own reason for refusing a send, as the app may show it (audit L8): one line, no
/// control or direction-changing characters, at most [`MAX_SERVER_SENTENCE_CHARS`]. It is the
/// host's text, so it can say little and cannot take over the screen.
fn server_sentence(body: &str) -> Option<String> {
    let raw = serde_json::from_str::<serde_json::Value>(body).ok().and_then(|v| v["error"].as_str().map(str::to_string))?;
    let bidi = |c: char| matches!(c, '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let cleaned: String = raw.chars().map(|c| if c.is_whitespace() { ' ' } else { c }).filter(|c| !c.is_control() && !bidi(*c)).collect();
    let line = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.is_empty() {
        return None;
    }
    if line.chars().count() <= MAX_SERVER_SENTENCE_CHARS {
        return Some(line);
    }
    let cut: String = line.chars().take(MAX_SERVER_SENTENCE_CHARS - 1).collect();
    Some(format!("{}…", cut.trim_end()))
}

/// What a send waiting for a contact's device to confirm its session does on this pass.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConfirmStep {
    /// Past the deadline: "Not sent".
    Fail,
    /// The device is still unconfirmed: keeps its place, and its conversation waits behind it.
    Wait,
    /// The session is proven (or a fresh one can be set up): try again now.
    Go,
}

pub(crate) fn confirm_step(confirming: Option<&(String, i64)>, now: i64, still_unconfirmed: bool) -> ConfirmStep {
    match confirming {
        None => ConfirmStep::Go,
        Some((_, since)) if now - since > CONFIRM_DEADLINE_MS => ConfirmStep::Fail,
        Some(_) if still_unconfirmed => ConfirmStep::Wait,
        Some(_) => ConfirmStep::Go,
    }
}

/// A send refused again because `user`'s device is unconfirmed: waiting, since it was first
/// refused (the deadline never restarts).
pub(crate) fn still_confirming(previous: Option<&(String, i64)>, user: String, now: i64) -> (String, i64) {
    (user, previous.map_or(now, |(_, since)| *since))
}

pub(crate) fn judge(kind: &str, e: &EngineError) -> Verdict {
    match e {
        EngineError::Client(ClientError::Transport(_) | ClientError::NotSent { .. } | ClientError::NoAnswer(_) | ClientError::StaleCredential) => Verdict::Wait,
        EngineError::Client(ClientError::Status { status, body, .. }) => match *status {
            // Not signed in right now, rate-limited, or the server is having a moment.
            // The host's disk is full: that will not clear by retrying in a minute.
            413 | 507 => Verdict::Fatal(server_sentence(body).unwrap_or_else(|| "That is too big to send.".into())),
            // A rate limit is about one key the server counts (most per target: a contact's
            // bundles, a mailbox), not the host: only this conversation waits. A 425 ("too
            // early", a proxy's replay guard) is about this one request.
            425 | 429 => Verdict::WaitScope,
            // 87: a 500 is about this request (one channel's records, say). Read as "the host is
            // away" it held every conversation back for as long as that one kept failing.
            500 => Verdict::WaitScope,
            401 | 408 | 501..=599 => Verdict::Wait,
            404 if kind == "delete" => Verdict::Done,
            404 => Verdict::Fatal("That message or conversation no longer exists.".into()),
            403 => Verdict::Fatal(server_sentence(body).filter(|s| s.contains(' ')).unwrap_or_else(|| "You are not allowed to do that here.".into())),
            409 => Verdict::Fatal("That message could not be sent (its id is taken). Discard it and send it again.".into()),
            _ => Verdict::Fatal(server_sentence(body).unwrap_or_else(|| format!("The server refused it ({status})."))),
        },
        EngineError::Client(ClientError::Shape) => Verdict::Soft("The server answered in a way this app did not understand.".into()),
        EngineError::TooLarge(s) => Verdict::Fatal((*s).to_string()),
        EngineError::UpdateRequired(s) => Verdict::Fatal(s.clone()),
        // (A direct message to a contact whose key change is on hold never gets here: the flush
        // keeps it `held`. This is the rest — e.g. a key the user blocked.)
        EngineError::IdentityChanged(_) => Verdict::Fatal(IDENTITY_FAILURE.into()),
        // A device needs the latest Skwod (its post-quantum mailbox key cannot be confirmed), or
        // this device's own stored post-quantum state needs its repair. Neither clears by trying
        // again in a minute: said at once, never retried silently. (The conversation also gets
        // a row naming the device: `device_needs_update`.)
        EngineError::Protocol(s) if *s == skwod_sync::MAILBOX_UNAVAILABLE => Verdict::Fatal(MAILBOX_FAILURE.into()),
        EngineError::Protocol(s) if *s == skwod_sync::MAILBOX_UNREADABLE => Verdict::Fatal(MAILBOX_UNREADABLE_FAILURE.into()),
        // The contact's device answered its session challenge wrongly, or never: said at once.
        // (Waiting for an answer is `SESSION_UNCONFIRMED`, which the flush keeps waiting.)
        EngineError::Protocol(s) if *s == skwod_sync::SESSION_FAILED => Verdict::Fatal(CONFIRM_FAILURE.into()),
        other => Verdict::Soft(format!("Couldn't send: {other}")),
    }
}

/// The sentence for an operation refused on a contact's keys that is not on hold. Keeps the
/// words "safety number" (what builds ≤ 54 of the apps match on).
pub(crate) const IDENTITY_FAILURE: &str = "Not sent: their security key changed. Check their safety number, then send again.";
/// The sentence for a send no device took because each needs the latest Skwod.
pub(crate) const MAILBOX_FAILURE: &str = "Not sent: their device needs the latest Skwod. The conversation shows which one.";
/// The sentence for a send refused while this device's post-quantum state needs its repair.
pub(crate) const MAILBOX_UNREADABLE_FAILURE: &str = "Not sent: this device's encryption state needs a repair. Open Profile → Encryption.";
/// How long a send waits for a contact's device to confirm its session before it fails (the
/// same deadline as for what that device sends, `skwod_sync`'s session proof).
pub(crate) const CONFIRM_DEADLINE_MS: i64 = 72 * 3_600_000;
/// The sentence for a send whose contact's device did not confirm its session in time.
pub(crate) const CONFIRM_FAILURE: &str = "Not sent: their device did not confirm its encryption. The conversation shows which one.";
/// The sentence for a direct message whose contact's new key the user blocked.
pub(crate) const KEY_BLOCKED_FAILURE: &str = "Not sent: you blocked their new security key.";

/// The contacts a pairwise operation goes to.
fn dm_peers(op: &Op) -> &[String] {
    match op {
        Op::DmSend { peers, .. } | Op::DmEdit { peers, .. } | Op::DmDelete { peers, .. } | Op::DmReaction { peers, .. } => peers,
        _ => &[],
    }
}

/// Does this operation go to a contact pairwise (and so wait on hold for their new key)?
fn is_dm(op: &Op) -> bool {
    matches!(op, Op::DmSend { .. } | Op::DmEdit { .. } | Op::DmDelete { .. } | Op::DmReaction { .. })
}

/// Can this operation have arrived although it ended in `e`? `false` only for what left nothing
/// anywhere: never sent, refused before anything was sealed, or refused by the host.
fn may_have_arrived(op: &Op, e: &EngineError) -> bool {
    match e {
        EngineError::TooLarge(_) => false,
        // A group is sent to one member after another: some may have it already, whatever it
        // was that stopped it at the next one.
        _ if dm_peers(op).len() > 1 => true,
        EngineError::UpdateRequired(_) | EngineError::IdentityChanged(_) => false,
        EngineError::Client(ClientError::NotSent { .. } | ClientError::StaleCredential) => false,
        EngineError::Client(ClientError::Status { status, .. }) => !(400..500).contains(status) || *status == 408,
        EngineError::Protocol(m) => !(is_dm(op) && [skwod_sync::SESSION_UNCONFIRMED, skwod_sync::MAILBOX_UNAVAILABLE, skwod_sync::MAILBOX_UNREADABLE].contains(m)),
        _ => true,
    }
}

/// The host no longer has an attachment this device had uploaded (it sweeps those no message
/// claimed in time).
fn attachment_gone(e: &EngineError) -> bool {
    matches!(e, EngineError::Client(ClientError::Status { status: 400, body, .. }) if body.contains("unknown attachment"))
}

/// The wait a refusal asked for (`Retry-After`), in ms; 0 when it asked for none.
fn retry_after_ms(e: Option<&EngineError>) -> i64 {
    match e {
        Some(EngineError::Client(ClientError::Status { retry_after: Some(s), .. })) => (*s as i64).saturating_mul(1000),
        _ => 0,
    }
}

/// The longest a queued send may be held back on purpose (`queue_*_after`).
pub const MAX_SEND_DELAY_MS: u64 = 120_000;

/// Is a deliberate hold still in force at `now`? A hold further ahead than the longest one ever
/// set (the clock went back) counts as due, so a rolled-back clock never stalls an entry.
fn hold_active(not_before: i64, now: i64) -> bool {
    not_before > now && not_before <= now.saturating_add(MAX_SEND_DELAY_MS as i64)
}

/// A fresh hold for a held entry that came due together with another one: 5 to 60 seconds.
fn respace_ms() -> i64 {
    let r = u64::from_le_bytes(skwod_crypto::random_bytes::<8>());
    5_000 + (r % 55_001) as i64
}

/// `not_before` for a hold of `delay_ms` from now (capped); 0 for none.
fn hold_until(delay_ms: u64) -> i64 {
    match delay_ms.min(MAX_SEND_DELAY_MS) {
        0 => 0,
        d => now_ms() + d as i64,
    }
}

fn backoff_ms(attempts: u32) -> i64 {
    (2_000i64 << attempts.min(8)).min(MAX_BACKOFF_MS)
}

impl SkwodClient {
    pub(crate) fn outbox_all(&self) -> Vec<Entry> {
        self.with_cache(|c| c.outbox_pending().unwrap_or_default()).unwrap_or_default().iter().filter_map(Entry::from_item).collect()
    }

    /// The uploads only a flush may run: those of every queued send that was held back on
    /// purpose (`not_before` set: still held OR already overdue, as after a suspend — a flush
    /// releases one such entry per pass and re-holds the others), and of every send queued
    /// behind one in the same conversation. `resume_uploads` leaves them alone.
    pub(crate) fn held_upload_ids(&self) -> std::collections::HashSet<String> {
        let mut behind_hold: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut out = std::collections::HashSet::new();
        for e in self.outbox_all() {
            if e.failed {
                continue;
            }
            let gated = e.not_before > 0 || behind_hold.contains(&e.scope);
            if e.not_before > 0 {
                behind_hold.insert(e.scope.clone());
            }
            if gated {
                if let Op::ChannelSend { uploads, .. } | Op::DmSend { uploads, .. } = e.op {
                    out.extend(uploads);
                }
            }
        }
        out
    }

    fn outbox_save(&self, e: &Entry) {
        let item = e.to_item();
        self.with_cache(|c| c.outbox_update(&item.local_id, &item.content));
    }

    /// Save where a flush stands with `e`. What it carries is left as it is on disk: the user may
    /// have edited it meanwhile. One withdrawn meanwhile stays gone.
    fn outbox_save_progress(&self, e: &Entry) {
        let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(now) = self.outbox_entry(&e.local_id) {
            self.outbox_save(&Entry { op: now.op, before: now.before, ..e.clone() });
        }
    }

    fn outbox_entry(&self, local_id: &str) -> Option<Entry> {
        self.with_cache(|c| c.outbox_item(local_id).ok().flatten()).flatten().as_ref().and_then(Entry::from_item)
    }

    /// The entry as it is now, marked as tried: from here on it may have arrived. `None`: it was
    /// withdrawn.
    fn outbox_begin(&self, local_id: &str) -> Option<Entry> {
        let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
        let mut e = self.outbox_entry(local_id)?;
        if !e.tried {
            e.tried = true;
            self.outbox_save(&e);
        }
        Some(e)
    }

    /// The user queued or changed something: an upload in progress lets it go first.
    fn outbox_changed(&self) {
        self.outbox_changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// The send of `message_id` that is still queued, if any.
    fn queued_send(&self, scope: &str, message_id: &str) -> Option<Entry> {
        self.outbox_all().into_iter().find(|e| e.scope == scope && e.message_id == message_id && e.kind() == "send")
    }

    /// Change what a queued send will say, if it has not left yet. One that may have arrived
    /// stays as it was sent (who has it files that id once) and the edit is queued behind it: if
    /// it had failed, it goes again first.
    fn edit_queued(&self, scope: &str, message_id: &str, new_text: &str) -> bool {
        let Some(mut e) = self.queued_send(scope, message_id) else { return false };
        if e.tried {
            if e.failed {
                e.failed = false;
                e.attempts = 0;
                e.error = None;
                e.next_at = 0;
                self.outbox_save(&e);
            }
            return false;
        }
        if let Op::ChannelSend { text, .. } | Op::DmSend { text, .. } = &mut e.op {
            *text = new_text.to_string();
        }
        // An earlier edit may be queued behind it (made while an attempt was under way that then
        // turned out never to have left): it would put its older words back.
        for old in self.outbox_all().iter().filter(|q| q.scope == scope && q.message_id == message_id && matches!(q.op, Op::ChannelEdit { .. } | Op::DmEdit { .. })) {
            self.outbox_drop(&old.local_id);
        }
        e.failed = false;
        e.next_at = 0;
        self.outbox_save(&e);
        self.with_cache(|c| c.replace_message_text(scope, message_id, new_text));
        self.outbox_changed();
        true
    }

    /// Take a queued send of `message_id` back, with whatever was queued for it. `true`: it never
    /// left, so there is nothing to delete anywhere.
    fn withdraw_queued(&self, scope: &str, message_id: &str) -> bool {
        let Some(send) = self.queued_send(scope, message_id) else { return false };
        for e in self.outbox_all().iter().filter(|e| e.scope == scope && e.message_id == message_id) {
            self.outbox_drop(&e.local_id);
        }
        if send.tried {
            if let Op::ChannelSend { uploads, .. } | Op::DmSend { uploads, .. } = &send.op {
                self.forget_uploads(uploads);
            }
            return false;
        }
        self.undo_optimistic(&send);
        true
    }

    fn outbox_drop(&self, local_id: &str) {
        self.with_cache(|c| c.outbox_remove(local_id));
    }

    fn enqueue(&self, scope: String, message_id: String, op: Op) -> Result<Entry, CoreError> {
        self.enqueue_at(scope, message_id, op, 0)
    }

    /// Queue an entry held back until `not_before` (0: none). The hold is written WITH the entry,
    /// in one write: an entry that is on disk at all is on disk with its hold. Read back to be
    /// sure; if it is not there as written, it is taken out again and refused (never sent early).
    fn enqueue_at(&self, scope: String, message_id: String, op: Op, not_before: i64) -> Result<Entry, CoreError> {
        let before = match &op {
            // As `queue_channel_delete_at`: what is hidden (game state) is kept apart from the chat.
            Op::ChannelDelete => self.row_before(&scope.replacen("channel:", "aux:", 1), &message_id).or_else(|| self.row_before(&scope, &message_id)),
            Op::ChannelEdit { .. } | Op::DmEdit { .. } | Op::DmDelete { .. } => self.row_before(&scope, &message_id),
            _ => None,
        };
        let entry = Entry {
            local_id: skwod_crypto::new_distribution_id().to_string(),
            scope,
            message_id,
            op,
            failed: false,
            attempts: 0,
            error: None,
            next_at: 0,
            created_at: next_queued_ms(),
            held: None,
            not_before,
            confirming: None,
            tried: false,
            before,
        };
        self.outbox_changed();
        let stored = self.with_cache(|c| {
            if c.outbox_pending().map(|p| p.len()).unwrap_or(0) >= MAX_QUEUED {
                return Err(CoreError::Invalid { detail: "Too many messages are waiting to be sent. Connect to the internet and try again.".into() });
            }
            c.outbox_enqueue(&entry.to_item()).map_err(CoreError::from)
        });
        match stored {
            Some(Ok(())) if not_before > 0 => {
                if self.outbox_all().iter().any(|e| e.local_id == entry.local_id && e.not_before == not_before) {
                    Ok(entry)
                } else {
                    self.outbox_drop(&entry.local_id);
                    Err(CoreError::Invalid { detail: "That couldn't be queued. Try again.".into() })
                }
            }
            Some(Ok(())) => Ok(entry),
            Some(Err(e)) => Err(e),
            // A queue that is not on disk is not a queue.
            None => Err(CoreError::Invalid { detail: "Sending is not ready yet. Try again in a moment.".into() }),
        }
    }

    /// The row an edit or a delete of `message_id` is about to change, as it is now.
    fn row_before(&self, scope: &str, message_id: &str) -> Option<Before> {
        let m = self.with_cache(|c| c.message(scope, message_id).ok().flatten()).flatten()?;
        // (A placeholder means nothing once the attachment is up; a row the core made is no message.)
        let plain = m.deleted_at.is_none() && m.kind == skwod_sync::cache::KIND_PLAIN && !m.content.as_deref().is_some_and(crate::upload::has_placeholder);
        plain.then_some(Before { scope: m.scope, content: m.content, is_edited: m.is_edited, is_pinned: m.is_pinned })
    }

    /// `e`, an edit or a delete, is given up and reached nobody: the row is what it was. If
    /// another change of the same message is queued behind it, the row shows that one, and it is
    /// that one which has this to go back to.
    fn restore_before(&self, e: &Entry) {
        let Some(before) = &e.before else { return };
        let later = self.outbox_all().into_iter().find(|q| {
            q.scope == e.scope && q.message_id == e.message_id && q.created_at > e.created_at && matches!(q.kind(), "edit" | "delete")
        });
        if let Some(mut next) = later {
            next.before = Some(before.clone());
            self.outbox_save(&next);
            return;
        }
        let me = self.me();
        self.with_cache(|c| {
            let Ok(Some(row)) = c.message(&before.scope, &e.message_id) else { return };
            // Only what this operation showed is undone, not what arrived since.
            let as_queued = match &e.op {
                Op::ChannelEdit { text } | Op::DmEdit { text, .. } => row.deleted_at.is_none() && row.content.as_deref() == Some(text.as_str()),
                _ => row.deleted_at.is_some(),
            };
            if as_queued {
                let _ = c.upsert_message_as(
                    &skwod_sync::cache::CachedMessage { content: before.content.clone(), is_edited: before.is_edited, is_pinned: before.is_pinned, deleted_at: None, ..row },
                    me.as_deref(),
                );
            }
        });
    }

    fn message_scope(channel_id: &str, text: &str) -> String {
        if skwod_sync::Traffic::of(text).hidden {
            format!("aux:{channel_id}")
        } else {
            format!("channel:{channel_id}")
        }
    }

    /// Run one entry, whose attachments are all up. `Ok(())` = delivered.
    async fn deliver(&self, e: &Entry) -> Result<(), EngineError> {
        let target = e.target().to_string();
        match &e.op {
            Op::ChannelSend { text, reply_to_id, blob_ids, uploads } => {
                let (text, mut blobs) = self.resolve_uploads(text, uploads)?;
                blobs.extend(blob_ids.iter().cloned());
                // (The row is the outbox's own, written when the send was queued: it stays whether
                // or not this attempt succeeds, so the engine's "unsent" marker is just cleared.)
                let sent = {
                    let mut engine = self.engine.lock().await;
                    let sent = engine.send_channel_message_as(&target, &e.message_id, &text, reply_to_id.as_deref(), &blobs).await;
                    engine.take_unsent();
                    sent
                };
                let created_at = sent?;
                self.note_server_time(created_at);
                let scope = Self::message_scope(&target, &text);
                self.with_cache(|c| {
                    if !uploads.is_empty() {
                        // The row was cached with upload placeholders; it now names real blobs.
                        let _ = c.replace_message_text(&scope, &e.message_id, &text);
                    }
                    let _ = c.set_message_time(&scope, &e.message_id, created_at);
                });
                self.forget_uploads(uploads);
                Ok(())
            }
            Op::ChannelEdit { text } => {
                let reply_to = self.with_cache(|c| c.message(&format!("channel:{target}"), &e.message_id).ok().flatten()).flatten().and_then(|m| m.reply_to_id);
                self.engine.lock().await.edit_channel_message(&target, &e.message_id, text, reply_to.as_deref()).await
            }
            Op::ChannelDelete => self.engine.lock().await.delete_channel_message(&target, &e.message_id).await,
            Op::ChannelReaction { emoji, remove } => {
                let mut engine = self.engine.lock().await;
                if *remove {
                    engine.remove_reaction(&target, &e.message_id, emoji).await
                } else {
                    engine.add_reaction(&target, &e.message_id, emoji).await
                }
            }
            Op::DmSend { peers, text, reply_to_id, uploads } => {
                let (text, _) = self.resolve_uploads(text, uploads)?;
                let sent = {
                    let mut engine = self.engine.lock().await;
                    let sent = engine.send_dm_as(&target, peers, &e.message_id, &text, reply_to_id.as_deref()).await;
                    engine.take_unsent();
                    sent
                };
                sent?;
                if !uploads.is_empty() {
                    self.with_cache(|c| c.replace_message_text(&e.scope, &e.message_id, &text));
                }
                self.forget_uploads(uploads);
                Ok(())
            }
            Op::DmEdit { peers, text } => self.engine.lock().await.edit_dm(&target, peers, &e.message_id, text).await,
            Op::DmDelete { peers, .. } => self.engine.lock().await.delete_dm(&target, peers, &e.message_id).await,
            Op::DmReaction { peers, emoji, remove } => self.engine.lock().await.react_dm(&target, peers, &e.message_id, emoji, *remove).await,
        }
    }

    /// One pass over the queue, oldest first: everything that can go, goes. Returns the first
    /// entry that waits only for its attachment to be uploaded.
    async fn flush_pass(&self, released: &mut Option<String>, stalled: &std::collections::HashSet<String>) -> (OutboxReport, Option<Entry>) {
        let _gate = self.outbox_gate.lock().await;
        let mut report = OutboxReport::default();
        // (with when its upload was last cut off; 0: it was not)
        let mut next: Option<(i64, Entry)> = None;
        // Conversations with something still waiting: everything behind it waits too.
        let mut held: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut offline = false;
        // At most ONE deliberately held entry goes out per pass, whatever conversation it is
        // in: after a suspend or a time offline, the copies whose holds all ran out meanwhile
        // must not go out together (that is what the holds were for). The others are spaced out
        // again with fresh random holds.
        for mut e in self.outbox_all() {
            if e.failed {
                report.failed += 1;
                continue;
            }
            // On hold for a contact's new key: stays so (and keeps its place) until the user
            // accepts or verifies them, or blocks the key.
            if let Some(user) = e.held.clone() {
                if self.engine.lock().await.contact_held(&user) {
                    held.insert(e.scope.clone());
                    report.held += 1;
                    continue;
                }
                e.held = None;
                e.next_at = 0;
                self.outbox_save_progress(&e);
            }
            // Waiting for a contact's device to confirm its session: stays so (and keeps its place)
            // while that device is still unconfirmed, and fails after the deadline. Retried as
            // soon as the session is proven (or a fresh one is set up from a co-signed bundle).
            if let Some((user, _)) = e.confirming.clone() {
                let still = self.engine.lock().await.session_confirming_with(&user);
                match confirm_step(e.confirming.as_ref(), now_ms(), still) {
                    ConfirmStep::Fail => {
                        e.failed = true;
                        e.error = Some(CONFIRM_FAILURE.into());
                        e.confirming = None;
                        self.outbox_save_progress(&e);
                        report.failed += 1;
                        continue;
                    }
                    ConfirmStep::Wait => {
                        held.insert(e.scope.clone());
                        report.pending += 1;
                        continue;
                    }
                    ConfirmStep::Go => {}
                }
            }
            // `not_before`: held back on purpose; nothing that resets `next_at` releases it.
            let now = now_ms();
            if offline || held.contains(&e.scope) || e.next_at > now || hold_active(e.not_before, now) {
                held.insert(e.scope.clone());
                report.pending += 1;
                continue;
            }
            if e.not_before > 0 {
                if released.as_ref().is_some_and(|id| *id != e.local_id) {
                    e.not_before = now + respace_ms();
                    self.outbox_save_progress(&e);
                    held.insert(e.scope.clone());
                    report.pending += 1;
                    continue;
                }
                *released = Some(e.local_id.clone());
            }
            if !self.uploads_ready(e.uploads()) {
                // Its attachment goes up once everything that is ready has gone (`flush_outbox`).
                held.insert(e.scope.clone());
                report.pending += 1;
                if !stalled.contains(&e.local_id) {
                    // One that was just cut off lets the others go first, but never waits when
                    // there is nothing else: the connection may be back already.
                    let cut_off = self.uploads_cut_off.lock().unwrap_or_else(|p| p.into_inner()).get(&e.local_id).copied().unwrap_or(0);
                    if next.as_ref().is_none_or(|(at, _)| cut_off < *at) {
                        next = Some((cut_off, e));
                    }
                }
                continue;
            }
            // As it is now: it may have been edited, or withdrawn, since this pass began.
            let before = e.tried;
            let Some(current) = self.outbox_begin(&e.local_id) else { continue };
            e = current;
            let result = self.deliver(&e).await;
            if let Err(err) = &result {
                e.tried = before || may_have_arrived(&e.op, err);
            }
            // A direct message refused on the contact's keys: on hold while the contact is held
            // here (no attempt counted), "Not sent" when the user blocked the new key.
            if let (true, Err(EngineError::IdentityChanged(user))) = (is_dm(&e.op), result.as_ref()) {
                let (on_hold, blocked) = {
                    let engine = self.engine.lock().await;
                    (engine.contact_held(user), engine.contact_key_blocked(user))
                };
                if on_hold {
                    e.held = Some(user.clone());
                    self.outbox_save_progress(&e);
                    held.insert(e.scope.clone());
                    report.held += 1;
                    continue;
                }
                if blocked {
                    e.failed = true;
                    e.attempts += 1;
                    e.error = Some(KEY_BLOCKED_FAILURE.into());
                    self.outbox_save_progress(&e);
                    report.failed += 1;
                    continue;
                }
            }
            // Refused only because a contact's device has not confirmed its session yet: waiting,
            // not failed, and no attempt counted. (A wrong proof, or a session that failed, is
            // another error, and fails at once below.)
            if let (true, Err(EngineError::Protocol(m))) = (is_dm(&e.op), result.as_ref()) {
                if *m == skwod_sync::SESSION_UNCONFIRMED {
                    let user = {
                        let engine = self.engine.lock().await;
                        dm_peers(&e.op).iter().find(|u| engine.session_confirming_with(u)).or(dm_peers(&e.op).first()).cloned().unwrap_or_default()
                    };
                    e.confirming = Some(still_confirming(e.confirming.as_ref(), user, now_ms()));
                    self.outbox_save_progress(&e);
                    held.insert(e.scope.clone());
                    report.pending += 1;
                    continue;
                }
            }
            match result.as_ref().map_err(|err| judge(e.kind(), err)) {
                Ok(()) | Err(Verdict::Done) => {
                    if let Op::DmDelete { blobs, .. } = &e.op {
                        self.blobs_to_delete(blobs);
                    }
                    self.outbox_drop(&e.local_id);
                    report.sent += 1;
                }
                Err(verdict) => {
                    let err = result.as_ref().expect_err("an error was judged");
                    // Swept by the host before its message was accepted: it goes up again.
                    let verdict = match verdict {
                        Verdict::Fatal(_) if attachment_gone(err) && self.restart_uploads(e.uploads()) => Verdict::Soft("The attachment has to be uploaded again.".into()),
                        v => v,
                    };
                    // No point knocking again for every other entry right now.
                    offline |= matches!(verdict, Verdict::Wait);
                    if self.note_failure(&mut e, err, verdict, offline) {
                        report.failed += 1;
                    } else {
                        held.insert(e.scope.clone());
                        report.pending += 1;
                    }
                }
            }
        }
        if !offline {
            self.delete_blobs_due().await;
        }
        self.persist().await;
        (report, next.map(|(_, e)| e).filter(|_| !offline))
    }

    /// An attempt at `e` failed: file what that means for it. `true`: it needs the user now.
    fn note_failure(&self, e: &mut Entry, err: &EngineError, verdict: Verdict, offline: bool) -> bool {
        e.attempts += 1;
        let fatal = match verdict {
            Verdict::Fatal(s) => Some(s),
            Verdict::Soft(s) if e.attempts >= SOFT_TRIES => Some(s),
            Verdict::Soft(s) => {
                e.error = Some(s);
                None
            }
            // Wait: everything does. WaitScope: only this conversation; the rest goes on.
            Verdict::Wait | Verdict::WaitScope | Verdict::Done => None,
        };
        let failed = fatal.is_some();
        match fatal {
            Some(sentence) => {
                e.failed = true;
                e.error = Some(sentence);
            }
            // The network being away is not the entry's fault: retry soon. A target that is
            // rate-limited is knocked on again only after a backoff — every refused try counts
            // against the limit too — or after what the answer asked for, if that is longer (the
            // engine answers a contact's bundle hold itself, with the time it has left).
            None => e.next_at = if offline { 0 } else { now_ms() + backoff_ms(e.attempts).max(retry_after_ms(Some(err))) },
        }
        self.outbox_save_progress(e);
        failed
    }

    /// Undo what queueing showed optimistically (the user discarded the operation).
    fn undo_optimistic(&self, e: &Entry) {
        match &e.op {
            Op::ChannelSend { text, uploads, .. } => {
                self.with_cache(|c| c.remove_message(&Self::message_scope(e.target(), text), &e.message_id));
                // (What reached the server and was never linked to a message, it sweeps itself.)
                self.forget_uploads(uploads);
            }
            Op::DmSend { uploads, .. } => {
                self.with_cache(|c| c.remove_message(&e.scope, &e.message_id));
                // (One that may have arrived keeps its file: somebody may be looking at it.)
                if !e.tried {
                    self.blobs_to_delete(&self.uploaded_blobs(uploads));
                }
                self.forget_uploads(uploads);
            }
            Op::DmReaction { emoji, remove, .. } => self.apply_own_dm_reaction(e.target(), &e.message_id, emoji, !*remove),
            // One that may have arrived somewhere stays as it may be seen there.
            Op::ChannelEdit { .. } | Op::ChannelDelete | Op::DmEdit { .. } | Op::DmDelete { .. } if !e.tried => self.restore_before(e),
            _ => {}
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// Queue a channel message — chat, a feed post, a story, a comment, a game move, a forward:
    /// whatever `text` encodes. It is in this device's history at once (as sent by `__me__`)
    /// and reaches the server when it can. Returns the message id. Follow with `flush_outbox`.
    ///
    /// `blob_ids`: attachments already uploaded. `upload_ids`: attachments prepared with
    /// `prepare_upload` and not uploaded yet — `text` refers to each by its
    /// `placeholder_blob_id`, which is replaced by the real blob id when the upload finishes.
    pub async fn queue_channel_message(
        &self,
        channel_id: String,
        text: String,
        reply_to_id: Option<String>,
        blob_ids: Vec<String>,
        upload_ids: Vec<String>,
    ) -> Result<String, CoreError> {
        self.queue_channel_send(channel_id, text, reply_to_id, blob_ids, upload_ids, 0)
    }

    /// 0.57: [`Self::queue_channel_message`], held back for `delay_ms` (at most
    /// [`MAX_SEND_DELAY_MS`]): the message is in this device's history at once, but no flush
    /// delivers it (nor uploads its `upload_ids`) before then. Used to stagger the copies of a
    /// post sent to several skwods, so the host does not see them arrive together. The hold is
    /// written with the entry (`not_before`): a restart, an edit or a retry neither loses nor
    /// shortens it, and if it cannot be stored the message is not queued at all. Like any waiting
    /// entry it holds back what is queued after it in the same conversation. The app flushes
    /// again when it is due.
    pub async fn queue_channel_message_after(
        &self,
        channel_id: String,
        text: String,
        reply_to_id: Option<String>,
        blob_ids: Vec<String>,
        upload_ids: Vec<String>,
        delay_ms: u64,
    ) -> Result<String, CoreError> {
        self.queue_channel_send(channel_id, text, reply_to_id, blob_ids, upload_ids, hold_until(delay_ms))
    }

    /// 0.57: [`Self::queue_reaction`], held back for `delay_ms` like
    /// [`Self::queue_channel_message_after`] (a like on the copies of one post, staggered).
    pub async fn queue_reaction_after(&self, channel_id: String, message_id: String, emoji: String, remove: bool, delay_ms: u64) -> Result<(), CoreError> {
        self.queue_channel_reaction(channel_id, message_id, emoji, remove, hold_until(delay_ms))
    }

    /// A reaction that undoes one still waiting in the outbox (a like withdrawn during its hold)
    /// takes that one back instead: neither goes out, and the host sees nothing at all.
    fn queue_channel_reaction(&self, channel_id: String, message_id: String, emoji: String, remove: bool, not_before: i64) -> Result<(), CoreError> {
        let _whole = self.cache_use.critical();
        let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
        let scope = format!("channel:{channel_id}");
        let undone = self.outbox_all().into_iter().find(|e| {
            e.scope == scope && e.message_id == message_id && !e.failed && !e.tried
                && matches!(&e.op, Op::ChannelReaction { emoji: queued, remove: r } if *queued == emoji && *r != remove)
        });
        if let Some(e) = undone {
            self.outbox_drop(&e.local_id);
            return Ok(());
        }
        self.enqueue_at(scope, message_id, Op::ChannelReaction { emoji, remove }, not_before)?;
        Ok(())
    }

    /// 0.57: [`Self::queue_channel_delete`], held back for `delay_ms` like
    /// [`Self::queue_channel_message_after`] (the copies of one post deleted, staggered). It is
    /// shown as removed on this device at once; a copy that never went out is just taken back.
    pub async fn queue_channel_delete_after(&self, channel_id: String, message_id: String, delay_ms: u64) -> Result<(), CoreError> {
        self.queue_channel_delete_at(channel_id, message_id, hold_until(delay_ms))
    }

    fn queue_channel_send(
        &self,
        channel_id: String,
        text: String,
        reply_to_id: Option<String>,
        blob_ids: Vec<String>,
        upload_ids: Vec<String>,
        not_before: i64,
    ) -> Result<String, CoreError> {
        let _whole = self.cache_use.critical();   // the entry and the row, or neither
        if text.len() > skwod_sync::MAX_TEXT {
            return Err(CoreError::Invalid { detail: "That message is too big to send. Shorten it, or send the photo or file as an attachment.".into() });
        }
        let id = skwod_crypto::new_distribution_id().to_string();
        let entry = self.enqueue_at(
            format!("channel:{channel_id}"),
            id.clone(),
            Op::ChannelSend { text: text.clone(), reply_to_id: reply_to_id.clone(), blob_ids, uploads: upload_ids },
            not_before,
        )?;
        self.store_meta(&Self::message_scope(&channel_id, &text), &id, SELF_AUTHOR, Some(&text), entry.created_at, reply_to_id.as_deref(), false, false);
        Ok(id)
    }

    /// Queue an edit of a channel message this account wrote (shown at once).
    pub async fn queue_channel_edit(&self, channel_id: String, message_id: String, text: String) -> Result<(), CoreError> {
        let _whole = self.cache_use.critical();   // the entry and the row, or neither
        if text.len() > skwod_sync::MAX_TEXT {
            return Err(CoreError::Invalid { detail: "That message is too big to send.".into() });
        }
        let scope = format!("channel:{channel_id}");
        let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
        // 0.58: an edit stays in its thread (as in `edit_channel_message`).
        let original = self.with_cache(|c| c.message(&scope, &message_id).ok().flatten()).flatten().and_then(|m| m.content);
        let text = crate::threads::keep_thread_root(original.as_deref(), text);
        // Not gone out itself yet: change what will be sent instead of queueing an edit.
        if self.edit_queued(&scope, &message_id, &text) {
            return Ok(());
        }
        self.enqueue(scope.clone(), message_id.clone(), Op::ChannelEdit { text: text.clone() })?;
        self.store_meta(&scope, &message_id, SELF_AUTHOR, Some(&text), now_ms(), None, true, false);
        Ok(())
    }

    /// Queue the deletion of a channel message (a chat line, a post, a story, a comment) this
    /// account wrote; it is shown as removed at once.
    pub async fn queue_channel_delete(&self, channel_id: String, message_id: String) -> Result<(), CoreError> {
        self.queue_channel_delete_at(channel_id, message_id, 0)
    }

    fn queue_channel_delete_at(&self, channel_id: String, message_id: String, not_before: i64) -> Result<(), CoreError> {
        let _whole = self.cache_use.critical();   // the entry and the row, or neither
        let scope = format!("channel:{channel_id}");
        let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
        // Never sent: just take it back. (One that may have arrived is deleted there as well.)
        if self.withdraw_queued(&scope, &message_id) {
            return Ok(());
        }
        self.enqueue_at(scope.clone(), message_id.clone(), Op::ChannelDelete, not_before)?;
        // Tombstone it where this device holds it (chat or game state).
        let aux = format!("aux:{channel_id}");
        let in_aux = self.with_cache(|c| c.message(&aux, &message_id).ok().flatten().is_some()).unwrap_or(false);
        self.store_meta(if in_aux { &aux } else { &scope }, &message_id, SELF_AUTHOR, None, now_ms(), None, false, true);
        Ok(())
    }

    /// Queue adding (or removing) this account's `emoji` reaction on a channel message.
    pub async fn queue_reaction(&self, channel_id: String, message_id: String, emoji: String, remove: bool) -> Result<(), CoreError> {
        self.queue_channel_reaction(channel_id, message_id, emoji, remove, 0)
    }

    /// Queue a direct message (optionally a reply). `peer_user_ids`: the other person, or the
    /// members of a group. Returns the message id.
    pub async fn queue_dm(
        &self,
        conversation_id: String,
        peer_user_ids: Vec<String>,
        text: String,
        reply_to_id: Option<String>,
        upload_ids: Vec<String>,
    ) -> Result<String, CoreError> {
        let _whole = self.cache_use.critical();   // the entry and the row, or neither
        if text.len() > skwod_sync::MAX_TEXT {
            return Err(CoreError::Invalid { detail: "That message is too big to send. Shorten it, or send the photo or file as an attachment.".into() });
        }
        let id = skwod_crypto::new_distribution_id().to_string();
        let entry = self.enqueue(
            format!("dm:{conversation_id}"),
            id.clone(),
            Op::DmSend { peers: peer_user_ids, text: text.clone(), reply_to_id: reply_to_id.clone(), uploads: upload_ids },
        )?;
        self.store_own_dm(&conversation_id, &id, &text, reply_to_id.as_deref(), entry.created_at);
        Ok(id)
    }

    /// Queue an edit of a DM this account sent.
    pub async fn queue_dm_edit(&self, conversation_id: String, peer_user_ids: Vec<String>, message_id: String, text: String) -> Result<(), CoreError> {
        let _whole = self.cache_use.critical();   // the entry and the row, or neither
        if !self.own_dm(&conversation_id, &message_id) {
            return Err(CoreError::Invalid { detail: "You can only edit your own messages.".into() });
        }
        let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
        if self.edit_queued(&format!("dm:{conversation_id}"), &message_id, &text) {
            return Ok(());
        }
        self.enqueue(format!("dm:{conversation_id}"), message_id.clone(), Op::DmEdit { peers: peer_user_ids, text: text.clone() })?;
        self.apply_own_dm_edit(&conversation_id, &message_id, Some(&text));
        Ok(())
    }

    /// Queue deleting, for everyone, a DM this account sent.
    pub async fn queue_dm_delete(&self, conversation_id: String, peer_user_ids: Vec<String>, message_id: String) -> Result<(), CoreError> {
        let _whole = self.cache_use.critical();   // the entry and the row, or neither
        if !self.own_dm(&conversation_id, &message_id) {
            return Err(CoreError::Invalid { detail: "You can only delete your own messages.".into() });
        }
        let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
        // A send that may have arrived: its row still names the upload, not the file it became.
        let scope = format!("dm:{conversation_id}");
        let mut blobs = self.queued_send(&scope, &message_id).map(|e| self.uploaded_blobs(e.uploads())).unwrap_or_default();
        // Never sent: just take it back, as in a channel.
        if self.withdraw_queued(&scope, &message_id) {
            return Ok(());
        }
        blobs.extend(self.blobs_of_dm(&scope, &message_id));
        self.enqueue(format!("dm:{conversation_id}"), message_id.clone(), Op::DmDelete { peers: peer_user_ids, blobs })?;
        self.apply_own_dm_edit(&conversation_id, &message_id, None);
        Ok(())
    }

    /// Queue a reaction on a DM (or its removal).
    pub async fn queue_dm_reaction(&self, conversation_id: String, peer_user_ids: Vec<String>, message_id: String, emoji: String, remove: bool) -> Result<(), CoreError> {
        self.enqueue(format!("dm:{conversation_id}"), message_id.clone(), Op::DmReaction { peers: peer_user_ids, emoji: emoji.clone(), remove })?;
        self.apply_own_dm_reaction(&conversation_id, &message_id, &emoji, remove);
        Ok(())
    }

    /// Deliver what is queued, oldest first, as far as the network allows. Safe to call often
    /// and from several places at once (one flush runs at a time; a second call waits for it
    /// and then finds little to do).
    ///
    /// It also uploads the attachments of what is queued, after everything that is ready has
    /// gone. While it does it returns early (with that message `pending`) when something new is
    /// queued: flush again after queueing, as always.
    pub async fn flush_outbox(&self) -> OutboxReport {
        let mut sent = 0;
        // The held-back entry this flush released: it keeps its turn while its attachment goes up.
        let mut released = None;
        // Entries whose upload did not work out this time.
        let mut stalled = std::collections::HashSet::new();
        loop {
            let seen = self.outbox_changes.load(std::sync::atomic::Ordering::SeqCst);
            let (mut report, next) = self.flush_pass(&mut released, &stalled).await;
            sent += report.sent;
            report.sent = sent;
            let Some(mut e) = next else { return report };
            let changed = || self.outbox_changes.load(std::sync::atomic::Ordering::SeqCst) != seen;
            match self.upload_unless(e.uploads(), &changed).await {
                Ok(true) => {
                    // Up, but that could not be written down (a full disk): not again and again.
                    if !self.uploads_ready(e.uploads()) {
                        stalled.insert(e.local_id.clone());
                    }
                }
                Ok(false) => return report,
                Err(err) => {
                    stalled.insert(e.local_id.clone());
                    let verdict = judge(e.kind(), &err);
                    // Not its fault, and nobody else's: the next flush goes on from where it
                    // stopped, after what else there is to upload.
                    if matches!(verdict, Verdict::Wait) {
                        let mut cut_off = self.uploads_cut_off.lock().unwrap_or_else(|p| p.into_inner());
                        cut_off.retain(|id, _| *id != e.local_id);
                        if cut_off.len() < 200 {
                            cut_off.insert(e.local_id.clone(), now_ms());
                        }
                        return report;
                    }
                    self.note_failure(&mut e, &err, verdict, false);
                }
            }
        }
    }

    /// What is queued — for one scope (`channel:<id>` / `dm:<id>`) or, with `None`, everything.
    /// Overlay it on history: a row whose id has a `send` here is "Sending…" or, when `failed`,
    /// "Not sent" with `error` and Retry / Discard.
    pub async fn pending_sends(&self, scope: Option<String>) -> Vec<PendingSend> {
        pending_view(self.outbox_all().into_iter().filter(|e| scope.as_ref().is_none_or(|s| &e.scope == s)).collect())
    }

    /// Put a failed operation back in line (then `flush_outbox`).
    pub async fn retry_send(&self, local_id: String) {
        let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(mut e) = self.outbox_entry(&local_id) {
            e.failed = false;
            e.attempts = 0;
            e.error = None;
            e.next_at = 0;
            e.held = None;
            self.outbox_save(&e);
            self.outbox_changed();
        }
    }

    /// Give up on a queued operation. A message that was never sent disappears from history; one
    /// that may have reached somebody (a lost answer, part of a group) is deleted there too.
    pub async fn discard_send(&self, local_id: String) {
        let e = {
            // Read and decided under the lock: a flush marks an entry as tried under it too.
            let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
            let Some(e) = self.outbox_entry(&local_id) else { return };
            if !(e.tried && e.kind() == "send") {
                if e.kind() == "send" {
                    // With what was queued for it: there is nothing to edit or react to.
                    for q in self.outbox_all().iter().filter(|q| q.scope == e.scope && q.message_id == e.message_id) {
                        self.outbox_drop(&q.local_id);
                    }
                }
                self.outbox_drop(&e.local_id);
                self.undo_optimistic(&e);
                return;
            }
            e
        };
        let target = e.target().to_string();
        let deleted = match &e.op {
            Op::DmSend { peers, .. } => self.queue_dm_delete(target, peers.clone(), e.message_id.clone()).await,
            _ => self.queue_channel_delete_at(target, e.message_id.clone(), 0),
        };
        // (No row of it here to delete by: at least it is not sent again.)
        if deleted.is_err() {
            let _write = self.outbox_write.lock().unwrap_or_else(|p| p.into_inner());
            self.outbox_drop(&e.local_id);
            self.undo_optimistic(&e);
        }
    }
}


/// What the UI is shown of the queue. An operation queued behind one that is on hold in the
/// same conversation waits for the same decision, and is shown as held for it too.
pub(crate) fn pending_view(entries: Vec<Entry>) -> Vec<PendingSend> {
    pending_view_at(entries, now_ms())
}

pub(crate) fn pending_view_at(entries: Vec<Entry>, now: i64) -> Vec<PendingSend> {
    let mut held_scopes: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    // Per conversation: the first entry still held back on purpose (its message id).
    let mut holding: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    entries
        .into_iter()
        .map(|e| {
            let deliberate = !e.failed && hold_active(e.not_before, now);
            let waiting_behind = if deliberate || e.failed { None } else { holding.get(&e.scope).cloned() };
            if deliberate {
                holding.entry(e.scope.clone()).or_insert_with(|| e.message_id.clone());
            }
            let (reaction, remove) = match &e.op {
                Op::ChannelReaction { emoji, remove } | Op::DmReaction { emoji, remove, .. } => (Some(emoji.clone()), *remove),
                _ => (None, false),
            };
            let held_for = if e.failed {
                None
            } else if let Some(user) = &e.held {
                held_scopes.entry(e.scope.clone()).or_insert_with(|| user.clone());
                Some(user.clone())
            } else {
                held_scopes.get(&e.scope).cloned()
            };
            let confirming_for = if e.failed { None } else { e.confirming.as_ref().map(|(u, _)| u.clone()) };
            PendingSend {
                kind: e.kind().to_string(),
                state: if e.failed {
                    "failed"
                } else if held_for.is_some() {
                    "held"
                } else if confirming_for.is_some() {
                    "confirming"
                } else {
                    "sending"
                }
                .to_string(),
                held_for,
                confirming_for,
                local_id: e.local_id,
                scope: e.scope,
                message_id: e.message_id,
                error: e.error,
                attempts: e.attempts,
                created_at: e.created_at,
                not_before: if deliberate { e.not_before } else { 0 },
                waiting_behind,
                reaction,
                remove,
            }
        })
        .collect()
}

/// The time a queued item is filed under: the clock, but never the same millisecond twice, so
/// messages queued in quick succession keep the order they were written in (history sorts by
/// time, then by id — and ids are random).
fn next_queued_ms() -> i64 {
    use std::sync::atomic::{AtomicI64, Ordering};
    static LAST: AtomicI64 = AtomicI64::new(0);
    let now = now_ms();
    let mut prev = LAST.load(Ordering::Relaxed);
    loop {
        let next = now.max(prev + 1);
        match LAST.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(p) => prev = p,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(status: u16, body: &str) -> EngineError {
        EngineError::Client(ClientError::Status { status, body: body.to_string(), retry_after: None })
    }

    /// Audit L8: the host's sentence is shown as one short line with no control or
    /// direction-changing characters.
    #[test]
    fn the_hosts_reason_is_one_short_clean_line() {
        let long = format!("{{\"error\":\"{}\"}}", "word ".repeat(500));
        let Verdict::Fatal(s) = judge("send", &status(400, &long)) else { panic!("fatal") };
        assert!(s.chars().count() <= MAX_SERVER_SENTENCE_CHARS && s.ends_with('…'), "{s}");
        let tricky = "{\"error\":\"You are\\nbanned\\u202e here\\u0007\\t now\"}";
        let Verdict::Fatal(s) = judge("send", &status(403, tricky)) else { panic!("fatal") };
        assert_eq!(s, "You are banned here now");
        // Nothing but invisible characters: the app's own sentence.
        let Verdict::Fatal(s) = judge("send", &status(403, "{\"error\":\"\\u202e\\n\"}")) else { panic!("fatal") };
        assert_eq!(s, "You are not allowed to do that here.");
    }

    #[test]
    fn entries_survive_the_trip_through_the_cache() {
        let ops = vec![
            Op::ChannelSend { text: "hi".into(), reply_to_id: Some("r".into()), blob_ids: vec!["b".into()], uploads: vec!["u".into()] },
            Op::ChannelEdit { text: "new".into() },
            Op::ChannelDelete,
            Op::ChannelReaction { emoji: "👍".into(), remove: true },
            Op::DmSend { peers: vec!["p1".into(), "p2".into()], text: "yo".into(), reply_to_id: None, uploads: vec![] },
            Op::DmEdit { peers: vec!["p".into()], text: "t".into() },
            Op::DmDelete { peers: vec!["p".into()], blobs: vec!["b".into()] },
            Op::DmReaction { peers: vec!["p".into()], emoji: "❤️".into(), remove: false },
        ];
        for (i, op) in ops.into_iter().enumerate() {
            let e = Entry {
                local_id: format!("l{i}"),
                scope: "channel:c".into(),
                message_id: format!("m{i}"),
                op,
                failed: i % 2 == 0,
                attempts: i as u32,
                error: (i % 3 == 0).then(|| "why".to_string()),
                next_at: 5,
                created_at: 9,
                held: (i % 4 == 1).then(|| "bob".to_string()),
                not_before: if i % 2 == 1 { 1_000 + i as i64 } else { 0 },
                confirming: (i % 3 == 2).then(|| ("carol".to_string(), 77)),
                tried: i % 2 == 1,
                before: (i % 2 == 0).then(|| Before { scope: "aux:c".into(), content: Some("was".into()), is_edited: true, is_pinned: false }),
            };
            assert_eq!(Entry::from_item(&e.to_item()), Some(e));
        }
        // An entry an older build wrote has no `not_before`: it is held back by nothing.
        let old = OutboxItem {
            local_id: "o".into(),
            scope: "channel:c".into(),
            content: r#"{"kind":"channel_delete","message_id":"m","failed":false,"attempts":0,"error":null,"next_at":0}"#.into(),
            reply_to_id: None,
            created_at: 1,
        };
        assert_eq!(Entry::from_item(&old).map(|e| e.not_before), Some(0));
        let junk = OutboxItem { local_id: "x".into(), scope: "channel:c".into(), content: "plain text from an older build".into(), reply_to_id: None, created_at: 1 };
        assert_eq!(Entry::from_item(&junk), None, "an entry this build cannot read is skipped, not sent as garbage");
    }

    async fn offline(dir: &tempfile::TempDir) -> std::sync::Arc<SkwodClient> {
        let c = SkwodClient::new("http://127.0.0.1:9".into(), String::new());
        c.attach_cache(dir.path().join("c.sqlite3").to_string_lossy().to_string(), "ab".repeat(32)).await.unwrap();
        c
    }

    fn queued(local_id: &str, op: Op) -> Entry {
        Entry {
            local_id: local_id.into(),
            scope: "channel:c".into(),
            message_id: "m".into(),
            op,
            failed: false,
            attempts: 0,
            error: None,
            next_at: 0,
            created_at: 1,
            held: None,
            not_before: 0,
            confirming: None,
            tried: false,
            before: None,
        }
    }

    fn say(text: &str) -> Op {
        Op::ChannelSend { text: text.into(), reply_to_id: None, blob_ids: vec![], uploads: vec![] }
    }

    /// An edit queued while an attempt was under way, and the attempt never left: the next edit
    /// goes into the message itself, and the older one must not follow it out.
    #[tokio::test]
    async fn the_last_edit_of_an_unsent_message_is_the_one_that_counts() {
        let dir = tempfile::tempdir().unwrap();
        let c = offline(&dir).await;
        assert!(c.with_cache(|k| k.outbox_enqueue(&queued("1", say("first")).to_item()).is_ok()).unwrap());
        assert!(c.with_cache(|k| k.outbox_enqueue(&queued("2", Op::ChannelEdit { text: "second".into() }).to_item()).is_ok()).unwrap());
        assert!(c.edit_queued("channel:c", "m", "third"));
        let left = c.outbox_all();
        assert_eq!(left.iter().map(|e| e.op.clone()).collect::<Vec<_>>(), [say("third")]);

        // Given up: nothing queued for it stays behind.
        assert!(c.with_cache(|k| k.outbox_enqueue(&queued("2", Op::ChannelEdit { text: "second".into() }).to_item()).is_ok()).unwrap());
        c.discard_send("1".into()).await;
        assert!(c.outbox_all().is_empty());
    }

    /// A clear takes the reactions of what it removed, keeps those on newer messages, and is
    /// remembered as done.
    #[tokio::test]
    async fn a_clear_keeps_the_reactions_on_newer_messages() {
        let dir = tempfile::tempdir().unwrap();
        let c = offline(&dir).await;
        for (id, at) in [("old", 1_000), ("new", 3_000)] {
            c.with_cache(|k| {
                k.upsert_message(&skwod_sync::cache::CachedMessage {
                    message_id: id.into(),
                    scope: "channel:c".into(),
                    author_id: Some("bob".into()),
                    content: Some("hi".into()),
                    reply_to_id: None,
                    is_edited: false,
                    is_pinned: false,
                    deleted_at: None,
                    created_at: at,
                    updated_at: at,
                    kind: skwod_sync::cache::KIND_PLAIN,
                })
            });
        }
        c.with_cache(|k| k.kv_set("reactions:c", r#"{"old":[],"new":[]}"#));
        c.apply_channel_clear("c", 2_000);
        let kept: serde_json::Value = serde_json::from_str(&c.kv("reactions:c").unwrap()).unwrap();
        assert_eq!(kept, serde_json::json!({ "new": [] }));
        assert_eq!(c.kv("cleared-at:c").as_deref(), Some("2000"));
    }

    fn row(c: &SkwodClient, scope: &str) -> (Option<String>, bool, bool, bool) {
        let m = c.with_cache(|k| k.message(scope, "m").unwrap().unwrap()).unwrap();
        (m.content, m.is_edited, m.is_pinned, m.deleted_at.is_some())
    }

    /// Mark what is queued last as refused by the host, as a flush does, then drop it as both
    /// apps do as soon as they have shown the reason.
    async fn refused(c: &SkwodClient) {
        let mut e = c.outbox_all().pop().unwrap();
        e.failed = true;
        c.outbox_save(&e);
        c.discard_send(e.local_id).await;
    }

    /// An edit or delete the host refused changed nothing for anybody
    /// else, so the author's own copy goes back to what everybody sees.
    #[tokio::test]
    async fn a_refused_edit_or_delete_is_undone_in_the_authors_copy() {
        let dir = tempfile::tempdir().unwrap();
        let c = offline(&dir).await;
        for scope in ["channel:c", "aux:c", "dm:d"] {
            c.with_cache(|k| {
                k.upsert_message(&skwod_sync::cache::CachedMessage {
                    message_id: "m".into(),
                    scope: scope.into(),
                    author_id: Some(SELF_AUTHOR.into()),
                    content: Some("as sent".into()),
                    reply_to_id: Some("r".into()),
                    is_edited: false,
                    is_pinned: true,
                    deleted_at: None,
                    created_at: 5,
                    updated_at: 5,
                    kind: skwod_sync::cache::KIND_PLAIN,
                })
            });
        }
        let sent = (Some("as sent".to_string()), false, true, false);

        c.queue_channel_edit("c".into(), "m".into(), "changed".into()).await.unwrap();
        assert_eq!(row(&c, "channel:c").0.as_deref(), Some("changed"));
        refused(&c).await;
        assert_eq!(row(&c, "channel:c"), sent);

        // Game state and the like is deleted where it is kept.
        c.queue_channel_delete("c".into(), "m".into()).await.unwrap();
        assert!(row(&c, "aux:c").3);
        refused(&c).await;
        assert_eq!((row(&c, "aux:c"), row(&c, "channel:c")), (sent.clone(), sent.clone()));

        c.queue_dm_edit("d".into(), vec!["bob".into()], "m".into(), "changed".into()).await.unwrap();
        refused(&c).await;
        assert_eq!(row(&c, "dm:d"), sent);
        c.queue_dm_delete("d".into(), vec!["bob".into()], "m".into()).await.unwrap();
        assert!(row(&c, "dm:d").3);
        refused(&c).await;
        assert_eq!(row(&c, "dm:d"), sent);

        // Two edits, the first refused: the second is still on its way, and what it goes back to
        // is what was there before both.
        for text in ["one", "two"] {
            c.queue_dm_edit("d".into(), vec!["bob".into()], "m".into(), text.into()).await.unwrap();
        }
        let first = c.outbox_all()[0].local_id.clone();
        c.discard_send(first).await;
        assert_eq!(row(&c, "dm:d").0.as_deref(), Some("two"));
        refused(&c).await;
        assert_eq!(row(&c, "dm:d"), sent);

        // One that may have reached somebody stays as they may see it.
        c.queue_dm_delete("d".into(), vec!["bob".into()], "m".into()).await.unwrap();
        let mut e = c.outbox_all().pop().unwrap();
        e.tried = true;
        c.outbox_save(&e);
        refused(&c).await;
        assert!(row(&c, "dm:d").3);
        assert!(c.outbox_all().is_empty());
    }

    /// A direct message whose answer was lost may have arrived: deleting it deletes the file it
    /// carried, although the row still names the upload.
    #[tokio::test]
    async fn the_file_of_a_send_that_may_have_arrived_goes_with_its_delete() {
        let dir = tempfile::tempdir().unwrap();
        let c = offline(&dir).await;
        let blob = "3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b";
        c.kv_put("upload:u", &format!(r#"{{"path":"/x","total":1,"token_hash":null,"blob_id":"{blob}","sent":1,"done":true}}"#));
        let id = c.queue_dm("d".into(), vec!["bob".into()], "\u{2}skwod/attach|{\"blobId\":\"upload:u\"}".into(), None, vec!["u".into()]).await.unwrap();
        let mut e = c.outbox_all().pop().unwrap();
        e.tried = true;
        c.outbox_save(&e);
        c.queue_dm_delete("d".into(), vec!["bob".into()], id).await.unwrap();
        let ops: Vec<Op> = c.outbox_all().into_iter().map(|e| e.op).collect();
        assert!(matches!(&ops[..], [Op::DmDelete { blobs, .. }] if blobs == &[blob.to_string()]), "{ops:?}");
    }

    #[test]
    fn a_group_send_stopped_half_way_may_have_arrived() {
        let op = |peers: &[&str]| Op::DmSend { peers: peers.iter().map(|p| p.to_string()).collect(), text: "x".into(), reply_to_id: None, uploads: vec![] };
        let held = EngineError::IdentityChanged("carol".into());
        assert!(!may_have_arrived(&op(&["carol"]), &held));
        assert!(may_have_arrived(&op(&["bob", "carol"]), &held), "bob may have it");
        assert!(!may_have_arrived(&op(&["bob", "carol"]), &EngineError::TooLarge("")));
        assert!(!may_have_arrived(&op(&["bob"]), &status(403, "{}")));
        assert!(may_have_arrived(&op(&["bob"]), &status(502, "{}")));
    }

    /// 0.57: a hold is in force until it is due; one further ahead than any hold ever set (the
    /// clock went back) counts as due, so it can never stall an entry.
    #[test]
    fn a_hold_runs_out_and_a_rolled_back_clock_never_stalls_it() {
        assert!(hold_active(5_000, 1_000));
        assert!(!hold_active(5_000, 5_000));
        assert!(!hold_active(0, 1_000));
        let now = 1_000_000;
        assert!(hold_active(now + MAX_SEND_DELAY_MS as i64, now));
        assert!(!hold_active(now + MAX_SEND_DELAY_MS as i64 + 1, now), "the clock went back: due");
        let mut far = entry("a", "channel:1", None, false);
        far.not_before = now + 10 * MAX_SEND_DELAY_MS as i64;
        assert_eq!(pending_view_at(vec![far], now)[0].not_before, 0, "shown as due, not held");
        for _ in 0..100 {
            assert!((5_000..=60_000).contains(&respace_ms()));
        }
    }

    /// 0.57: a copy held back on purpose says until when; what queued behind it in the same
    /// conversation says it waits for it; another conversation does not; once due, neither.
    #[test]
    fn what_waits_behind_a_deliberately_held_copy_says_so() {
        let mut held = entry("a", "channel:1", None, false);
        held.not_before = 5_000;
        let view = pending_view_at(vec![held.clone(), entry("b", "channel:1", None, false), entry("c", "channel:2", None, false)], 1_000);
        assert_eq!(view[0].not_before, 5_000);
        assert_eq!(view[0].waiting_behind, None);
        assert_eq!(view[1].waiting_behind.as_deref(), Some("m-a"));
        assert_eq!(view[1].not_before, 0);
        assert_eq!(view[2].waiting_behind, None);
        let due = pending_view_at(vec![held, entry("b", "channel:1", None, false)], 6_000);
        assert_eq!((due[0].not_before, due[1].waiting_behind.clone()), (0, None), "due: plain sending");
        let mut like = entry("r", "channel:1", None, false);
        like.op = Op::ChannelReaction { emoji: "like".into(), remove: true };
        let view = pending_view_at(vec![like], 0);
        assert_eq!((view[0].reaction.as_deref(), view[0].remove), (Some("like"), true));
    }

    fn entry(local_id: &str, scope: &str, held: Option<&str>, failed: bool) -> Entry {
        Entry {
            local_id: local_id.into(),
            scope: scope.into(),
            message_id: format!("m-{local_id}"),
            op: Op::DmSend { peers: vec!["bob".into()], text: "hi".into(), reply_to_id: None, uploads: vec![] },
            failed,
            attempts: 0,
            error: None,
            next_at: 0,
            created_at: 1,
            held: held.map(str::to_string),
            not_before: 0,
            confirming: None,
            tried: false,
            before: None,
        }
    }

    /// A send waiting for a contact's device to confirm its session is shown as waiting (with
    /// the contact), not as failed; the state round-trips; a failed one shows no contact.
    #[test]
    fn a_send_waiting_for_a_device_to_confirm_waits_retries_and_fails_after_the_deadline() {
        let t0 = 1_000_000;
        // First refusal: waiting since now. A later refusal keeps the first time.
        let w = still_confirming(None, "bob".into(), t0);
        assert_eq!(w, ("bob".to_string(), t0));
        let w = still_confirming(Some(&w), "bob".into(), t0 + 5_000);
        assert_eq!(w.1, t0);
        // While the device is unconfirmed it waits (in its place); once proven it goes.
        assert_eq!(confirm_step(Some(&w), t0 + 60_000, true), ConfirmStep::Wait);
        assert_eq!(confirm_step(Some(&w), t0 + 60_000, false), ConfirmStep::Go);
        // Past the deadline it fails, proven or not.
        assert_eq!(confirm_step(Some(&w), t0 + CONFIRM_DEADLINE_MS + 1, true), ConfirmStep::Fail);
        assert_eq!(confirm_step(None, t0, true), ConfirmStep::Go);
        // Any other refusal on the session fails at once with the user-facing reason.
        assert!(matches!(judge("send", &EngineError::Protocol(skwod_sync::SESSION_FAILED)), Verdict::Fatal(s) if s == CONFIRM_FAILURE));
    }

    #[test]
    fn a_send_waiting_for_a_device_to_confirm_is_shown_as_confirming() {
        let mut waiting = entry("a", "dm:1", None, false);
        waiting.confirming = Some(("bob".into(), 5));
        let back = Entry::from_item(&waiting.to_item()).unwrap();
        assert_eq!(back.confirming, Some(("bob".into(), 5)));
        let mut failed = entry("b", "dm:1", None, true);
        failed.confirming = Some(("bob".into(), 5));
        let view = pending_view(vec![waiting, failed]);
        assert_eq!((view[0].state.as_str(), view[0].confirming_for.as_deref()), ("confirming", Some("bob")));
        assert_eq!((view[1].state.as_str(), view[1].confirming_for.as_deref()), ("failed", None));
        assert_eq!(CONFIRM_DEADLINE_MS, 72 * 3_600_000);
        // A failed proof is not waited on.
        assert_eq!(judge("send", &EngineError::Protocol(skwod_sync::SESSION_FAILED)), Verdict::Fatal(CONFIRM_FAILURE.into()));
    }

    /// Build 55: a held send is shown as held, and so is what queued behind it in the same
    /// conversation; another conversation, and a failed entry, are not.
    #[test]
    fn what_waits_behind_a_held_send_is_shown_held_too() {
        let view = pending_view(vec![
            entry("a", "dm:1", None, false),
            entry("b", "dm:1", Some("bob"), false),
            entry("c", "dm:1", None, false),
            entry("d", "dm:2", None, false),
            entry("e", "dm:1", None, true),
        ]);
        let states: Vec<(&str, Option<&str>)> = view.iter().map(|p| (p.state.as_str(), p.held_for.as_deref())).collect();
        assert_eq!(states, [("sending", None), ("held", Some("bob")), ("held", Some("bob")), ("sending", None), ("failed", None)]);
        assert!(is_dm(&entry("x", "dm:1", None, false).op) && !is_dm(&Op::ChannelDelete));
    }

    #[test]
    fn a_missing_network_waits_and_a_refusal_fails_with_a_sentence() {
        assert_eq!(judge("send", &EngineError::Client(ClientError::Transport("connection refused".into()))), Verdict::Wait);
        for s in [401, 408, 502, 503, 504] {
            assert_eq!(judge("send", &status(s, "")), Verdict::Wait, "{s}");
        }
        // A rate limit, a replay guard or a failure inside the host (500) is about this
        // operation's target: only its conversation waits.
        for s in [425, 429, 500] {
            assert_eq!(judge("send", &status(s, r#"{"error":"rate limited"}"#)), Verdict::WaitScope, "{s}");
        }
        assert_eq!(judge("delete", &status(404, "")), Verdict::Done, "deleting what is gone is done");
        assert!(matches!(judge("edit", &status(404, "")), Verdict::Fatal(_)));
        assert_eq!(judge("send", &status(413, r#"{"error":"you have used all of your attachment storage"}"#)), Verdict::Fatal("you have used all of your attachment storage".into()));
        assert_eq!(judge("send", &status(403, r#"{"error":"forbidden"}"#)), Verdict::Fatal("You are not allowed to do that here.".into()));
        assert!(matches!(judge("send", &EngineError::TooLarge("too big")), Verdict::Fatal(s) if s == "too big"));
        assert!(matches!(judge("send", &EngineError::IdentityChanged("u".into())), Verdict::Fatal(s) if s.contains("safety number")));
        // A device that needs the latest Skwod, or this device's own repair: said at once.
        assert!(matches!(judge("send", &EngineError::Protocol(skwod_sync::MAILBOX_UNAVAILABLE)), Verdict::Fatal(s) if s == MAILBOX_FAILURE));
        assert!(matches!(judge("send", &EngineError::Protocol(skwod_sync::MAILBOX_UNREADABLE)), Verdict::Fatal(s) if s == MAILBOX_UNREADABLE_FAILURE));
        assert!(matches!(judge("send", &EngineError::Protocol("no space key for server")), Verdict::Soft(_)));
        assert!(backoff_ms(0) == 2_000 && backoff_ms(3) == 16_000 && backoff_ms(30) == MAX_BACKOFF_MS);
        let limited = |after| EngineError::Client(ClientError::Status { status: 429, body: String::new(), retry_after: after });
        assert_eq!(retry_after_ms(Some(&limited(Some(90)))), 90_000, "a Retry-After is waited out");
        assert_eq!(retry_after_ms(Some(&limited(None))), 0);
        assert_eq!(retry_after_ms(None), 0);
    }
}
