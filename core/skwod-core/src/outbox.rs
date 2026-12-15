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
    DmDelete { peers: Vec<String> },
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
            Op::DmDelete { peers } => ("dm_delete", serde_json::json!({ "peers": peers })),
            Op::DmReaction { peers, emoji, remove } => ("dm_reaction", serde_json::json!({ "peers": peers, "emoji": emoji, "remove": remove })),
        };
        body["kind"] = kind.into();
        body["message_id"] = self.message_id.clone().into();
        body["failed"] = self.failed.into();
        body["attempts"] = self.attempts.into();
        body["error"] = self.error.clone().into();
        body["next_at"] = self.next_at.into();
        if self.not_before > 0 {
            body["not_before"] = self.not_before.into();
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
            "dm_delete" => Op::DmDelete { peers: peers() },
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
    /// bundle limit, shared by all of the account's devices) or a 425: keep trying, with a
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
            401 | 408 | 500..=599 => Verdict::Wait,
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
        Op::DmSend { peers, .. } | Op::DmEdit { peers, .. } | Op::DmDelete { peers } | Op::DmReaction { peers, .. } => peers,
        _ => &[],
    }
}

/// Does this operation go to a contact pairwise (and so wait on hold for their new key)?
fn is_dm(op: &Op) -> bool {
    matches!(op, Op::DmSend { .. } | Op::DmEdit { .. } | Op::DmDelete { .. } | Op::DmReaction { .. })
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
        };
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

    fn message_scope(channel_id: &str, text: &str) -> String {
        if skwod_sync::Traffic::of(text).hidden {
            format!("aux:{channel_id}")
        } else {
            format!("channel:{channel_id}")
        }
    }

    /// Run one entry. `Ok(())` = delivered.
    async fn deliver(&self, e: &Entry) -> Result<(), EngineError> {
        let target = e.target().to_string();
        match &e.op {
            Op::ChannelSend { text, reply_to_id, blob_ids, uploads } => {
                // Attachments first: each resumes from wherever its upload stopped.
                let (text, mut blobs) = self.resolve_uploads(text, uploads).await?;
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
                let (text, _) = self.resolve_uploads(text, uploads).await?;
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
            Op::DmDelete { peers } => self.engine.lock().await.delete_dm(&target, peers, &e.message_id).await,
            Op::DmReaction { peers, emoji, remove } => self.engine.lock().await.react_dm(&target, peers, &e.message_id, emoji, *remove).await,
        }
    }

    /// Undo what queueing showed optimistically (the user discarded the operation).
    fn undo_optimistic(&self, e: &Entry) {
        match &e.op {
            Op::ChannelSend { text, uploads, .. } => {
                self.with_cache(|c| c.remove_message(&Self::message_scope(e.target(), text), &e.message_id));
                self.abandon_uploads(uploads);
            }
            Op::DmSend { uploads, .. } => {
                self.with_cache(|c| c.remove_message(&e.scope, &e.message_id));
                self.abandon_uploads(uploads);
            }
            Op::DmReaction { emoji, remove, .. } => self.apply_own_dm_reaction(e.target(), &e.message_id, emoji, !*remove),
            // An edit or delete that never went out: the next sync restores what the server
            // holds for channels; for DMs the local change stands until then.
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
        let scope = format!("channel:{channel_id}");
        let undone = self.outbox_all().into_iter().find(|e| {
            e.scope == scope && e.message_id == message_id && !e.failed && e.attempts == 0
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
        // Still waiting to go out itself: change what will be sent instead of queueing an edit.
        if let Some(mut pending) = self.outbox_all().into_iter().find(|e| e.message_id == message_id && matches!(e.op, Op::ChannelSend { .. })) {
            if let Op::ChannelSend { text: queued, .. } = &mut pending.op {
                *queued = text.clone();
            }
            pending.failed = false;
            pending.next_at = 0;
            self.outbox_save(&pending);
            self.with_cache(|c| c.replace_message_text(&scope, &message_id, &text));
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
        // Never sent: just take it back.
        let queued: Vec<Entry> = self.outbox_all().into_iter().filter(|e| e.message_id == message_id && e.scope == scope).collect();
        if let Some(send) = queued.iter().find(|e| matches!(e.op, Op::ChannelSend { .. }) && e.attempts == 0) {
            for e in &queued {
                self.outbox_drop(&e.local_id);
            }
            self.undo_optimistic(send);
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
        self.enqueue(format!("dm:{conversation_id}"), message_id.clone(), Op::DmDelete { peers: peer_user_ids })?;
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
    pub async fn flush_outbox(&self) -> OutboxReport {
        let _gate = self.outbox_gate.lock().await;
        let mut report = OutboxReport::default();
        // Conversations with something still waiting: everything behind it waits too.
        let mut held: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut offline = false;
        // At most ONE deliberately held entry goes out per pass, whatever conversation it is
        // in: after a suspend or a time offline, the copies whose holds all ran out meanwhile
        // must not go out together (that is what the holds were for). The others are spaced out
        // again with fresh random holds.
        let mut released_hold = false;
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
                self.outbox_save(&e);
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
                        self.outbox_save(&e);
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
                if released_hold {
                    e.not_before = now + respace_ms();
                    self.outbox_save(&e);
                    held.insert(e.scope.clone());
                    report.pending += 1;
                    continue;
                }
                released_hold = true;
            }
            let result = self.deliver(&e).await;
            // A direct message refused on the contact's keys: on hold while the contact is held
            // here (no attempt counted), "Not sent" when the user blocked the new key.
            if let (true, Err(EngineError::IdentityChanged(user))) = (is_dm(&e.op), result.as_ref()) {
                let (on_hold, blocked) = {
                    let engine = self.engine.lock().await;
                    (engine.contact_held(user), engine.contact_key_blocked(user))
                };
                if on_hold {
                    e.held = Some(user.clone());
                    self.outbox_save(&e);
                    held.insert(e.scope.clone());
                    report.held += 1;
                    continue;
                }
                if blocked {
                    e.failed = true;
                    e.attempts += 1;
                    e.error = Some(KEY_BLOCKED_FAILURE.into());
                    self.outbox_save(&e);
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
                    self.outbox_save(&e);
                    held.insert(e.scope.clone());
                    report.pending += 1;
                    continue;
                }
            }
            match result.as_ref().map_err(|err| judge(e.kind(), err)) {
                Ok(()) | Err(Verdict::Done) => {
                    self.outbox_drop(&e.local_id);
                    report.sent += 1;
                }
                Err(verdict) => {
                    e.attempts += 1;
                    let fatal = match verdict {
                        Verdict::Fatal(s) => Some(s),
                        Verdict::Soft(s) if e.attempts >= SOFT_TRIES => Some(s),
                        Verdict::Soft(s) => {
                            e.error = Some(s);
                            None
                        }
                        Verdict::Wait => {
                            // No point knocking again for every other entry right now.
                            offline = true;
                            None
                        }
                        // Only this conversation waits (below): the rest of the queue goes on.
                        Verdict::WaitScope => None,
                        Verdict::Done => None,
                    };
                    match fatal {
                        Some(sentence) => {
                            e.failed = true;
                            e.error = Some(sentence);
                            report.failed += 1;
                        }
                        None => {
                            // The network being away is not the entry's fault: retry soon. A
                            // target that is rate-limited is knocked on again only after a
                            // backoff — every refused try counts against the limit too — or after
                            // what the answer asked for, if that is longer (the engine answers a
                            // contact's bundle hold itself, with the time it has left).
                            e.next_at = if offline { 0 } else { now_ms() + backoff_ms(e.attempts).max(retry_after_ms(result.as_ref().err())) };
                            held.insert(e.scope.clone());
                            report.pending += 1;
                        }
                    }
                    self.outbox_save(&e);
                }
            }
        }
        self.persist().await;
        report
    }

    /// What is queued — for one scope (`channel:<id>` / `dm:<id>`) or, with `None`, everything.
    /// Overlay it on history: a row whose id has a `send` here is "Sending…" or, when `failed`,
    /// "Not sent" with `error` and Retry / Discard.
    pub async fn pending_sends(&self, scope: Option<String>) -> Vec<PendingSend> {
        pending_view(self.outbox_all().into_iter().filter(|e| scope.as_ref().is_none_or(|s| &e.scope == s)).collect())
    }

    /// Put a failed operation back in line (then `flush_outbox`).
    pub async fn retry_send(&self, local_id: String) {
        if let Some(mut e) = self.outbox_all().into_iter().find(|e| e.local_id == local_id) {
            e.failed = false;
            e.attempts = 0;
            e.error = None;
            e.next_at = 0;
            e.held = None;
            self.outbox_save(&e);
        }
    }

    /// Give up on a queued operation. A message that was never sent disappears from history.
    pub async fn discard_send(&self, local_id: String) {
        if let Some(e) = self.outbox_all().into_iter().find(|e| e.local_id == local_id) {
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
            Op::DmDelete { peers: vec!["p".into()] },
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
        for s in [401, 408, 500, 502, 503] {
            assert_eq!(judge("send", &status(s, "")), Verdict::Wait, "{s}");
        }
        // A rate limit (or a replay guard) is about this operation's target: only its
        // conversation waits.
        for s in [425, 429] {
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
