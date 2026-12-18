//! Message history for a newly added device: the SIBLING-CHANNEL half (docs/HISTORY-TRANSFER.md).
//!
//! Three sealed messages between our own verified devices (appended to `Content`):
//! - `HistoryRequest { request_id, window_days, auto }`: from the device that wants history.
//!   A newly linked device sends an automatic one (`auto`) to its siblings for 30 minutes after
//!   the link; the user can ask one sibling later from Settings (not automatic).
//! - `HistoryOffer { … }`: the answer, after the archive is uploaded: the manifest, the archive
//!   key, the chunks (blob id, sealed length, SHA-256) and the sender's account-key epoch.
//! - `HistoryStatus { id, status }`: imported, declined, cancelled, failed.
//!
//! Rules (each is tested in `tests_history.rs`):
//! - Everything is accepted only from one of our own verified devices, under the identity the
//!   link chain verified, and not removed (the `from_own_device` gate in `handle_content`).
//! - An AUTOMATIC request is answered only if the user switched "Also send my message history" on
//!   when approving a device on THIS device (`history_arm`), within 30 minutes, and only for THAT
//!   device: the arm is bound to the identity key the approval was signed for
//!   (`history_bind_arm`), so another device linked meanwhile gets nothing automatically. A
//!   request from Settings always asks the user (notice `history_request`).
//! - An offer is accepted only for a request this device made and has not had answered, from a
//!   sibling it was addressed to, once per transfer id, at the current account-key epoch or
//!   later, with a manifest naming this transfer, that request, the sender and this device, and
//!   inside the size caps. One import at a time; at most three a day.
//! - One export per sibling at a time; at most three a day to one sibling.
//!
//! Persisted in state section `0xBB` (the number registry). An older build skips the section.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use skwod_crypto::DeviceAddress;

use super::{now_ms, Content, Engine, EngineError, SecurityNotice, MAX_SERVER_ARRAY};
use crate::history::{self as archive, HistoryManifest};

/// State section of the history transfers.
pub(super) const SECTION_HISTORY: u8 = 0xBB;
/// `HistoryStatus` codes.
pub const STATUS_IMPORTED: u8 = 1;
pub const STATUS_DECLINED: u8 = 2;
pub const STATUS_CANCELLED: u8 = 3;
pub const STATUS_FAILED: u8 = 4;
/// How long "Also send my message history" on the approve screen stays armed.
pub const ARM_TTL_MS: i64 = 30 * 60 * 1000;
/// A newly linked device asks automatically for this long after the link…
const AUTO_REQUEST_FOR_MS: i64 = 30 * 60 * 1000;
/// …again this often, until a sibling answers (each send wakes the account's other devices
/// like any sealed message, so at most three times).
const AUTO_RESEND_MS: i64 = 10 * 60 * 1000;
/// A request from Settings is sent again this often, for an hour.
const MANUAL_RESEND_MS: i64 = 20 * 60 * 1000;
const MANUAL_REQUEST_FOR_MS: i64 = 60 * 60 * 1000;
/// An offer is accepted for a request this young at most.
pub const REQUEST_TTL_MS: i64 = 24 * 60 * 60 * 1000;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// Transfers per sibling (exports) / in all (imports) / requests per sibling, per day.
pub const MAX_PER_DAY: usize = 3;
/// Finished jobs are kept this long (for the progress screens), then forgotten.
const KEEP_FINISHED_MS: i64 = 7 * DAY_MS;
const MAX_JOBS: usize = 32;
const MAX_SEEN: usize = 256;

/// Where a transfer stands (both directions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferState {
    /// Export: approved, not started yet. Import: offer accepted, not started yet (or waiting
    /// for a connection).
    Waiting,
    /// Export: reading the cache and sealing.
    Preparing,
    /// Export: uploading chunks.
    Uploading,
    /// Export: the offer went to the new device; it imports on its own.
    Sent,
    /// Import: fetching chunks.
    Downloading,
    Done,
    Failed,
    Cancelled,
}

impl TransferState {
    pub fn finished(self) -> bool {
        matches!(self, TransferState::Done | TransferState::Failed | TransferState::Cancelled)
    }
}

/// One sealed chunk as the offer names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryChunk {
    pub blob_id: String,
    pub len: u64,
    pub digest: [u8; 32],
}

/// An export this device runs for a sibling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportJob {
    pub transfer_id: [u8; 16],
    pub request_id: [u8; 16],
    pub device: String,
    pub identity: Vec<u8>,
    pub window_days: Option<u32>,
    pub started_at: i64,
    pub updated_at: i64,
    pub state: TransferState,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub rows: u64,
    /// Blobs uploaded so far (deleted again if the export is cancelled or fails).
    pub blobs: Vec<String>,
    pub error: Option<String>,
}

/// An import of an accepted offer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportJob {
    pub transfer_id: [u8; 16],
    pub request_id: [u8; 16],
    pub device: String,
    pub identity: Vec<u8>,
    pub manifest: Vec<u8>,
    pub archive_key: [u8; 32],
    pub chunks: Vec<HistoryChunk>,
    pub window_days: Option<u32>,
    pub started_at: i64,
    pub updated_at: i64,
    pub state: TransferState,
    /// The next chunk to import (everything before it is in the cache).
    pub next_chunk: u32,
    /// Rows read from the chunks so far (checked against the archive's `End`), and imported.
    pub rows_seen: u64,
    pub rows_done: u64,
    pub bytes_done: u64,
    /// Per conversation: the oldest imported row (for the "history reaches back to" row).
    pub oldest: Vec<(String, i64)>,
    pub error: Option<String>,
}

// The archive key never reaches a log.
impl std::fmt::Debug for ImportJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportJob").field("device", &self.device).field("state", &self.state).field("next_chunk", &self.next_chunk).finish_non_exhaustive()
    }
}

/// A request a sibling made of this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncomingState {
    /// From Settings on the other device: the user here decides.
    AskUser,
    /// Approved (by the armed approve screen or the user): export with this range.
    Approved { window_days: Option<u32> },
    Started,
    Declined,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingRequest {
    pub request_id: [u8; 16],
    pub device: String,
    pub identity: Vec<u8>,
    pub window_days: Option<u32>,
    pub auto: bool,
    pub at: i64,
    pub state: IncomingState,
}

/// A request this device made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct OwnRequest {
    pub request_id: [u8; 16],
    /// `None`: every sibling (the automatic request after a link).
    pub target: Option<String>,
    pub window_days: Option<u32>,
    pub auto: bool,
    pub at: i64,
    pub last_sent: i64,
    pub answered: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Armed {
    pub at: i64,
    pub window_days: Option<u32>,
    /// The siblings this device had when it was armed: none of them is "the new device".
    pub known: BTreeSet<String>,
    /// The identity key of the device the user approved with the switch on (set when the
    /// approval went through). Only that device's automatic request is answered; until it is
    /// set, none is.
    pub identity: Option<Vec<u8>>,
}

/// Section `0xBB`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct HistoryState {
    pub armed: Option<Armed>,
    pub requests: Vec<OwnRequest>,
    pub incoming: Vec<IncomingRequest>,
    pub exports: Vec<ExportJob>,
    pub imports: Vec<ImportJob>,
    /// Transfer ids accepted (once only).
    pub seen: Vec<[u8; 16]>,
    /// (device, when, outgoing): transfers started, for the per-day limits.
    pub log: Vec<(String, i64, bool)>,
    /// Offers from a current sibling this device could not take: (device, transfer id), to be
    /// answered `STATUS_FAILED` so the sender stops waiting (sent by `history_send_requests`).
    #[serde(default)]
    pub refused: Vec<(String, [u8; 16])>,
}

impl HistoryState {
    pub(super) fn export(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("engine state serialization is infallible")
    }

    pub(super) fn import(body: Option<&[u8]>) -> Self {
        body.and_then(|b| postcard::from_bytes(b).ok()).unwrap_or_default()
    }
}

/// What a cancel left to clean up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelledTransfer {
    pub device: String,
    pub outgoing: bool,
    /// Blobs to delete (ours, uploaded or received).
    pub blobs: Vec<String>,
}

/// The fields of a received `HistoryOffer`.
pub(super) struct OfferIn {
    pub v: u8,
    pub request_id: [u8; 16],
    pub transfer_id: [u8; 16],
    pub epoch: u64,
    pub manifest: Vec<u8>,
    pub archive_key: [u8; 32],
    pub chunks: Vec<(String, u64, [u8; 32])>,
}

fn valid_window(w: Option<u32>) -> bool {
    w.is_none_or(|d| (1..=archive::MAX_WINDOW_DAYS).contains(&d))
}

impl Engine {
    fn h_identity(&self, device: &str) -> Option<Vec<u8>> {
        self.siblings.get(device).filter(|k| !self.own_tombstoned(k)).cloned()
    }

    /// Is `device` still one of our verified devices under `identity`, and not removed?
    pub fn history_source_current(&self, device: &str, identity: &[u8]) -> bool {
        self.h_identity(device).is_some_and(|k| k == identity)
    }

    fn h_count_today(&self, device: Option<&str>, outgoing: bool) -> usize {
        let now = now_ms() as i64;
        self.history.log.iter().filter(|(d, at, out)| *out == outgoing && now - at < DAY_MS && device.is_none_or(|x| x == d)).count()
    }

    pub(super) fn h_prune(&mut self) {
        let now = now_ms() as i64;
        let h = &mut self.history;
        if h.armed.as_ref().is_some_and(|a| now - a.at > ARM_TTL_MS) {
            h.armed = None;
        }
        h.log.retain(|(_, at, _)| now - at < DAY_MS);
        h.requests.retain(|r| now - r.at < REQUEST_TTL_MS);
        h.incoming.retain(|r| now - r.at < REQUEST_TTL_MS);
        // An export the other device never answered (an older app, an offer it could not take
        // whose answer was lost): given up when its chunks are gone from the host anyway.
        for j in h.exports.iter_mut().filter(|j| j.state == TransferState::Sent && now - j.updated_at > REQUEST_TTL_MS) {
            j.state = TransferState::Failed;
            j.error = Some("The other device did not take it.".into());
            j.updated_at = now;
        }
        h.exports.retain(|j| !(j.state.finished() && now - j.updated_at > KEEP_FINISHED_MS));
        h.refused.truncate(MAX_JOBS);
        h.imports.retain(|j| !(j.state.finished() && now - j.updated_at > KEEP_FINISHED_MS));
        if h.requests.len() > MAX_JOBS {
            h.requests.drain(..h.requests.len() - MAX_JOBS);
        }
        if h.incoming.len() > MAX_JOBS {
            h.incoming.drain(..h.incoming.len() - MAX_JOBS);
        }
        if h.exports.len() > MAX_JOBS {
            h.exports.drain(..h.exports.len() - MAX_JOBS);
        }
        if h.imports.len() > MAX_JOBS {
            h.imports.drain(..h.imports.len() - MAX_JOBS);
        }
        if h.seen.len() > MAX_SEEN {
            h.seen.drain(..h.seen.len() - MAX_SEEN);
        }
    }

    // ---- the approving device ----

    /// The user switched "Also send my message history" on, on the approve screen of THIS device,
    /// for the device about to be approved (`window_days`: `None` = everything). The next
    /// automatic request from a device that is not yet a sibling, within 30 minutes, is answered
    /// without asking again. Approving with the switch off: [`Engine::history_disarm`].
    pub fn history_arm(&mut self, window_days: Option<u32>) -> Result<(), EngineError> {
        if !valid_window(window_days) {
            return Err(EngineError::Protocol("history range out of bounds"));
        }
        let known = self.siblings.keys().cloned().collect();
        self.history.armed = Some(Armed { at: now_ms() as i64, window_days, known, identity: None });
        Ok(())
    }

    /// The approval went through for the device with `identity`: the arm is for it alone.
    pub(super) fn history_bind_arm(&mut self, identity: &[u8]) {
        if let Some(a) = self.history.armed.as_mut() {
            if a.identity.is_none() {
                a.identity = Some(identity.to_vec());
            }
        }
    }

    pub fn history_disarm(&mut self) {
        self.history.armed = None;
    }

    /// Requests from siblings waiting for the user here (from Settings on the other device).
    pub fn history_requests_waiting(&self) -> Vec<IncomingRequest> {
        self.history.incoming.iter().filter(|r| r.state == IncomingState::AskUser && self.history_source_current(&r.device, &r.identity)).cloned().collect()
    }

    /// The user answered `device`'s request: send history (`Some(window)`) or not (`None`).
    /// Returns whether there was a request to answer.
    pub async fn history_answer(&mut self, device: &str, send: Option<Option<u32>>) -> Result<bool, EngineError> {
        if let Some(w) = send {
            if !valid_window(w) {
                return Err(EngineError::Protocol("history range out of bounds"));
            }
        }
        let Some(at) = self.history.incoming.iter().rposition(|r| r.device == device && r.state == IncomingState::AskUser) else { return Ok(false) };
        match send {
            Some(window_days) => self.history.incoming[at].state = IncomingState::Approved { window_days },
            None => {
                self.history.incoming[at].state = IncomingState::Declined;
                let id = self.history.incoming[at].request_id;
                self.history_send_status(device, id, STATUS_DECLINED).await;
            }
        }
        Ok(true)
    }

    /// Start the next approved export: one per sibling at a time, at most three a day to one
    /// sibling, only to a device that is still one of ours. Returns the new job.
    pub fn history_start_export(&mut self) -> Option<ExportJob> {
        self.h_prune();
        let now = now_ms() as i64;
        let candidates: Vec<usize> = (0..self.history.incoming.len()).filter(|&i| matches!(self.history.incoming[i].state, IncomingState::Approved { .. })).collect();
        for i in candidates {
            let r = self.history.incoming[i].clone();
            let IncomingState::Approved { window_days } = r.state else { continue };
            let busy = self.history.exports.iter().any(|j| j.device == r.device && !j.state.finished());
            if !self.history_source_current(&r.device, &r.identity) || self.h_count_today(Some(&r.device), true) >= MAX_PER_DAY {
                self.history.incoming[i].state = IncomingState::Declined;
                continue;
            }
            if busy {
                continue;
            }
            self.history.incoming[i].state = IncomingState::Started;
            let job = ExportJob {
                transfer_id: skwod_crypto::random_bytes(),
                request_id: r.request_id,
                device: r.device.clone(),
                identity: r.identity,
                window_days,
                started_at: now,
                updated_at: now,
                state: TransferState::Preparing,
                bytes_done: 0,
                bytes_total: 0,
                rows: 0,
                blobs: Vec::new(),
                error: None,
            };
            self.history.log.push((r.device, now, true));
            self.history.exports.push(job.clone());
            return Some(job);
        }
        None
    }

    /// Approved requests waiting for an export to start.
    pub fn history_exports_due(&self) -> usize {
        self.history
            .incoming
            .iter()
            .filter(|r| matches!(r.state, IncomingState::Approved { .. }) && !self.history.exports.iter().any(|j| j.device == r.device && !j.state.finished()))
            .count()
    }

    pub fn history_export(&self, transfer_id: &[u8; 16]) -> Option<ExportJob> {
        self.history.exports.iter().find(|j| &j.transfer_id == transfer_id).cloned()
    }

    /// Change an export (progress, state). Never revives a finished one.
    pub fn history_update_export(&mut self, transfer_id: &[u8; 16], f: impl FnOnce(&mut ExportJob)) {
        if let Some(j) = self.history.exports.iter_mut().find(|j| &j.transfer_id == transfer_id && !j.state.finished()) {
            f(j);
            j.updated_at = now_ms() as i64;
        }
    }

    /// The export is uploaded: send the offer to the device it is for — if that device is
    /// still one of ours under the same identity and the export was not cancelled.
    pub async fn history_send_offer(&mut self, transfer_id: &[u8; 16], manifest: Vec<u8>, archive_key: [u8; 32], chunks: Vec<HistoryChunk>) -> Result<(), EngineError> {
        let Some(job) = self.history_export(transfer_id).filter(|j| !j.state.finished()) else { return Err(EngineError::Protocol("that transfer was cancelled")) };
        if !self.history_source_current(&job.device, &job.identity) {
            return Err(EngineError::Protocol("that device is no longer one of yours"));
        }
        let local = self.local()?;
        let content = Content::HistoryOffer {
            v: archive::HISTORY_V1,
            request_id: job.request_id,
            transfer_id: *transfer_id,
            epoch: self.acct.key_ring.epoch,
            manifest,
            archive_key,
            chunks: chunks.into_iter().map(|c| (c.blob_id, c.len, c.digest)).collect(),
        };
        self.send_content(&[DeviceAddress::new(local.user_id, job.device.clone())], &content).await?;
        self.history_update_export(transfer_id, |j| j.state = TransferState::Sent);
        Ok(())
    }

    // ---- the new device ----

    /// This device was just linked (typed code or QR, `finish_link`): ask every sibling for
    /// history. Only a sibling whose user switched it on when approving answers on its own.
    pub(super) fn history_note_linked(&mut self) {
        let now = now_ms() as i64;
        self.history.requests.push(OwnRequest { request_id: skwod_crypto::random_bytes(), target: None, window_days: None, auto: true, at: now, last_sent: 0, answered: false });
    }

    /// From Settings: ask `device` (one of our verified devices) for history. Its user decides.
    pub async fn history_request(&mut self, device: &str, window_days: Option<u32>) -> Result<[u8; 16], EngineError> {
        if !valid_window(window_days) {
            return Err(EngineError::Protocol("history range out of bounds"));
        }
        let local = self.local()?;
        if device == local.device_id || self.h_identity(device).is_none() {
            return Err(EngineError::Protocol("that device is not one of your verified devices"));
        }
        self.h_prune();
        let now = now_ms() as i64;
        if self.history.requests.iter().filter(|r| !r.auto && now - r.at < DAY_MS).count() >= MAX_PER_DAY {
            return Err(EngineError::TooLarge("You have asked for your history three times today. Try again tomorrow."));
        }
        let request_id = skwod_crypto::random_bytes();
        self.history.requests.push(OwnRequest { request_id, target: Some(device.to_string()), window_days, auto: false, at: now, last_sent: 0, answered: false });
        self.history_send_requests().await;
        Ok(request_id)
    }

    /// Send (again) the requests that are due. Returns how many devices were sent one.
    pub async fn history_send_requests(&mut self) -> u32 {
        let Ok(local) = self.local() else { return 0 };
        let now = now_ms() as i64;
        let due: Vec<OwnRequest> = self
            .history
            .requests
            .iter()
            .filter(|r| {
                let (every, lasts) = if r.auto { (AUTO_RESEND_MS, AUTO_REQUEST_FOR_MS) } else { (MANUAL_RESEND_MS, MANUAL_REQUEST_FOR_MS) };
                !r.answered && now - r.at <= lasts && now - r.last_sent >= every
            })
            .cloned()
            .collect();
        let mut sent = 0;
        for r in due {
            let targets: Vec<DeviceAddress> = match &r.target {
                Some(d) => vec![DeviceAddress::new(local.user_id.clone(), d.clone())],
                // Current, non-removed siblings only.
                None => self.siblings.keys().filter(|d| **d != local.device_id && self.h_identity(d).is_some()).map(|d| DeviceAddress::new(local.user_id.clone(), d.clone())).collect(),
            };
            if targets.is_empty() {
                continue;
            }
            let content = Content::HistoryRequest { request_id: r.request_id, window_days: r.window_days, auto: r.auto };
            if let Ok(reached) = self.send_content(&targets, &content).await {
                sent += reached.len() as u32;
                if let Some(own) = self.history.requests.iter_mut().find(|o| o.request_id == r.request_id) {
                    own.last_sent = now;
                }
            }
        }
        for (device, id) in std::mem::take(&mut self.history.refused) {
            self.history_send_status(&device, id, STATUS_FAILED).await;
            sent += 1;
        }
        sent
    }

    /// Exports left half-done by a crash or a kill (nothing is running them: the caller holds
    /// the one run): failed, so "Try again" works and the device is not busy. Returns the blobs
    /// they had uploaded, to delete.
    pub fn history_fail_interrupted_exports(&mut self) -> Vec<String> {
        let mut blobs = Vec::new();
        for j in self.history.exports.iter_mut().filter(|j| matches!(j.state, TransferState::Preparing | TransferState::Uploading)) {
            j.state = TransferState::Failed;
            j.error = Some("Interrupted. Try again.".into());
            j.updated_at = now_ms() as i64;
            blobs.append(&mut j.blobs);
        }
        blobs
    }

    /// Open `request` again (an import for it failed, or its sender cancelled), while young.
    fn h_reopen(&mut self, request: Option<[u8; 16]>) {
        let now = now_ms() as i64;
        if let Some(r) = self.history.requests.iter_mut().find(|r| Some(r.request_id) == request && now - r.at < REQUEST_TTL_MS) {
            r.answered = false;
        }
    }

    /// Is this device waiting for a sibling to answer a request (to show "Waiting for…")?
    pub fn history_waiting_for_offer(&self) -> bool {
        let now = now_ms() as i64;
        self.history.requests.iter().any(|r| !r.answered && now - r.at <= if r.auto { AUTO_REQUEST_FOR_MS } else { MANUAL_REQUEST_FOR_MS })
    }

    /// The next import to run (one at a time).
    pub fn history_next_import(&self) -> Option<ImportJob> {
        self.history.imports.iter().find(|j| !j.state.finished()).cloned()
    }

    pub fn history_update_import(&mut self, transfer_id: &[u8; 16], f: impl FnOnce(&mut ImportJob)) {
        if let Some(j) = self.history.imports.iter_mut().find(|j| &j.transfer_id == transfer_id && !j.state.finished()) {
            f(j);
            j.updated_at = now_ms() as i64;
        }
    }

    /// Finish an import: done (`error` = None) or failed. The app is told (`history_imported`,
    /// `history_failed`); the sender is told by the caller (`history_send_status`).
    pub fn history_finish_import(&mut self, transfer_id: &[u8; 16], error: Option<String>) {
        let mut device = None;
        let mut request = None;
        self.history_update_import(transfer_id, |j| {
            j.state = if error.is_some() { TransferState::Failed } else { TransferState::Done };
            j.error = error.clone();
            j.archive_key = [0; 32];
            device = Some(j.device.clone());
            request = Some(j.request_id);
        });
        // A failed import leaves its request open (while it is young), so the sender's "Try
        // again" — a new transfer for the same request — is taken.
        if error.is_some() {
            self.h_reopen(request);
        }
        if let Some(device) = device {
            let user_id = self.user_id.clone().unwrap_or_default();
            let kind = if error.is_some() { "history_failed" } else { "history_imported" };
            self.notices.push(SecurityNotice { kind: kind.into(), user_id, device_id: device, at_ms: now_ms(), was_verified: false });
        }
    }

    /// The channels this device may hold history for NOW, asked of the host afresh: for every
    /// skwod the account is in, the owner-statement deletions are applied first, then the
    /// channels listed as readable, placed in that skwod here, and not deleted. A channel kept
    /// here only as a "Removed channel" copy, one the host says this account may not read, and
    /// one an owner deleted are all left out. Errors when the host cannot be asked (offline):
    /// a transfer then waits rather than work from a stale view.
    pub async fn history_readable_channels(&mut self) -> Result<BTreeSet<String>, EngineError> {
        let resp = self.api.get("/api/servers").await?;
        let servers: Vec<String> = resp["servers"].as_array().map(|a| a.iter().take(MAX_SERVER_ARRAY).filter_map(|s| s["server_id"].as_str().map(str::to_string)).collect()).unwrap_or_default();
        let mut out = BTreeSet::new();
        for server_id in servers {
            let _ = self.sync_channel_deletions(&server_id, true).await;
            for c in self.list_channels(&server_id).await? {
                if self.channel_servers.get(&c.channel_id).is_some_and(|s| *s == server_id) && !self.channel_wiped(&c.channel_id) {
                    out.insert(c.channel_id);
                }
            }
        }
        Ok(out)
    }

    /// Answer a failed or cancelled export again ("Try again" on this device): the same request,
    /// to the same device, if it is still one of ours (the per-day limit still applies).
    pub fn history_retry(&mut self, transfer_id: &[u8; 16]) -> bool {
        let Some(j) = self.history.exports.iter().find(|j| &j.transfer_id == transfer_id && matches!(j.state, TransferState::Failed | TransferState::Cancelled)).cloned() else { return false };
        // (Over the day's limit it would be taken, and then quietly declined.)
        if self.h_count_today(Some(&j.device), true) >= MAX_PER_DAY {
            return false;
        }
        if !self.history_source_current(&j.device, &j.identity) || self.history.exports.iter().any(|x| x.device == j.device && !x.state.finished()) {
            return false;
        }
        self.history.incoming.push(IncomingRequest {
            request_id: j.request_id,
            device: j.device,
            identity: j.identity,
            window_days: j.window_days,
            auto: false,
            at: now_ms() as i64,
            state: IncomingState::Approved { window_days: j.window_days },
        });
        true
    }

    // ---- both ----

    /// Every transfer this device knows of (newest first).
    pub fn history_jobs(&self) -> (Vec<ExportJob>, Vec<ImportJob>) {
        (self.history.exports.iter().rev().cloned().collect(), self.history.imports.iter().rev().cloned().collect())
    }

    /// Cancel a transfer (either direction). Returns what is left to clean up, `None` if there
    /// is no such unfinished transfer.
    pub async fn history_cancel(&mut self, transfer_id: &[u8; 16]) -> Option<CancelledTransfer> {
        let mut out = None;
        self.history_update_export(transfer_id, |j| {
            j.state = TransferState::Cancelled;
            out = Some(CancelledTransfer { device: j.device.clone(), outgoing: true, blobs: std::mem::take(&mut j.blobs) });
        });
        self.history_update_import(transfer_id, |j| {
            j.state = TransferState::Cancelled;
            j.archive_key = [0; 32];
            out = Some(CancelledTransfer { device: j.device.clone(), outgoing: false, blobs: j.chunks.iter().map(|c| c.blob_id.clone()).collect() });
        });
        if let Some(c) = &out {
            self.history_send_status(&c.device.clone(), *transfer_id, STATUS_CANCELLED).await;
        }
        out
    }

    /// Tell a sibling how a transfer ended (best effort: it only drives the sender's screen).
    pub async fn history_send_status(&mut self, device: &str, id: [u8; 16], status: u8) {
        if self.h_identity(device).is_none() {
            return;
        }
        let Ok(local) = self.local() else { return };
        let _ = self.send_content(&[DeviceAddress::new(local.user_id, device.to_string())], &Content::HistoryStatus { id, status }).await;
    }

    // ---- receiving (the caller checked: one of our own verified devices, not this one) ----

    pub(super) fn on_history_request(&mut self, sender: &DeviceAddress, request_id: [u8; 16], window_days: Option<u32>, auto: bool) {
        let Some(identity) = self.h_identity(&sender.device_id) else { return };
        if !valid_window(window_days) {
            return;
        }
        self.h_prune();
        let now = now_ms() as i64;
        if self.history.incoming.iter().any(|r| r.request_id == request_id && r.device == sender.device_id) {
            return; // sent again: already have it
        }
        if auto {
            // Only the device the user just approved here, with the switch on.
            let Some(armed) = self.history.armed.clone() else { return };
            // Only the device the user approved here (by the identity key it was approved under).
            if now - armed.at > ARM_TTL_MS || armed.known.contains(&sender.device_id) || armed.identity.as_deref() != Some(identity.as_slice()) {
                return;
            }
            self.history.armed = None;
            self.history.incoming.push(IncomingRequest { request_id, device: sender.device_id.clone(), identity, window_days, auto, at: now, state: IncomingState::Approved { window_days: armed.window_days } });
            return;
        }
        if self.history.incoming.iter().filter(|r| r.device == sender.device_id && !r.auto && now - r.at < DAY_MS).count() >= MAX_PER_DAY {
            return;
        }
        self.history.incoming.retain(|r| !(r.device == sender.device_id && r.state == IncomingState::AskUser));
        self.history.incoming.push(IncomingRequest { request_id, device: sender.device_id.clone(), identity, window_days, auto, at: now, state: IncomingState::AskUser });
        let user_id = self.user_id.clone().unwrap_or_default();
        self.notices.push(SecurityNotice { kind: "history_request".into(), user_id, device_id: sender.device_id.clone(), at_ms: now_ms(), was_verified: false });
    }

    pub(super) fn on_history_offer(&mut self, local: &DeviceAddress, sender: &DeviceAddress, o: OfferIn) {
        let Some(identity) = self.h_identity(&sender.device_id) else { return };
        self.h_prune();
        let now = now_ms() as i64;
        if o.v != archive::HISTORY_V1 || self.history.seen.contains(&o.transfer_id) || o.epoch < self.acct.key_ring.epoch {
            return;
        }
        let Some(manifest) = HistoryManifest::decode(&o.manifest) else { return };
        if manifest.transfer_id != o.transfer_id || manifest.request_id != o.request_id || manifest.from_device != sender.device_id || manifest.to_device != local.device_id {
            return;
        }
        // Only for a request we made, addressed to this sender (or to every sibling), unanswered.
        let Some(req) = self.history.requests.iter().position(|r| r.request_id == o.request_id && !r.answered && now - r.at < REQUEST_TTL_MS && r.target.as_ref().is_none_or(|t| *t == sender.device_id)) else {
            // Ours once (answered, expired): say so. Never ours: nothing (it is not a reply).
            if self.history.requests.iter().any(|r| r.request_id == o.request_id) && !self.history.refused.iter().any(|(_, t)| *t == o.transfer_id) {
                self.history.refused.push((sender.device_id.clone(), o.transfer_id));
            }
            return;
        };
        let total: u64 = o.chunks.iter().map(|c| c.1).fold(0u64, u64::saturating_add);
        let shaped = !o.chunks.is_empty()
            && o.chunks.len() <= archive::MAX_CHUNKS
            && total <= archive::MAX_ARCHIVE_SEALED
            && o.chunks.iter().all(|(id, len, _)| crate::valid_blob_id(id) && *len > 28 && *len <= archive::MAX_CHUNK_SEALED)
            && o.chunks.iter().map(|c| &c.0).collect::<BTreeSet<_>>().len() == o.chunks.len();
        // From here on the offer is a sibling's, for this device: one it cannot take is answered
        // (once per transfer), so the sender does not wait for nothing.
        if !shaped || self.history.imports.iter().any(|j| !j.state.finished()) || self.h_count_today(None, false) >= MAX_PER_DAY {
            if !self.history.refused.iter().any(|(_, t)| *t == o.transfer_id) {
                self.history.refused.push((sender.device_id.clone(), o.transfer_id));
            }
            return;
        }
        self.history.requests[req].answered = true;
        self.history.seen.push(o.transfer_id);
        self.history.log.push((sender.device_id.clone(), now, false));
        self.history.imports.push(ImportJob {
            transfer_id: o.transfer_id,
            request_id: o.request_id,
            device: sender.device_id.clone(),
            identity,
            manifest: o.manifest,
            archive_key: o.archive_key,
            chunks: o.chunks.into_iter().map(|(blob_id, len, digest)| HistoryChunk { blob_id, len, digest }).collect(),
            window_days: manifest.window_days,
            started_at: now,
            updated_at: now,
            state: TransferState::Waiting,
            next_chunk: 0,
            rows_seen: 0,
            rows_done: 0,
            bytes_done: 0,
            oldest: Vec::new(),
            error: None,
        });
    }

    pub(super) fn on_history_status(&mut self, sender: &DeviceAddress, id: [u8; 16], status: u8) {
        let device = sender.device_id.clone();
        // About an export of ours to that device.
        if self.history.exports.iter().any(|j| j.transfer_id == id && j.device == device) {
            self.history_update_export(&id, |j| match status {
                STATUS_IMPORTED => j.state = TransferState::Done,
                STATUS_CANCELLED => {
                    j.state = TransferState::Cancelled;
                    j.error = Some("cancelled on the other device".into());
                }
                STATUS_FAILED => {
                    j.state = TransferState::Failed;
                    j.error = Some("the other device could not import it".into());
                }
                _ => {}
            });
            return;
        }
        // About an import from that device (it cancelled).
        if status == STATUS_CANCELLED && self.history.imports.iter().any(|j| j.transfer_id == id && j.device == device) {
            let mut request = None;
            self.history_update_import(&id, |j| {
                j.state = TransferState::Cancelled;
                j.error = Some("cancelled on the other device".into());
                j.archive_key = [0; 32];
                request = Some(j.request_id);
            });
            // The sender may "Try again".
            self.h_reopen(request);
            return;
        }
        // About a request of ours (declined or cancelled before an offer).
        if matches!(status, STATUS_DECLINED | STATUS_CANCELLED) {
            if let Some(r) = self.history.requests.iter_mut().find(|r| r.request_id == id && r.target.as_ref().is_none_or(|t| *t == device)) {
                if r.target.is_some() {
                    r.answered = true;
                    let user_id = self.user_id.clone().unwrap_or_default();
                    self.notices.push(SecurityNotice { kind: "history_declined".into(), user_id, device_id: device, at_ms: now_ms(), was_verified: false });
                }
            }
        }
    }
}
