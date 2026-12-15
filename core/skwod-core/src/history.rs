//! 0.57: message history for a newly added device (docs/HISTORY-TRANSFER.md): the export, the
//! upload, the download and the import. The archive format is `skwod_sync::history`; the sealed
//! messages between our own devices and what is accepted from whom are `engine/history.rs`. The
//! FFI surface added here is documented in `docs/FFI-CHANGES.md` ("0.57: history transfer").
//!
//! How the apps drive it:
//! - Approving a device with "Also send my message history" on: `arm_history_transfer(window)`
//!   right before `approve_device_link` / `approve_pairing` (`disarm_history_transfer` with the
//!   switch off or when the approval fails).
//! - Both devices call `run_history_transfers()` after each inbox pass (and at launch). It sends
//!   the new device's request, runs an approved export (read, seal, upload, offer) or an accepted
//!   import (download, check, file), and returns. Progress: `history_transfers()`.
//! - A request from Settings on the other device raises the notice `history_request`; the user
//!   answers with `offer_history(device, window)` or `decline_history_request(device)`.
//!
//! Neither the engine lock nor the cache lock is held across a chunk's upload or download: each
//! chunk is read from the cache under the lock, then sealed and uploaded without it. (The engine
//! lock IS held while the readable channels are asked of the host, once per run, and while a
//! sealed request, offer or status is sent, as for any sealed message.) Nothing is written to
//! disk except into the encrypted cache: chunks are built, sealed and sent one at a time.
//!
//! If the approving device goes offline part-way (or the app is killed), the export fails with
//! a reason and the user can "Try again" while the new device's request is younger than 24
//! hours; blobs of an abandoned export are deleted, and the host's 24-hour sweep of unreferenced
//! blobs is the backstop. Once the offer is sent, the old device is not needed: the
//! new one downloads from the host, resumes after a restart from the next chunk, and waits while
//! it is offline.

use std::collections::{BTreeMap, BTreeSet};

use skwod_sync::history::{self as archive, HistoryManifest, HistoryReaction, HistoryRecord, HistoryRow, HistoryScope};
use skwod_sync::{ClientError, ExportJob, HistoryChunk, ImportJob, TransferState};
use skwod_sync::cache::{CachedMessage, KIND_PLAIN};

use crate::{now_ms, system_row, CoreError, SkwodClient, REACTIONS_PREFIX};

/// Rows read from the cache per query.
const PAGE_ROWS: usize = 500;
/// One upload request carries at most this much of a chunk.
const UPLOAD_PIECE: usize = 1024 * 1024;
/// What an export is called in errors and on screen.
const GONE: &str = "The history is no longer on your server (it is kept for a day). Ask your other device to send it again.";
const OFFLINE: &str = "Waiting for a connection to your server.";

/// Which way a transfer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransferDirection {
    /// This device sends its history to another of the account's devices.
    Outgoing,
    /// This device receives history from another of the account's devices.
    Incoming,
}

/// Where a transfer stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransferStage {
    /// Not started yet, or waiting for a connection (see `error`).
    Waiting,
    /// Outgoing: reading and sealing the history.
    Preparing,
    /// Outgoing: uploading.
    Uploading,
    /// Outgoing: sent; the other device fetches and imports it on its own.
    Sent,
    /// Incoming: downloading and importing.
    Downloading,
    Done,
    Failed,
    Cancelled,
}

/// One history transfer, either way.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TransferInfo {
    /// Hex; pass back to `cancel_history_transfer` / `retry_history_transfer`.
    pub transfer_id: String,
    /// The other device (one of this account's).
    pub device_id: String,
    pub direction: TransferDirection,
    pub state: TransferStage,
    pub bytes_done: u64,
    /// 0 while an outgoing transfer is still being prepared (its size is known at the end).
    pub bytes_total: u64,
    pub rows_done: u64,
    /// The range: `None` = everything.
    pub window_days: Option<u32>,
    pub started_at: i64,
    /// Why it failed or is waiting, in words for the user.
    pub error: Option<String>,
}

/// A request from another of the account's devices waiting for this device's user.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryRequestInfo {
    pub device_id: String,
    /// The range the other device asked for (`None` = everything); the user here may change it.
    pub window_days: Option<u32>,
    pub at_ms: i64,
}

/// What an export of a range would hold, roughly (for the approve screen).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryEstimate {
    pub rows: u64,
    pub bytes: u64,
    /// The range holds more than the cap: the newest part is sent.
    pub capped: bool,
}

fn stage(s: TransferState) -> TransferStage {
    match s {
        TransferState::Waiting => TransferStage::Waiting,
        TransferState::Preparing => TransferStage::Preparing,
        TransferState::Uploading => TransferStage::Uploading,
        TransferState::Sent => TransferStage::Sent,
        TransferState::Downloading => TransferStage::Downloading,
        TransferState::Done => TransferStage::Done,
        TransferState::Failed => TransferStage::Failed,
        TransferState::Cancelled => TransferStage::Cancelled,
    }
}

fn export_info(j: &ExportJob) -> TransferInfo {
    TransferInfo {
        transfer_id: hex::encode(j.transfer_id),
        device_id: j.device.clone(),
        direction: TransferDirection::Outgoing,
        state: stage(j.state),
        bytes_done: j.bytes_done,
        bytes_total: j.bytes_total,
        rows_done: j.rows,
        window_days: j.window_days,
        started_at: j.started_at,
        error: j.error.clone(),
    }
}

fn import_info(j: &ImportJob) -> TransferInfo {
    TransferInfo {
        transfer_id: hex::encode(j.transfer_id),
        device_id: j.device.clone(),
        direction: TransferDirection::Incoming,
        state: stage(j.state),
        bytes_done: j.bytes_done,
        bytes_total: j.chunks.iter().map(|c| c.len).sum(),
        rows_done: j.rows_done,
        window_days: j.window_days,
        started_at: j.started_at,
        error: j.error.clone(),
    }
}

/// The readable channels with the retention period in force for each here (0: none).
fn with_retention(engine: &skwod_sync::Engine, readable: BTreeSet<String>) -> BTreeMap<String, i64> {
    readable.into_iter().map(|c| { let age = engine.retention_for_channel(&c).unwrap_or(0); (c, age) }).collect()
}

/// Is a row of `scope` past its channel's retention period: sent (`created_at`) or first
/// stored by the exporting device (`first_seen`) more than the period ago? Direct
/// conversations have no retention.
fn expired(scope: &str, readable: &BTreeMap<String, i64>, created_at: i64, first_seen: i64, now: i64) -> bool {
    let Some(HistoryScope::Channel(id)) = archive::parse_scope(scope) else { return false };
    let age = readable.get(id).copied().unwrap_or(0);
    age > 0 && created_at.min(first_seen) < now.saturating_sub(age)
}

/// A reaction as the archive may carry it (both sides check).
fn reaction_ok(message_id: &str, user_id: &str, emoji_hash: &str, emoji: Option<&str>) -> bool {
    archive::valid_id(message_id) && archive::valid_id(user_id) && !emoji_hash.is_empty() && emoji_hash.len() <= 256 && emoji.is_none_or(|e| e.len() <= 64)
}

fn parse_id(hex_id: &str) -> Result<[u8; 16], CoreError> {
    hex::decode(hex_id).ok().and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(|| CoreError::Invalid { detail: "not a transfer id".into() })
}

fn window_start(window_days: Option<u32>, now: i64) -> i64 {
    window_days.map_or(0, |d| now.saturating_sub(i64::from(d) * 24 * 60 * 60 * 1000))
}

/// The key-value key of a scope's reactions (`reactions:<channel>`, `reactions:dm:<conversation>`).
fn reactions_key(scope: &str) -> Option<String> {
    match archive::parse_scope(scope)? {
        HistoryScope::Channel(id) => Some(format!("{REACTIONS_PREFIX}{id}")),
        HistoryScope::Dm(id) => Some(format!("{REACTIONS_PREFIX}dm:{id}")),
    }
}

/// Words for the user from a failed upload.
fn upload_error(e: &ClientError) -> String {
    match e {
        ClientError::Status { status: 413, .. } => "Your server does not have room for this much history. Pick a shorter range, or ask the host for more storage.".into(),
        ClientError::Status { status: 507, .. } => "Your server is almost out of disk space.".into(),
        ClientError::Status { status: 403, .. } => "Your server only stores history for accounts that are in a skwod.".into(),
        ClientError::Status { status: 429, .. } => "Your server asked to slow down. Try again in an hour.".into(),
        ClientError::Transport(_) => OFFLINE.into(),
        _ => "The upload failed.".into(),
    }
}

/// Why an export stopped.
enum Stop {
    Cancelled,
    Failed(String),
}

impl From<ClientError> for Stop {
    fn from(e: ClientError) -> Self {
        Stop::Failed(upload_error(&e))
    }
}

/// The export of one job, while it runs.
struct Export {
    transfer_id: [u8; 16],
    key: [u8; 32],
    manifest_hash: [u8; 32],
    bucket: usize,
    builder: archive::ChunkBuilder,
    chunks: Vec<HistoryChunk>,
    bytes: u64,
}

impl SkwodClient {
    fn history_now(&self) -> i64 {
        now_ms()
    }

    /// Is the export still wanted (not cancelled here or by the other device)?
    async fn export_live(&self, id: &[u8; 16]) -> bool {
        self.engine.lock().await.history_export(id).is_some_and(|j| !j.state.finished())
    }

    /// Seal the chunk being built and upload it.
    async fn flush_chunk(&self, ex: &mut Export, last: bool) -> Result<(), Stop> {
        if !self.export_live(&ex.transfer_id).await {
            return Err(Stop::Cancelled);
        }
        let body = ex.builder.take();
        let index = ex.chunks.len() as u32;
        if index as usize >= archive::MAX_CHUNKS {
            return Err(Stop::Failed("There is too much history to send at once. Pick a shorter range.".into()));
        }
        let sealed = archive::seal_chunk(&ex.key, &archive::chunk_aad(&ex.transfer_id, index, last, &ex.manifest_hash), &body, ex.bucket);
        drop(body);
        let digest = archive::sha256(&sealed);
        let len = sealed.len() as u64;
        let api = self.api();
        let created = api.post("/api/blobs", serde_json::json!({ "total_size": len })).await?;
        let blob_id = created["blob_id"].as_str().filter(|id| skwod_sync::valid_blob_id(id)).ok_or(Stop::Failed("The server answered oddly.".into()))?.to_string();
        // Remembered BEFORE the bytes go up, so a cancel or a failure can delete it.
        {
            let mut engine = self.engine.lock().await;
            engine.history_update_export(&ex.transfer_id, |j| {
                j.blobs.push(blob_id.clone());
                j.state = TransferState::Uploading;
            });
        }
        let mut offset = 0u64;
        let mut corrections = 0;
        // A host that keeps answering without moving forward is given up on, not fed forever.
        let mut budget = len.saturating_mul(2).saturating_add(UPLOAD_PIECE as u64);
        while offset < len {
            if !self.export_live(&ex.transfer_id).await {
                return Err(Stop::Cancelled);
            }
            let end = (offset as usize + UPLOAD_PIECE).min(sealed.len());
            let piece = (end - offset as usize) as u64;
            if budget < piece {
                return Err(Stop::Failed("The upload could not be resumed.".into()));
            }
            budget -= piece;
            match api.blob_chunk(&blob_id, offset, sealed[offset as usize..end].to_vec()).await? {
                skwod_sync::ChunkOutcome::Accepted { offset: at, .. } if at > offset => offset = at.min(len),
                skwod_sync::ChunkOutcome::Accepted { offset: at, .. } | skwod_sync::ChunkOutcome::Mismatch { offset: at } if corrections < 3 => {
                    offset = at.min(len);
                    corrections += 1;
                }
                _ => return Err(Stop::Failed("The upload could not be resumed.".into())),
            }
        }
        ex.bytes += len;
        ex.chunks.push(HistoryChunk { blob_id, len, digest });
        let done = ex.bytes;
        self.engine.lock().await.history_update_export(&ex.transfer_id, |j| j.bytes_done = done);
        Ok(())
    }

    async fn push_record(&self, ex: &mut Export, record: &HistoryRecord) -> Result<(), Stop> {
        let encoded = archive::encode_record(record);
        if !ex.builder.fits(&encoded) {
            self.flush_chunk(ex, false).await?;
        }
        ex.builder.push(&encoded);
        Ok(())
    }

    /// Read, seal and upload `job`'s archive, then send the offer.
    async fn run_export(&self, job: &ExportJob) -> Result<(u64, Vec<HistoryChunk>, Vec<u8>, [u8; 32]), Stop> {
        let now = self.history_now();
        let (readable, blocked, me_device) = {
            let mut engine = self.engine.lock().await;
            let readable = engine.history_readable_channels().await.map_err(|_| Stop::Failed(OFFLINE.into()))?;
            let readable = with_retention(&engine, readable);
            (readable, engine.blocked_users().into_iter().collect::<BTreeSet<String>>(), engine.device_id().unwrap_or_default().to_string())
        };
        let limit = self.api().get("/api/instance/limits").await.ok().and_then(|v| v["max_upload_bytes"].as_u64());
        let (target, bucket) = archive::chunk_plan(limit);
        let manifest = HistoryManifest {
            v: archive::HISTORY_V1,
            transfer_id: job.transfer_id,
            request_id: job.request_id,
            from_device: me_device,
            to_device: job.device.clone(),
            window_days: job.window_days,
            created_at: now,
        }
        .encode();
        let key: [u8; 32] = skwod_crypto::random_bytes();
        let mut ex = Export { transfer_id: job.transfer_id, key, manifest_hash: archive::sha256(&manifest), bucket, builder: archive::ChunkBuilder::new(target), chunks: Vec::new(), bytes: 0 };
        let since = window_start(job.window_days, now);
        let scopes = self.with_cache(|c| c.history_scopes().unwrap_or_default()).unwrap_or_default();
        let (mut total, mut rows) = (0u64, 0u64);
        'scopes: for (scope, latest) in scopes.into_iter().take(archive::MAX_SCOPES) {
            if latest < since {
                continue;
            }
            match archive::parse_scope(&scope) {
                Some(HistoryScope::Channel(id)) if readable.contains_key(id) => {}
                Some(HistoryScope::Dm(_)) => {}
                _ => continue,
            }
            let mut ids: BTreeSet<String> = BTreeSet::new();
            let mut scope_bytes = 0u64;
            let mut cursor: Option<(i64, String)> = None;
            'rows: loop {
                let page = self
                    .with_cache(|c| c.history_rows(&scope, since, cursor.as_ref().map(|(t, id)| (*t, id.as_str())), PAGE_ROWS).unwrap_or_default())
                    .unwrap_or_default();
                let n = page.len();
                for (m, sent_at, first_seen) in page {
                    cursor = Some((m.created_at, m.message_id.clone()));
                    // Past the skwod's retention here (not purged yet): never handed on.
                    if expired(&scope, &readable, m.created_at, first_seen, now) {
                        continue;
                    }
                    if m.author_id.as_ref().is_none_or(|a| blocked.contains(a)) {
                        continue;
                    }
                    let row = HistoryRow {
                        scope: scope.clone(),
                        message_id: m.message_id.clone(),
                        author_id: m.author_id,
                        created_at: m.created_at,
                        updated_at: m.updated_at,
                        first_seen_at: first_seen,
                        sent_at,
                        edited: m.is_edited,
                        deleted_at: m.deleted_at,
                        reply_to: m.reply_to_id,
                        body: if m.deleted_at.is_some() { None } else { m.content },
                    };
                    if !archive::row_is_well_formed(&row, now) || rows >= archive::MAX_ROWS {
                        continue;
                    }
                    let record = HistoryRecord::Row(row);
                    let size = archive::encode_record(&record).len() as u64;
                    if scope_bytes + size > archive::MAX_SCOPE_BYTES || ids.len() as u64 >= archive::MAX_ROWS_PER_SCOPE {
                        break 'rows;
                    }
                    if total + size > archive::DEFAULT_MAX_BYTES {
                        // (The last reactions may pass the 200 MB a little; the importer allows 256 MiB.)
                        self.push_reactions(&mut ex, &scope, &ids, &blocked).await?;
                        break 'scopes;
                    }
                    self.push_record(&mut ex, &record).await?;
                    scope_bytes += size;
                    total += size;
                    rows += 1;
                    ids.insert(m.message_id);
                }
                if n < PAGE_ROWS {
                    break;
                }
            }
            total += self.push_reactions(&mut ex, &scope, &ids, &blocked).await?;
            let r = rows;
            self.engine.lock().await.history_update_export(&job.transfer_id, |j| j.rows = r);
        }
        self.push_record(&mut ex, &HistoryRecord::End { rows }).await?;
        self.flush_chunk(&mut ex, true).await?;
        Ok((rows, ex.chunks, manifest, ex.key))
    }

    /// The reactions this device holds for the rows of `scope` it exported (well-formed ones
    /// only, in records of at most 500). Returns the bytes written (they count against the cap).
    async fn push_reactions(&self, ex: &mut Export, scope: &str, ids: &BTreeSet<String>, blocked: &BTreeSet<String>) -> Result<u64, Stop> {
        let Some(key) = reactions_key(scope) else { return Ok(0) };
        let map: BTreeMap<String, Vec<skwod_sync::Reaction>> = self.kv(&key).and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
        let list: Vec<HistoryReaction> = map
            .into_iter()
            .filter(|(id, _)| ids.contains(id))
            .flat_map(|(_, rs)| rs.into_iter().take(archive::MAX_REACTIONS_PER_MESSAGE))
            .filter(|r| !blocked.contains(&r.user_id) && reaction_ok(&r.message_id, &r.user_id, &r.emoji_hash, r.emoji.as_deref()))
            .map(|r| HistoryReaction { message_id: r.message_id, user_id: r.user_id, emoji_hash: r.emoji_hash, emoji: r.emoji })
            .collect();
        let mut bytes = 0u64;
        for part in list.chunks(500) {
            let record = HistoryRecord::Reactions { scope: scope.to_string(), list: part.to_vec() };
            bytes += archive::encode_record(&record).len() as u64;
            self.push_record(ex, &record).await?;
        }
        Ok(bytes)
    }

    async fn delete_blobs(&self, blobs: &[String]) {
        let api = self.api();
        for id in blobs {
            let _ = api.blob_delete(id).await;
        }
    }

    /// Start and run the next approved export, if any. Returns whether one ran.
    async fn export_next(&self) -> bool {
        // (This runs under the one `history_gate`: anything still "preparing" or "uploading" was
        // left by a crash or a kill.)
        let stale = self.engine.lock().await.history_fail_interrupted_exports();
        if !stale.is_empty() {
            self.persist().await;
            self.delete_blobs(&stale).await;
        }
        let Some(job) = self.engine.lock().await.history_start_export() else { return false };
        self.persist().await;
        let outcome = match self.run_export(&job).await {
            Ok((rows, chunks, manifest, key)) => {
                let total: u64 = chunks.iter().map(|c| c.len).sum();
                let mut engine = self.engine.lock().await;
                engine.history_update_export(&job.transfer_id, |j| {
                    j.rows = rows;
                    j.bytes_total = total;
                    j.bytes_done = total;
                });
                engine.history_send_offer(&job.transfer_id, manifest, key, chunks).await.map_err(|e| Stop::Failed(e.to_string()))
            }
            Err(e) => Err(e),
        };
        if let Err(stop) = outcome {
            let blobs = {
                let mut engine = self.engine.lock().await;
                let mut blobs = Vec::new();
                engine.history_update_export(&job.transfer_id, |j| {
                    blobs = std::mem::take(&mut j.blobs);
                    if let Stop::Failed(why) = &stop {
                        j.state = TransferState::Failed;
                        j.error = Some(why.clone());
                    }
                });
                // A cancel already took its blobs (`history_cancel`).
                blobs
            };
            self.delete_blobs(&blobs).await;
        }
        self.persist().await;
        true
    }

    /// Import the next accepted offer as far as it goes now. Returns whether one ran.
    async fn import_next(&self, max_chunks: u32) -> bool {
        let Some(job) = self.engine.lock().await.history_next_import() else { return false };
        let result = self.run_import(&job, max_chunks).await;
        let finished = {
            let mut engine = self.engine.lock().await;
            match result {
                Ok(true) => {
                    engine.history_finish_import(&job.transfer_id, None);
                    engine.history_send_status(&job.device, job.transfer_id, skwod_sync::STATUS_IMPORTED).await;
                    true
                }
                Ok(false) => false,
                Err(why) => {
                    engine.history_finish_import(&job.transfer_id, Some(why));
                    engine.history_send_status(&job.device, job.transfer_id, skwod_sync::STATUS_FAILED).await;
                    true
                }
            }
        };
        if finished {
            // The archive is of no use to anyone any more (this account owns the blobs).
            let blobs: Vec<String> = job.chunks.iter().map(|c| c.blob_id.clone()).collect();
            self.delete_blobs(&blobs).await;
        }
        self.persist().await;
        true
    }

    /// `Ok(true)`: imported completely. `Ok(false)`: stopped for now (offline, cancelled) and
    /// resumes later. `Err`: failed for good, with words for the user.
    async fn run_import(&self, job: &ImportJob, max_chunks: u32) -> Result<bool, String> {
        let manifest = HistoryManifest::decode(&job.manifest).ok_or("The history was damaged.")?;
        let manifest_hash = archive::sha256(&job.manifest);
        // A fresh view of what this device may hold: channels it can read now, owner deletions
        // applied. Offline: wait.
        let (readable, blocked) = {
            let mut engine = self.engine.lock().await;
            match engine.history_readable_channels().await {
                Ok(r) => (with_retention(&engine, r), engine.blocked_users().into_iter().collect::<BTreeSet<String>>()),
                Err(_) => {
                    engine.history_update_import(&job.transfer_id, |j| j.error = Some(OFFLINE.into()));
                    return Ok(false);
                }
            }
        };
        let count = job.chunks.len() as u32;
        let mut seen = job.rows_seen;
        let mut done = job.rows_done;
        let mut bytes = job.bytes_done;
        let mut oldest: BTreeMap<String, i64> = job.oldest.iter().cloned().collect();
        let mut ended = false;
        let stop_at = job.next_chunk.saturating_add(max_chunks).min(count);
        for index in job.next_chunk..stop_at {
            {
                let mut engine = self.engine.lock().await;
                let live = engine.history_next_import().is_some_and(|j| j.transfer_id == job.transfer_id);
                if !live {
                    return Ok(false); // cancelled
                }
                if !engine.history_source_current(&job.device, &job.identity) {
                    return Err("The device that sent it is no longer one of yours.".into());
                }
                engine.history_update_import(&job.transfer_id, |j| {
                    j.state = TransferState::Downloading;
                    j.error = None;
                });
            }
            let chunk = &job.chunks[index as usize];
            let sealed = match self.api().blob_get(&chunk.blob_id, chunk.len).await {
                Ok(s) => s,
                Err(ClientError::Status { status: 404, .. }) => return Err(GONE.into()),
                Err(ClientError::Shape) => return Err("The history was damaged on the way.".into()),
                Err(_) => {
                    self.engine.lock().await.history_update_import(&job.transfer_id, |j| j.error = Some(OFFLINE.into()));
                    return Ok(false);
                }
            };
            if archive::sha256(&sealed) != chunk.digest {
                return Err("The history was damaged on the way.".into());
            }
            let last = index + 1 == count;
            let records = archive::open_chunk(&job.archive_key, &archive::chunk_aad(&job.transfer_id, index, last, &manifest_hash), &sealed).map_err(|_| "The history was damaged on the way.".to_string())?;
            drop(sealed);
            let now = self.history_now();
            let n = records.len();
            for (i, record) in records.into_iter().enumerate() {
                match record {
                    HistoryRecord::Row(row) => {
                        seen += 1;
                        if seen > archive::MAX_ROWS {
                            return Err("The history was larger than allowed.".into());
                        }
                        if self.import_row(&row, &manifest.from_device, now, &readable, &blocked, &mut oldest) {
                            done += 1;
                        }
                    }
                    HistoryRecord::Reactions { scope, list } => self.import_reactions(&scope, list, &readable, &blocked),
                    HistoryRecord::End { rows } => {
                        if !last || i + 1 != n || rows != seen {
                            return Err("The history was damaged on the way.".into());
                        }
                        ended = true;
                    }
                }
            }
            bytes += chunk.len;
            let snapshot: Vec<(String, i64)> = oldest.iter().map(|(s, t)| (s.clone(), *t)).collect();
            self.engine.lock().await.history_update_import(&job.transfer_id, |j| {
                j.next_chunk = index + 1;
                j.rows_seen = seen;
                j.rows_done = done;
                j.bytes_done = bytes;
                j.oldest = snapshot;
            });
            self.persist().await;
        }
        if stop_at < count {
            return Ok(false); // (tests: stopped part-way, as a lost connection would)
        }
        if !ended {
            return Err("The history was damaged on the way.".into());
        }
        // One row per conversation: how far back the history from that device reaches.
        for (scope, at) in &oldest {
            let row = system_row(scope, "history_imported", "", &manifest.from_device, None, false, at.saturating_sub(1));
            self.with_cache(|c| c.insert_core_row(&row));
        }
        Ok(true)
    }

    /// File one row if this device may hold it. Returns whether it was filed.
    fn import_row(&self, row: &HistoryRow, from: &str, now: i64, readable: &BTreeMap<String, i64>, blocked: &BTreeSet<String>, oldest: &mut BTreeMap<String, i64>) -> bool {
        if !archive::row_is_well_formed(row, now) {
            return false;
        }
        match archive::parse_scope(&row.scope) {
            Some(HistoryScope::Channel(id)) if readable.contains_key(id) => {}
            Some(HistoryScope::Dm(_)) => {}
            _ => return false,
        }
        // Retention (`RETENTION.md`): a row already past the skwod's period by when it was sent or
        // when the sending device first had it is not taken.
        if expired(&row.scope, readable, row.created_at, row.first_seen_at, now) {
            return false;
        }
        let author = row.author_id.clone().unwrap_or_default();
        if blocked.contains(&author) {
            return false;
        }
        if !oldest.contains_key(&row.scope) && oldest.len() >= archive::MAX_SCOPES {
            return false;
        }
        let m = CachedMessage {
            message_id: row.message_id.clone(),
            scope: row.scope.clone(),
            author_id: Some(author),
            content: if row.deleted_at.is_some() { None } else { row.body.clone() },
            reply_to_id: row.reply_to.clone(),
            is_edited: row.edited,
            is_pinned: false,
            deleted_at: row.deleted_at,
            created_at: row.created_at,
            updated_at: row.updated_at.max(row.created_at),
            kind: KIND_PLAIN,
        };
        let filed = self.with_cache(|c| c.insert_transferred(&m, row.sent_at, row.first_seen_at, from).unwrap_or(false)).unwrap_or(false);
        if filed {
            let e = oldest.entry(row.scope.clone()).or_insert(row.created_at);
            *e = (*e).min(row.created_at);
        }
        filed
    }

    /// Add reactions to rows of `scope` this device holds, where it has none from that person
    /// with that emoji yet. Never removes one.
    fn import_reactions(&self, scope: &str, list: Vec<HistoryReaction>, readable: &BTreeMap<String, i64>, blocked: &BTreeSet<String>) {
        match archive::parse_scope(scope) {
            Some(HistoryScope::Channel(id)) if readable.contains_key(id) => {}
            Some(HistoryScope::Dm(_)) => {}
            _ => return,
        }
        let Some(key) = reactions_key(scope) else { return };
        let mut map: BTreeMap<String, Vec<skwod_sync::Reaction>> = self.kv(&key).and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
        let before = map.clone();
        for r in list {
            if !reaction_ok(&r.message_id, &r.user_id, &r.emoji_hash, r.emoji.as_deref()) || blocked.contains(&r.user_id) {
                continue;
            }
            let held = self.with_cache(|c| c.message(scope, &r.message_id).ok().flatten().is_some_and(|m| m.kind == KIND_PLAIN)).unwrap_or(false);
            if !held {
                continue;
            }
            let list = map.entry(r.message_id.clone()).or_default();
            if list.len() >= archive::MAX_REACTIONS_PER_MESSAGE || list.iter().any(|x| x.user_id == r.user_id && x.emoji_hash == r.emoji_hash) {
                continue;
            }
            list.push(skwod_sync::Reaction { message_id: r.message_id, user_id: r.user_id, emoji_hash: r.emoji_hash, emoji: r.emoji });
        }
        if map != before {
            if let Ok(json) = serde_json::to_string(&map) {
                self.kv_put(&key, &json);
            }
        }
    }

    /// `history_limit`'s rows of `scope`, marked with the device each transferred one came from.
    pub(crate) fn mark_transferred(&self, scope: &str, rows: &mut [crate::Message]) {
        let marks = self.with_cache(|c| {
            if !c.has_transferred(scope).unwrap_or(false) {
                return Default::default();
            }
            let ids: Vec<&str> = rows.iter().map(|m| m.message_id.as_str()).collect();
            c.transferred_from(scope, &ids).unwrap_or_default()
        });
        if let Some(marks) = marks {
            for m in rows.iter_mut() {
                m.transferred_from = marks.get(&m.message_id).cloned();
            }
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// The user is approving a new device with "Also send my message history" on
    /// (`window_days`: 30, 90, or `None` for everything). Call right before
    /// `approve_device_link` / `approve_pairing`; the new device's automatic request within 30
    /// minutes is then answered without asking again. Nothing is sent by this call.
    pub async fn arm_history_transfer(&self, window_days: Option<u32>) -> Result<(), CoreError> {
        self.engine.lock().await.history_arm(window_days)?;
        self.persist().await;
        Ok(())
    }

    /// The switch was off, or the approval did not go through.
    pub async fn disarm_history_transfer(&self) {
        self.engine.lock().await.history_disarm();
        self.persist().await;
    }

    /// From Settings ("Get history from <device>"): ask another of the account's verified
    /// devices for history. Its user decides there (and may change the range).
    pub async fn request_history(&self, device_id: String, window_days: Option<u32>) -> Result<(), CoreError> {
        let r = self.engine.lock().await.history_request(&device_id, window_days).await;
        self.persist().await;
        r.map(|_| ())?;
        Ok(())
    }

    /// Requests from the account's other devices waiting for the user here (notice
    /// `history_request`).
    pub async fn history_requests(&self) -> Vec<HistoryRequestInfo> {
        self.engine.lock().await.history_requests_waiting().into_iter().map(|r| HistoryRequestInfo { device_id: r.device, window_days: r.window_days, at_ms: r.at }).collect()
    }

    /// The user said yes to `device_id`'s request: send it history of this range. The export
    /// itself runs in `run_history_transfers`. False if there was no request from it.
    pub async fn offer_history(&self, device_id: String, window_days: Option<u32>) -> Result<bool, CoreError> {
        let r = self.engine.lock().await.history_answer(&device_id, Some(window_days)).await;
        self.persist().await;
        Ok(r?)
    }

    /// The user said no to `device_id`'s request (that device is told).
    pub async fn decline_history_request(&self, device_id: String) -> Result<bool, CoreError> {
        let r = self.engine.lock().await.history_answer(&device_id, None).await;
        self.persist().await;
        Ok(r?)
    }

    /// Every history transfer this device knows of, newest first (finished ones for a week).
    pub async fn history_transfers(&self) -> Vec<TransferInfo> {
        let (exports, imports) = self.engine.lock().await.history_jobs();
        let mut out: Vec<TransferInfo> = exports.iter().map(export_info).chain(imports.iter().map(import_info)).collect();
        out.sort_by_key(|t| std::cmp::Reverse(t.started_at));
        out
    }

    /// Is this (new) device still waiting for another device to answer its request? Show
    /// "Waiting for your other device…" with Skip.
    pub async fn history_waiting(&self) -> bool {
        self.engine.lock().await.history_waiting_for_offer()
    }

    /// Cancel a transfer either way. What was uploaded or received is deleted from the host, the
    /// other device is told, and rows already imported stay. False if it was already finished.
    pub async fn cancel_history_transfer(&self, transfer_id: String) -> Result<bool, CoreError> {
        let id = parse_id(&transfer_id)?;
        let cancelled = self.engine.lock().await.history_cancel(&id).await;
        self.persist().await;
        match cancelled {
            Some(c) => {
                self.delete_blobs(&c.blobs).await;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// "Try again" for an outgoing transfer that failed or was cancelled.
    pub async fn retry_history_transfer(&self, transfer_id: String) -> Result<bool, CoreError> {
        let id = parse_id(&transfer_id)?;
        let ok = self.engine.lock().await.history_retry(&id);
        self.persist().await;
        Ok(ok)
    }

    /// How much an export of this range would hold, roughly (from the cache, no network).
    pub async fn estimate_history(&self, window_days: Option<u32>) -> HistoryEstimate {
        let since = window_start(window_days, now_ms());
        let sizes = self.with_cache(|c| {
            c.history_scopes()
                .unwrap_or_default()
                .into_iter()
                .filter(|(s, latest)| *latest >= since && archive::parse_scope(s).is_some())
                .map(|(s, _)| c.history_size(&s, since).unwrap_or_default())
                .collect::<Vec<_>>()
        });
        let (mut rows, mut bytes, mut capped) = (0u64, 0u64, false);
        for (r, b) in sizes.unwrap_or_default() {
            let b2 = b.min(archive::MAX_SCOPE_BYTES);
            capped |= b2 < b;
            rows += r;
            bytes += b2;
        }
        if bytes > archive::DEFAULT_MAX_BYTES {
            capped = true;
            bytes = archive::DEFAULT_MAX_BYTES;
        }
        HistoryEstimate { rows, bytes, capped }
    }

    /// Do the history work that is due, and return: send this device's request (after a link),
    /// run one approved export, continue the accepted import. Cheap when there is nothing to do.
    /// Returns how many transfers can make progress if called again soon (an approved export
    /// not started, an import with chunks left that is not waiting for a connection); 0 also
    /// while an export waits for the other device or an import waits to be online — call again
    /// after the next inbox pass then. Call after each inbox pass and at launch.
    pub async fn run_history_transfers(&self) -> u32 {
        let Ok(_gate) = self.history_gate.try_lock() else { return self.unfinished_transfers().await };
        let sent = self.engine.lock().await.history_send_requests().await;
        if sent > 0 {
            self.persist().await;
        }
        self.export_next().await;
        self.import_next(u32::MAX).await;
        self.unfinished_transfers().await
    }
}

impl SkwodClient {
    /// Tests only: import at most `max_chunks` chunks of the accepted offer and stop, as a
    /// connection that drops part-way would.
    #[doc(hidden)]
    pub async fn history_import_some_for_test(&self, max_chunks: u32) {
        self.import_next(max_chunks).await;
    }

    async fn unfinished_transfers(&self) -> u32 {
        let engine = self.engine.lock().await;
        let (e, i) = engine.history_jobs();
        let exports = e.iter().filter(|j| matches!(j.state, TransferState::Preparing | TransferState::Uploading)).count();
        let imports = i.iter().filter(|j| !j.state.finished() && j.error.is_none()).count();
        (exports + imports + engine.history_exports_due()) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CH: &str = "7f0c2a8e-1d2b-4c3d-9e8f-0a1b2c3d4e5f";
    const GONE_CH: &str = "11111111-2222-4333-8444-555555555555";
    /// A channel whose skwod keeps messages 1 000 ms (in the test's clock).
    const RET_CH: &str = "22222222-3333-4444-8555-666666666666";

    fn row(scope: &str, id: &str, author: &str, body: &str, at: i64) -> HistoryRow {
        HistoryRow {
            scope: scope.into(),
            message_id: id.into(),
            author_id: Some(author.into()),
            created_at: at,
            updated_at: at,
            first_seen_at: at,
            sent_at: None,
            edited: false,
            deleted_at: None,
            reply_to: None,
            body: Some(body.into()),
        }
    }

    /// The import side keeps to the rules on its own: only readable channels and conversations,
    /// nobody this device blocked, nothing shaped wrong, never over a row it has; reactions only
    /// for rows it holds, from people it has not blocked.
    #[tokio::test]
    async fn the_import_takes_only_what_this_device_may_hold() {
        let dir = tempfile::tempdir().unwrap();
        let client = SkwodClient::new("http://127.0.0.1:9".into(), String::new());
        client.attach_cache(dir.path().join("c.sqlite3").to_string_lossy().to_string(), "ab".repeat(32)).await.unwrap();
        let readable: BTreeMap<String, i64> = [(CH.to_string(), 0), (RET_CH.to_string(), 1000)].into();
        let blocked: BTreeSet<String> = ["mallory".to_string()].into();
        let mut oldest = BTreeMap::new();
        let now = 1_000_000;
        let ch = format!("channel:{CH}");
        let take = |r: &HistoryRow, oldest: &mut BTreeMap<String, i64>| client.import_row(r, "a1", now, &readable, &blocked, oldest);

        assert!(take(&row(&ch, "m1", "bob", "hello", 500), &mut oldest));
        assert!(take(&row("dm:conv-1", "d1", "bob", "hi", 400), &mut oldest));
        // Refused: a channel this device cannot read now, game state, a made-up scope, a
        // blocked author, the system author, an oversized body, a future date.
        assert!(!take(&row(&format!("channel:{GONE_CH}"), "m2", "bob", "x", 500), &mut oldest));
        assert!(!take(&row(&format!("aux:{CH}"), "m3", "bob", "x", 500), &mut oldest));
        assert!(!take(&row("server:x", "m4", "bob", "x", 500), &mut oldest));
        assert!(!take(&row(&ch, "m5", "mallory", "x", 500), &mut oldest));
        assert!(!take(&row(&ch, "m6", skwod_sync::SYSTEM_AUTHOR, "x", 500), &mut oldest));
        assert!(!take(&row(&ch, "m7", "bob", &"x".repeat(skwod_sync::MAX_TEXT + 1), 500), &mut oldest));
        assert!(!take(&row(&ch, "m8", "bob", "x", now + 3_600_000), &mut oldest));
        // Retention: past the period by when it was sent or when the sender first had it: not
        // taken; inside it: taken, expiring when the original does (its first-seen time).
        let ret = format!("channel:{RET_CH}");
        assert!(!take(&row(&ret, "r1", "bob", "x", now - 5_000), &mut oldest));
        assert!(!take(&HistoryRow { first_seen_at: now - 5_000, ..row(&ret, "r2", "bob", "x", now - 10) }, &mut oldest));
        assert!(take(&HistoryRow { first_seen_at: now - 500, ..row(&ret, "r3", "bob", "x", now - 600) }, &mut oldest));
        assert_eq!(client.with_cache(|c| c.first_seen_at(&ret, "r3")).flatten(), Some(now - 500));
        // Never over a row this device has.
        assert!(!take(&row(&ch, "m1", "bob", "rewritten", 500), &mut oldest));
        let held = client.history(ch.clone()).await;
        assert_eq!(held.len(), 1);
        assert_eq!((held[0].content.as_deref(), held[0].transferred_from.as_deref()), (Some("hello"), Some("a1")));
        assert_eq!(oldest.get(&ch), Some(&500));
        assert_eq!(oldest.get("dm:conv-1"), Some(&400));

        // Reactions: only for rows held here, never from a blocked person, never twice.
        let r = |id: &str, user: &str| HistoryReaction { message_id: id.into(), user_id: user.into(), emoji_hash: "h".into(), emoji: Some("x".into()) };
        client.import_reactions(&ch, vec![r("m1", "bob"), r("m1", "bob"), r("m1", "mallory"), r("m9", "bob"), r("m1", "carol")], &readable, &blocked);
        client.import_reactions(&format!("channel:{GONE_CH}"), vec![r("m1", "bob")], &readable, &blocked);
        let map: BTreeMap<String, Vec<skwod_sync::Reaction>> = serde_json::from_str(&client.kv(&format!("{REACTIONS_PREFIX}{CH}")).unwrap()).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map["m1"].iter().map(|x| x.user_id.as_str()).collect::<Vec<_>>(), vec!["bob", "carol"]);
    }
}
