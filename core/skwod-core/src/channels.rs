//! 0.58: rename and delete channels, removed-channel copies, and pinned messages
//! (docs/CHANNEL-RENAME-DELETE.md, docs/THREADS-PINS-REPLIES.md). The FFI surface added here is
//! documented in `docs/FFI-CHANGES.md` ("0.58").

use crate::{CoreError, Message, SkwodClient, SELF_AUTHOR};

/// `known-channel:<channel id>` → `{"s": server id, "n": last name shown}`: what this device
/// last saw listed, so a channel the host stops listing can still be named.
const KNOWN_PREFIX: &str = "known-channel:";
/// Known channels read per skwod, at most.
const MAX_KNOWN: usize = 5000;
/// Channels wiped here that the app has not taken yet (`take_wiped_channels`), as a JSON list.
const WIPED_FOR_APP_KEY: &str = "wiped-channels-for-app";
/// Of those, at most (the oldest go first).
const MAX_WIPED_FOR_APP: usize = 1000;

/// A channel the host no longer lists, deleted by nothing this device accepts (no valid owner
/// statement): its history is KEPT here until the user chooses "Delete my copy"
/// (`forget_channel_copy`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RemovedChannel {
    pub channel_id: String,
    /// The last name this device showed for it (`None` if it never had one to show).
    pub name: Option<String>,
    /// The newest cached message's time (server clock), 0 if only queued sends remain.
    pub last_message_at: i64,
}

/// One pinned message. `pinned_by` and `pinned_at` are the HOST's record: show them as a
/// secondary line ("Pinned · <date> · by <name>"), not as a verified fact. `message` is what
/// this device itself opened for that id in that channel; `readable = false` means it holds
/// no such message (sent before it was keyed, not loaded yet, deleted, or from someone this
/// account blocked): show "Pinned message you can't read", or page back to `created_at`.
#[derive(Debug, uniffi::Record)]
pub struct PinnedMessage {
    pub message_id: String,
    pub message: Option<Message>,
    pub pinned_by: Option<String>,
    pub pinned_at: i64,
    /// The message's time as the host lists it (to page history back to it).
    pub created_at: i64,
    pub readable: bool,
}

impl SkwodClient {
    /// Wipe what the cache holds of `channel_id` (an accepted deletion, or "Delete my copy"),
    /// and queue the id for the app (`take_wiped_channels`). `false`: nothing was wiped (no
    /// cache attached, a database error): the caller keeps the wipe queued in the engine.
    pub(crate) fn apply_channel_wipe(&self, channel_id: &str) -> bool {
        self.with_cache(|c| {
            if c.forget_channel(channel_id).is_err() {
                return false;
            }
            let mut ids: Vec<String> = c.kv_get(WIPED_FOR_APP_KEY).ok().flatten().and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
            if !ids.iter().any(|i| i == channel_id) {
                ids.push(channel_id.to_string());
            }
            let excess = ids.len().saturating_sub(MAX_WIPED_FOR_APP);
            ids.drain(..excess);
            let _ = c.kv_set(WIPED_FOR_APP_KEY, &serde_json::Value::from(ids).to_string());
            true
        })
        .unwrap_or(false)
    }

    /// Remember the names a listing showed (a name of `None` keeps the one remembered).
    pub(crate) fn note_listed_channels(&self, server_id: &str, rows: &[(String, Option<String>)]) {
        self.with_cache(|c| {
            for (id, name) in rows {
                if !skwod_sync::cache::canonical_channel_id(id) {
                    continue;
                }
                let key = format!("{KNOWN_PREFIX}{id}");
                let kept = c.kv_get(&key).ok().flatten().and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok());
                let name = name.clone().or_else(|| kept.as_ref().and_then(|k| k["n"].as_str().map(str::to_string)));
                let value = serde_json::json!({ "s": server_id, "n": name }).to_string();
                if kept.map(|k| k.to_string()) != Some(value.clone()) {
                    let _ = c.kv_set(&key, &value);
                }
            }
        });
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// Rename a channel (the host lets members with Manage Channels). Seals the bound name and
    /// the legacy form older apps read; `topic` (optional) likewise. Returns the name as stored
    /// (trimmed). Fails with `Invalid` on the name rules (1 to 100 characters, no line breaks,
    /// control or invisible characters).
    pub async fn rename_channel(&self, channel_id: String, name: String, topic: Option<String>) -> Result<String, CoreError> {
        let r = self.engine.lock().await.rename_channel(&channel_id, &name, topic.as_deref()).await;
        self.persist().await;
        Ok(r?)
    }

    /// Delete a channel for everyone: the skwod's OWNER only (refused here for anyone else, and
    /// on a server from before 0.58). Signs an owner statement and the request with this
    /// device's key; every member's app removes the channel and its history when it reads the
    /// statement. This device's copy is wiped at once. There is no undo: ask first, naming the
    /// channel.
    pub async fn delete_channel(&self, channel_id: String) -> Result<(), CoreError> {
        let r = self.engine.lock().await.delete_channel(&channel_id).await;
        self.persist().await;
        Ok(r?)
    }

    /// Read `server_id`'s owner statements now and remove every channel a valid one deleted
    /// (history, aux scope, reactions, read and sync markers, queued sends, sender keys). Call it
    /// on the host's `channel_deleted` event and at launch; `list_channels` also does it (at most
    /// every 30 seconds). Returns how many channels were removed; `take_wiped_channels` then
    /// names them, so the app can drop what it caches itself (decrypted attachments, drafts,
    /// search entries).
    pub async fn sync_channel_deletions(&self, server_id: String) -> Result<u32, CoreError> {
        let r = self.engine.lock().await.sync_channel_deletions(&server_id, true).await;
        self.persist().await;
        Ok(r?)
    }

    /// Channels of `server_id` the host no longer lists but whose history this device keeps
    /// (no valid owner statement deleted them: an older app's deletion, a host that dropped
    /// them). Show them under the skwod's info as "Removed channel: #name" with "Delete my copy".
    pub async fn removed_channels(&self, server_id: String) -> Result<Vec<RemovedChannel>, CoreError> {
        let hosted = self.engine.lock().await.hosted_channel_ids(&server_id).await?;
        let known = self.with_cache(|c| c.kv_with_prefix(KNOWN_PREFIX, MAX_KNOWN * 4).unwrap_or_default()).unwrap_or_default();
        let engine = self.engine.lock().await;
        let mut out = Vec::new();
        for (key, value) in known {
            let Some(channel_id) = key.strip_prefix(KNOWN_PREFIX) else { continue };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&value) else { continue };
            if v["s"].as_str() != Some(server_id.as_str()) || hosted.contains(channel_id) || engine.channel_wiped(channel_id) {
                continue;
            }
            let (chat, aux) = (format!("channel:{channel_id}"), format!("aux:{channel_id}"));
            let held = self.with_cache(|c| c.scope_has_rows(&chat).unwrap_or(false) || c.scope_has_rows(&aux).unwrap_or(false)).unwrap_or(false);
            if !held {
                continue;
            }
            let last = self.with_cache(|c| c.latest_message_ts(&chat).unwrap_or(0).max(c.latest_message_ts(&aux).unwrap_or(0))).unwrap_or(0);
            out.push(RemovedChannel { channel_id: channel_id.to_string(), name: v["n"].as_str().map(str::to_string), last_message_at: last });
        }
        out.sort_by(|a, b| b.last_message_at.cmp(&a.last_message_at).then_with(|| a.channel_id.cmp(&b.channel_id)));
        Ok(out)
    }

    /// The channels this device removed since the last call (an owner's deletion, or "Delete my
    /// copy"), once each. The core has already wiped what IT holds; the app now drops what it
    /// keeps itself for these ids: drafts, search entries, decrypted attachment files, read
    /// markers, notifications it can withdraw. Persisted until taken.
    pub async fn take_wiped_channels(&self) -> Vec<String> {
        self.with_cache(|c| {
            let ids: Vec<String> = c.kv_get(WIPED_FOR_APP_KEY).ok().flatten().and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
            if !ids.is_empty() && c.kv_set(WIPED_FOR_APP_KEY, "[]").is_err() {
                return Vec::new();
            }
            ids
        })
        .unwrap_or_default()
    }

    /// "Delete my copy": remove this device's history and keys of one channel. The user's own
    /// decision (from `removed_channels`); nothing the host says leads here.
    pub async fn forget_channel_copy(&self, channel_id: String) {
        self.engine.lock().await.forget_channel_copy(&channel_id);
        self.persist().await;
    }

    /// The pinned messages of a channel, newest pin first (at most 50): the host's list of ids,
    /// each shown from what this device itself opened in that channel. An older host (404) has
    /// no pins: hide "Pin" there.
    pub async fn pins(&self, channel_id: String) -> Result<Vec<PinnedMessage>, CoreError> {
        let rows = self.engine.lock().await.pins(&channel_id).await?;
        let scope = format!("channel:{channel_id}");
        let blocked = self.blocked.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let me = self.me();
        Ok(rows
            .into_iter()
            .map(|p| {
                let held = self
                    .with_cache(|c| c.message(&scope, &p.message_id).ok().flatten())
                    .flatten()
                    .filter(|m| m.deleted_at.is_none() && m.kind == skwod_sync::cache::KIND_PLAIN && m.content.is_some())
                    .filter(|m| m.author_id.as_ref().is_none_or(|a| !blocked.contains(a)));
                let message = held.map(|mut m| {
                    if m.author_id.is_some() && m.author_id == me {
                        m.author_id = Some(SELF_AUTHOR.to_string());
                    }
                    Message::from(m)
                });
                PinnedMessage { readable: message.is_some(), message, message_id: p.message_id, pinned_by: p.pinned_by, pinned_at: p.pinned_at, created_at: p.created_at }
            })
            .collect())
    }

    /// Pin (`pinned = true`) or unpin a channel message. The host needs Read and Manage
    /// Messages in the channel, and refuses a 51st pin (409: ask the user to unpin one).
    pub async fn set_pinned(&self, channel_id: String, message_id: String, pinned: bool) -> Result<(), CoreError> {
        self.engine.lock().await.set_pinned(&channel_id, &message_id, pinned).await?;
        Ok(())
    }
}
