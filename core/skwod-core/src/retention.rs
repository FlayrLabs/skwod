//! 0.58: message retention set by the skwod's owner (docs/RETENTION.md). The FFI surface added
//! here is documented in `docs/FFI-CHANGES.md` ("0.58").
//!
//! The engine checks the owner statement (`skwod_sync::engine::retention`); this file applies it
//! to the cache: a row goes when **this device's** first-seen time plus the period has passed
//! (never by the host's `created_at`), only in channels this device confirmed in that skwod, and
//! never in a direct conversation. A row that arrives already past the period by the host's
//! `created_at` is not stored at all (`store_page`).

use skwod_sync::cache::{CachedMessage, KIND_SYSTEM};

use crate::{CoreError, SkwodClient};

/// The skwod's message retention, as this device checked it. `max_age_ms = 0` is Off.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RetentionPolicy {
    /// 0 (Off), or 1, 7, 30, 90 or 365 days in ms.
    pub max_age_ms: i64,
    /// The owner's clock when it was set (0: in force here, details not fetched yet).
    pub set_at: i64,
    /// The owner's device that signed it ("" when not known, as for `set_at`).
    pub set_by_device: String,
}

impl From<skwod_sync::RetentionPolicy> for RetentionPolicy {
    fn from(p: skwod_sync::RetentionPolicy) -> Self {
        RetentionPolicy { max_age_ms: p.max_age_ms, set_at: p.set_at, set_by_device: p.set_by_device }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// The system row written into a channel when the policy changes (`kind: "retention_changed"`,
/// `user_id`: the owner, `max_age_ms`). Its text is the device's, never the host's.
fn retention_row(scope: &str, owner_id: &str, max_age_ms: i64, at_ms: i64) -> CachedMessage {
    let body = serde_json::json!({ "kind": "retention_changed", "user_id": owner_id, "device_id": "", "by_user_id": null, "was_verified": false, "max_age_ms": max_age_ms });
    CachedMessage {
        message_id: format!("sys:retention_changed:{owner_id}:{max_age_ms}:{at_ms}"),
        scope: scope.to_string(),
        author_id: Some(skwod_sync::SYSTEM_AUTHOR.to_string()),
        content: Some(format!("{}{body}", skwod_sync::SYSTEM_TAG)),
        reply_to_id: None,
        is_edited: false,
        is_pinned: false,
        deleted_at: None,
        created_at: at_ms,
        updated_at: at_ms,
        kind: KIND_SYSTEM,
    }
}

impl SkwodClient {
    /// Delete what this device first stored in `channel_id` more than `max_age_ms` ago: the chat
    /// and aux scopes, those messages' reactions, and what was sent there and kept for resends.
    /// Returns how many messages went.
    pub(crate) fn purge_channel_retention(&self, channel_id: &str, max_age_ms: i64) -> u32 {
        if max_age_ms <= 0 || !skwod_sync::cache::canonical_channel_id(channel_id) {
            return 0;
        }
        let cutoff = now_ms().saturating_sub(max_age_ms);
        let sent_prefix = format!("ch:{channel_id}:");
        let removed: Vec<String> = self
            .with_cache(|c| {
                let mut ids = Vec::new();
                for scope in [format!("channel:{channel_id}"), format!("aux:{channel_id}")] {
                    ids.extend(c.purge_first_seen_before(&scope, &sent_prefix, cutoff).unwrap_or_default());
                }
                ids
            })
            .unwrap_or_default();
        if removed.is_empty() {
            return 0;
        }
        let mut reactions = self.load_reactions(channel_id);
        let before = reactions.len();
        for id in &removed {
            reactions.remove(id);
        }
        if reactions.len() != before {
            if let Ok(json) = serde_json::to_string(&reactions) {
                self.kv_put(&format!("{}{channel_id}", crate::REACTIONS_PREFIX), &json);
            }
        }
        removed.len() as u32
    }

    /// Write the system rows for policy changes the engine accepted, one per channel this
    /// device confirmed in that skwod.
    pub(crate) fn note_retention_changes(&self, changes: &[(skwod_sync::RetentionChange, Vec<String>)]) {
        self.with_cache(|c| {
            for (change, channels) in changes {
                for channel_id in channels {
                    let _ = c.insert_core_row(&retention_row(&format!("channel:{channel_id}"), &change.owner_id, change.max_age_ms, change.at));
                }
            }
        });
    }

    /// After the engine looked at a skwod's policy: rows for any change, then the local purge
    /// of every channel confirmed there. Returns how many messages went. Persists when the
    /// engine accepted something new.
    pub(crate) async fn after_retention_sync(&self, server_id: &str) -> u32 {
        let (changes, policy, channels) = {
            let mut engine = self.engine.lock().await;
            let changes: Vec<(skwod_sync::RetentionChange, Vec<String>)> =
                engine.take_retention_changes().into_iter().map(|c| { let chans = engine.confirmed_channels_of(&c.server_id); (c, chans) }).collect();
            (changes, engine.retention_in_force(server_id), engine.confirmed_channels_of(server_id))
        };
        if !changes.is_empty() {
            self.note_retention_changes(&changes);
            self.persist().await;
        }
        let Some(age) = policy.map(|p| p.max_age_ms).filter(|n| *n > 0) else { return 0 };
        channels.iter().map(|c| self.purge_channel_retention(c, age)).sum()
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// The skwod's message retention, fetched now and checked against the owner this device
    /// pinned (a statement signed by anyone else, older than one already taken, or dated ahead
    /// is ignored). `None`: none set, or a server from before 0.58 (hide the setting). The
    /// newest policy this device accepted stays in force even if the host stops serving it.
    /// Also runs the local purge. Call on the host's `retention_changed` event (on
    /// `server:<id>`) and when the skwod's settings open.
    pub async fn retention_policy(&self, server_id: String) -> Result<Option<RetentionPolicy>, CoreError> {
        let mut engine = self.engine.lock().await;
        let r = match engine.sync_retention(&server_id, true).await {
            Ok(p) => Ok(p),
            // Offline: the policy this device accepted is still the one in force here.
            Err(e) => engine.retention_in_force(&server_id).map(Some).ok_or(e),
        };
        drop(engine);
        self.after_retention_sync(&server_id).await;
        Ok(r?.map(RetentionPolicy::from))
    }

    /// Set the skwod's message retention: the skwod's OWNER only (refused here for anyone
    /// else, and on a server from before 0.58). `max_age_ms`: 0 (Off), or 1, 7, 30, 90 or 365
    /// days in ms; anything else is refused. Signs an owner statement and the request with this
    /// device's key. Lowering it deletes more on every device at their next sync; raising it or
    /// turning it off brings nothing back.
    pub async fn set_retention_policy(&self, server_id: String, max_age_ms: i64) -> Result<RetentionPolicy, CoreError> {
        let r = self.engine.lock().await.set_retention_policy(&server_id, max_age_ms).await;
        self.after_retention_sync(&server_id).await;
        self.persist().await;
        Ok(r?.into())
    }

    /// Run the local retention purge for `server_id` now (fetching the policy at most every 30
    /// seconds) and return how many messages were removed. The core also purges each channel
    /// after it syncs and when the skwod's channels are listed; call this at launch for each
    /// skwod.
    pub async fn apply_retention(&self, server_id: String) -> Result<u32, CoreError> {
        // Offline: whatever this device already accepted still applies, so the purge runs anyway.
        let _ = self.engine.lock().await.sync_retention(&server_id, false).await;
        let removed = self.after_retention_sync(&server_id).await;
        Ok(removed)
    }
}
