//! 0.57: bots (docs/BOTS.md). The FFI surface added here is documented in `docs/FFI-CHANGES.md`
//! ("0.57: bots"). Everything is additive.
//!
//! Permissions are the server's bits: Read 128, Send 64, Attach Files 256, Add Reactions 512
//! (`BOT_READ`, `BOT_SEND`, `BOT_ATTACH`, `BOT_REACT` in `skwod_crypto::bot`). Read is required.
//!
//! The functions in the plain `impl SkwodClient` block at the end are for `skwod-bot` (the
//! program that runs a bot on its maker's machine), not exported to the apps.

use skwod_sync::client::ApiClient;

use crate::{CoreError, SkwodClient};

/// The three switches as this device sees them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BotsState {
    /// The host serves bots at all (`false` on a host from before 0.57: hide everything).
    pub host_supports: bool,
    /// The host turned bots on for the whole server.
    pub host_enabled: bool,
    /// The host's switch is fixed by its configuration (`SKWOD_BOTS`): show it read-only.
    pub host_forced: bool,
    /// The skwod's owner turned bots on (a signed statement this device checked).
    pub skwod_enabled: bool,
    /// This account is the skwod's owner (show the skwod switch).
    pub is_owner: bool,
    /// This account may add a bot now (any member, once both switches are on).
    pub can_create: bool,
}

/// One bot of a skwod.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BotInfo {
    pub bot_id: String,
    /// Its name (ends in `_bot`).
    pub username: String,
    pub creator_id: String,
    pub created_at: i64,
    /// `skwod-bot init` ran.
    pub registered: bool,
    /// A setup code is live and unused.
    pub setup_pending: bool,
    /// Its channels and permissions, as signed by its creator and checked here (empty until
    /// approved).
    pub channel_ids: Vec<String>,
    pub permissions: u32,
    /// Its approval verified here. Show the BOT label (and give keys) only for these.
    pub approved: bool,
    /// Short fingerprint of the bot's key, for its maker to compare with `skwod-bot init`.
    pub fingerprint: Option<String>,
    /// `fingerprint` is of the key the approval names (checked here). `false`: it is the host's
    /// claim before approval: label it "unverified" and never show it beside the BOT label.
    pub fingerprint_verified: bool,
    /// When it last connected (its creator and the skwod's owner only).
    pub last_seen_at: Option<i64>,
    /// This device made the setup code and can finish it (`approve_bot`) or make a new one.
    pub setup_here: bool,
}

/// A bot just created: the one-time code to give `skwod-bot init` (shown once, valid 10 minutes).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BotSetup {
    pub bot_id: String,
    pub username: String,
    pub code: String,
    pub expires_at: i64,
}

impl From<skwod_sync::engine::BotView> for BotInfo {
    fn from(v: skwod_sync::engine::BotView) -> Self {
        BotInfo {
            bot_id: v.bot_id,
            username: v.username,
            creator_id: v.creator_id,
            created_at: v.created_at,
            registered: v.registered,
            setup_pending: v.setup_pending,
            channel_ids: v.channels,
            permissions: v.permissions,
            approved: v.approved,
            fingerprint: v.fingerprint,
            fingerprint_verified: v.fingerprint_verified,
            last_seen_at: v.last_seen_at,
            setup_here: v.setup_here,
        }
    }
}

impl From<skwod_sync::engine::BotSetupInfo> for BotSetup {
    fn from(v: skwod_sync::engine::BotSetupInfo) -> Self {
        BotSetup { bot_id: v.bot_id, username: v.username, code: v.code, expires_at: v.expires_at }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// The host's switch, the skwod owner's switch, and whether this account may add a bot.
    pub async fn bots_state(&self, server_id: String) -> Result<BotsState, CoreError> {
        let r = self.engine.lock().await.bots_state(&server_id).await;
        self.persist().await;
        let a = r?;
        Ok(BotsState {
            host_supports: a.host_supports,
            host_enabled: a.host_enabled,
            host_forced: a.host_forced,
            skwod_enabled: a.skwod_enabled,
            is_owner: a.is_owner,
            can_create: a.can_create,
        })
    }

    /// The host's switch alone (Hosting settings): `host_supports`, `host_enabled`, `host_forced`;
    /// the skwod fields are false.
    pub async fn host_bots_state(&self) -> Result<BotsState, CoreError> {
        let (host_supports, host_enabled, host_forced) = self.engine.lock().await.host_bots().await?;
        Ok(BotsState { host_supports, host_enabled, host_forced, skwod_enabled: false, is_owner: false, can_create: false })
    }

    /// The host's switch for the whole server (the instance owner, from this device).
    pub async fn set_host_bots_enabled(&self, enabled: bool) -> Result<(), CoreError> {
        Ok(self.engine.lock().await.set_host_bots(enabled).await?)
    }

    /// The skwod owner's switch: signs and sends an owner statement. Off: every member's next
    /// send in a channel a bot holds a key for rotates away from it.
    pub async fn set_bots_enabled(&self, server_id: String, enabled: bool) -> Result<(), CoreError> {
        let r = self.engine.lock().await.set_bots_enabled(&server_id, enabled).await;
        self.persist().await;
        Ok(r?)
    }

    /// Add a bot: `name` is `[a-z0-9_]`, ending in `_bot`; `channel_ids` only channels this
    /// account can read now (text channels, never the feed or voice); `permissions` include Read.
    /// Returns the one-time setup code to show its maker. Then `approve_bot` once
    /// `skwod-bot init` has run.
    pub async fn create_bot(&self, server_id: String, name: String, channel_ids: Vec<String>, permissions: u32) -> Result<BotSetup, CoreError> {
        let r = self.engine.lock().await.create_bot(&server_id, &name, channel_ids, permissions).await;
        self.persist().await;
        Ok(r?.into())
    }

    /// A new setup code for a bot that has not run `skwod-bot init` yet (made on this device).
    pub async fn reissue_bot_code(&self, bot_id: String) -> Result<BotSetup, CoreError> {
        let r = self.engine.lock().await.reissue_bot_code(&bot_id).await;
        self.persist().await;
        Ok(r?.into())
    }

    /// Finish adding a bot made on this device: checks the bot's key against the setup code,
    /// signs its approval, and hands it the skwod's key and its channels' keys. Returns the bot
    /// key's fingerprint, or `None` while the bot has not registered yet (poll again).
    pub async fn approve_bot(&self, server_id: String, bot_id: String) -> Result<Option<String>, CoreError> {
        let r = self.engine.lock().await.approve_bot(&server_id, &bot_id).await;
        self.persist().await;
        Ok(r?)
    }

    /// Change a bot's channels or permissions (its maker only).
    pub async fn update_bot(&self, server_id: String, bot_id: String, channel_ids: Vec<String>, permissions: u32) -> Result<(), CoreError> {
        let r = self.engine.lock().await.update_bot(&server_id, &bot_id, channel_ids, permissions).await;
        self.persist().await;
        Ok(r?)
    }

    /// Remove a bot (its maker or the skwod's owner). Keys it held rotate at the next send.
    pub async fn remove_bot(&self, server_id: String, bot_id: String) -> Result<(), CoreError> {
        let r = self.engine.lock().await.remove_bot(&server_id, &bot_id).await;
        self.persist().await;
        Ok(r?)
    }

    /// The skwod's bots, each approval checked here.
    pub async fn list_bots(&self, server_id: String) -> Result<Vec<BotInfo>, CoreError> {
        let r = self.engine.lock().await.sync_bots(&server_id, true).await;
        self.persist().await;
        Ok(r?.into_iter().map(BotInfo::from).collect())
    }

    /// Ids of the skwod's bots whose approval this device verified: show the BOT label on
    /// their messages and in the member list (never decided from a name or a message's text).
    pub async fn verified_bot_ids(&self, server_id: String) -> Vec<String> {
        self.engine.lock().await.verified_bots(&server_id)
    }
}

/// What `skwod-bot init` gets for its setup code.
pub struct BotSession {
    pub user_id: String,
    pub token: String,
    pub server_id: String,
    pub creator_id: String,
    pub username: String,
}

/// `skwod-bot init`: trade a setup code for the bot's session (the code itself never leaves
/// this machine: only its hash is sent).
pub async fn bot_register(base_url: &str, code: &str) -> Result<BotSession, CoreError> {
    let api = ApiClient::new(base_url.to_string());
    let v = api
        .post("/api/bots/register", serde_json::json!({ "setup_id": skwod_crypto::bot::bot_setup_id(code) }))
        .await
        .map_err(CoreError::from)?;
    let s = |k: &str| v[k].as_str().map(str::to_string).ok_or(CoreError::Invalid { detail: "bot setup response".into() });
    Ok(BotSession { user_id: s("user_id")?, token: s("token")?, server_id: s("server_id")?, creator_id: s("creator_id")?, username: s("username")? })
}

/// For `skwod-bot` only (not exported to the apps).
impl SkwodClient {
    /// After the bot's device registered: prove its key under the setup code.
    pub async fn bot_send_key_proof(&self, server_id: &str, bot_id: &str, code: &str) -> Result<(), CoreError> {
        let r = self.engine.lock().await.bot_send_key_proof(server_id, bot_id, code).await;
        self.persist().await;
        Ok(r?)
    }

    /// Is the creator's approval there? Checks it and the creator's code MAC, then pins the
    /// creator's device. `false`: not yet.
    pub async fn bot_accept_creator(&self, code: &str) -> Result<bool, CoreError> {
        let r = self.engine.lock().await.bot_accept_creator(code).await;
        self.persist().await;
        Ok(r?)
    }

    /// The bot's channels and permissions under its newest verified approval.
    pub async fn bot_scope(&self) -> Result<(Vec<String>, u32), CoreError> {
        let r = self.engine.lock().await.bot_scope().await;
        self.persist().await;
        Ok(r?)
    }

    /// Rotate every channel key the bot sends with; the next `sync_channel_membership` of each
    /// channel hands the new one to all its readers' devices.
    pub async fn bot_fresh_keys(&self) {
        self.engine.lock().await.bot_fresh_keys();
    }

    /// What went wrong with channel keys and "send it again" requests since the last call, for the
    /// bot's log: reasons, counts and short device hashes; no content, no key, no id.
    pub async fn take_key_trouble(&self) -> Vec<skwod_sync::KeyTrouble> {
        self.engine.lock().await.take_key_trouble()
    }

    /// The bot's session ran out: a fresh token by proving this device's key (no new code or
    /// approval). The caller stores it and switches to it (`go_online`).
    pub async fn bot_relogin(&self, base_url: &str) -> Result<String, CoreError> {
        Ok(self.engine.lock().await.bot_login(base_url).await?)
    }

    /// The fingerprint of THIS device's key (computed here, never the host's word).
    pub async fn bot_own_fingerprint(&self) -> String {
        skwod_crypto::bot::bot_fingerprint(&self.engine.lock().await.identity_key())
    }

    /// The ciphertext of an attachment in one of the bot's channels, exactly `expected` bytes
    /// (`GET /api/blobs/:id`; the host serves it only to readers of the message it is linked
    /// to). `skwod-bot` verifies and decrypts it; the bot's program never sees the key.
    pub async fn bot_fetch_blob(&self, blob_id: &str, expected: u64) -> Result<Vec<u8>, CoreError> {
        Ok(self.api().blob_get(blob_id, expected).await?)
    }

    /// The bot's pins (server, bot id, creator), once set up.
    pub async fn bot_self(&self) -> Option<skwod_sync::engine::BotSelf> {
        self.engine.lock().await.bot_self().cloned()
    }
}
