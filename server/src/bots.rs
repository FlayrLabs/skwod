//! 0.57: bots (docs/BOTS.md).
//!
//! A bot is an account (`users.kind = 'bot'`) that belongs to exactly one skwod. A member makes it
//! from their app; it runs on its maker's machine (`skwod-bot`) with its own libsignal device, so
//! everything it reads and writes stays end-to-end encrypted. Three switches, in order:
//!
//! 1. **The host**: `SKWOD_BOTS=1|0` forces it; otherwise the instance owner's switch
//!    (`PUT /api/instance/bots`, stored in `instance_secrets`). Off: no bot can be made, every bot
//!    session is refused (REST and socket), nothing is deleted.
//! 2. **The skwod owner**: an owner statement of kind `bots`, body `{"enabled":true|false}`,
//!    signed by one of the owner's devices and sent with the device-signed op `bots-enabled`.
//!    The host checks it here; every member's app checks it again against the owner it pinned.
//! 3. **Any member** then creates bots.
//!
//! What a bot may do is decided in ONE place every route already goes through
//! (`structure::effective_permissions` → [`bot_permissions_on`]): its signed approval's permissions,
//! only in the approval's channels, ∩ its creator's permissions there right now ∩ the bot
//! maximum (Read, Send, Attach Files, Add Reactions). A creator who loses a channel takes the bot
//! out of it at once; a creator who leaves or is removed takes their bots with them.
//!
//! Which routes a bot session may call at all is a deny-by-default list ([`bot_allows`]), checked
//! in the `AuthUser` extractor and at the socket upgrade, so a route added later is closed to
//! bots unless it is named here on purpose. Bots never get presence or typing (`ws.rs`), direct
//! messages, lookup, invites, voice, push or the feed.

// Row-shaped tuples from sqlx look "complex" to clippy but are the idiomatic untyped-query form.
#![allow(clippy::type_complexity)]

use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use skwod_crypto::bot::{self as cbot, BotApproval};
use skwod_crypto::link;

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::perms;
use crate::state::{new_id, now_ms, AppState};

/// Device-signed op name of a skwod owner's bots statement.
pub(crate) const BOTS_ENABLED_OP: &str = "bots-enabled";
/// Device-signed op name of the host's switch.
pub(crate) const HOST_BOTS_OP: &str = "host-bots";
/// The session capability an app sends when it understands bot accounts.
pub(crate) const CAP_BOTS: &str = "bots";
/// The most a bot may ever hold (server permission bits).
pub(crate) const BOT_MAX: i64 = cbot::BOT_MAX_PERMISSIONS as i64;
/// How long a setup code stays usable.
pub(crate) const SETUP_TTL_MS: i64 = 10 * 60 * 1000;
/// Bots one member may have in one skwod, and bots per skwod.
pub(crate) const MAX_BOTS_PER_CREATOR: i64 = 5;
pub(crate) const MAX_BOTS_PER_SERVER: i64 = 50;
/// Every bot username ends with this, so a bot can never take a person's name.
pub(crate) const BOT_SUFFIX: &str = "_bot";
/// How far ahead of the host's clock a signed record may be dated.
const SKEW_MS: i64 = 10 * 60 * 1000;
/// Host-side rate limits on a bot, on top of `skwod-bot`'s own: writes of any kind, messages
/// overall, and messages per channel (5 in 5 seconds).
pub(crate) const BOT_WRITES_PER_MINUTE: u32 = 120;
pub(crate) const BOT_SENDS_PER_MINUTE: u32 = 60;
pub(crate) const BOT_SENDS_PER_CHANNEL: u32 = 5;
pub(crate) const BOT_CHANNEL_WINDOW_MS: i64 = 5_000;
const INSTANCE_KEY: &str = "bots_enabled";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/instance/bots", get(get_host_switch).put(put_host_switch))
        .route("/servers/:server_id/bots", get(list_bots).post(create_bot))
        .route("/servers/:server_id/bots/statement", post(put_statement))
        .route("/bots/register", post(register))
        .route("/bots/login/challenge", post(login_challenge))
        .route("/bots/login", post(login))
        .route("/bots/me", get(me))
        .route("/bots/me/key", put(put_key_mac))
        .route("/bots/:bot_id", axum::routing::delete(delete_bot))
        .route("/bots/:bot_id/setup", post(reissue_setup))
        .route("/bots/:bot_id/approval", put(put_approval))
}

// ---- the host's switch ----

/// `SKWOD_BOTS` when set to a clear value: the host's word, overriding the stored switch.
fn env_switch() -> Option<bool> {
    match std::env::var("SKWOD_BOTS").ok()?.trim() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

/// Are bots on for this whole server (instance)?
pub(crate) async fn host_enabled(state: &AppState) -> Result<bool, ApiError> {
    let mut db = state.db.acquire().await?;
    host_enabled_on(&mut db).await
}

/// [`host_enabled`] on one connection: inside a transaction, what it sees.
pub(crate) async fn host_enabled_on(db: &mut sqlx::AnyConnection) -> Result<bool, ApiError> {
    if let Some(forced) = env_switch() {
        return Ok(forced);
    }
    let v: Option<Vec<u8>> = sqlx::query_scalar("SELECT value FROM instance_secrets WHERE name = $1").bind(INSTANCE_KEY).fetch_optional(&mut *db).await?;
    Ok(v.as_deref() == Some(b"1"))
}

async fn get_host_switch(State(state): State<AppState>, _auth: AuthUser) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!({ "enabled": host_enabled(&state).await?, "forced": env_switch().is_some() })))
}

#[derive(Deserialize)]
pub struct HostSwitch {
    pub enabled: bool,
}

/// `PUT /api/instance/bots {enabled}`: the instance owner's switch, from one of their devices
/// (op `host-bots`, payload `on`/`off`). Refused while `SKWOD_BOTS` decides.
async fn put_host_switch(State(state): State<AppState>, auth: AuthUser, headers: HeaderMap, Json(req): Json<HostSwitch>) -> Result<Json<Value>, ApiError> {
    crate::structure::require_instance_owner(&state, &auth.user_id).await?;
    if env_switch().is_some() {
        return Err(ApiError::Conflict("the host set SKWOD_BOTS; change it there"));
    }
    let payload: &[u8] = if req.enabled { b"on" } else { b"off" };
    crate::keydir::device_authority(&state, &auth, &headers, HOST_BOTS_OP, "instance", payload).await?;
    let value: &[u8] = if req.enabled { b"1" } else { b"0" };
    sqlx::query("INSERT INTO instance_secrets (name, value, created_at) VALUES ($1, $2, $3) ON CONFLICT (name) DO UPDATE SET value = excluded.value")
        .bind(INSTANCE_KEY)
        .bind(value)
        .bind(now_ms())
        .execute(&state.db)
        .await?;
    if !req.enabled {
        // Every bot's sockets drop now; every later request is refused by the gate.
        let bots: Vec<(String, String)> = sqlx::query_as("SELECT user_id, server_id FROM bots").fetch_all(&state.db).await?;
        for (bot, server) in bots {
            state.rt.publish(&crate::rt::user_topic(&bot), "revoke", json!({ "server_id": server }));
        }
    }
    Ok(Json(json!({ "enabled": req.enabled })))
}

// ---- who is a bot ----

/// What the host knows about a bot account.
pub(crate) struct BotRow {
    pub server_id: String,
    pub creator_id: String,
}

/// `Ok(None)` for a person. `Err(Forbidden)` for a bot account with no bot row (its skwod or
/// creator is gone): such an account is refused everything.
pub(crate) async fn bot_of(state: &AppState, user_id: &str) -> Result<Option<BotRow>, ApiError> {
    let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT u.kind, b.server_id, b.creator_id FROM users u LEFT JOIN bots b ON b.user_id = u.id WHERE u.id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    match row {
        None => Ok(None),
        Some((kind, _, _)) if kind != "bot" => Ok(None),
        Some((_, Some(server_id), Some(creator_id))) => Ok(Some(BotRow { server_id, creator_id })),
        Some(_) => Err(ApiError::Forbidden),
    }
}

/// Is `user_id` a bot account (with or without its row)?
pub(crate) async fn is_bot(state: &AppState, user_id: &str) -> Result<bool, ApiError> {
    let mut db = state.db.acquire().await?;
    is_bot_on(&mut db, user_id).await
}

/// [`is_bot`] on one connection: inside a transaction, what it sees.
pub(crate) async fn is_bot_on(db: &mut sqlx::AnyConnection, user_id: &str) -> Result<bool, ApiError> {
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM users WHERE id = $1").bind(user_id).fetch_optional(&mut *db).await?;
    Ok(kind.as_deref() == Some("bot"))
}

/// The skwod owner's current `bots` statement for `server_id`, checked here against the owner's
/// device that signed it. `false` when there is none, it says off, or it no longer verifies (the
/// signing device was removed).
pub(crate) async fn skwod_enabled(state: &AppState, server_id: &str) -> Result<bool, ApiError> {
    let mut db = state.db.acquire().await?;
    skwod_enabled_on(&mut db, server_id).await
}

/// [`skwod_enabled`] on one connection: inside a transaction, what it sees.
pub(crate) async fn skwod_enabled_on(db: &mut sqlx::AnyConnection, server_id: &str) -> Result<bool, ApiError> {
    let row: Option<(i64, String, i64, String, Vec<u8>, String)> = sqlx::query_as(
        "SELECT st.seq, st.body, st.at, st.device_id, st.signature, s.owner_id FROM owner_statements st JOIN servers s ON s.id = st.server_id
          WHERE st.server_id = $1 AND st.kind = $2 AND st.object = ''",
    )
    .bind(server_id)
    .bind(cbot::STATEMENT_BOTS)
    .fetch_optional(&mut *db)
    .await?;
    let Some((seq, body, at, device_id, signature, owner)) = row else { return Ok(false) };
    if cbot::parse_bots_body(&body) != Some(true) {
        return Ok(false);
    }
    let st = link::OwnerStatement { v: link::OWNER_STATEMENT_V1, kind: cbot::STATEMENT_BOTS.into(), server_id: server_id.into(), object: String::new(), body, seq: seq as u64, at, device_id };
    let identity: Option<Vec<u8>> = sqlx::query_scalar("SELECT identity_key FROM user_devices WHERE user_id = $1 AND device_id = $2")
        .bind(&owner)
        .bind(&st.device_id)
        .fetch_optional(&mut *db)
        .await?;
    Ok(identity.is_some_and(|ik| st.verify(&ik, &signature)))
}

// ---- the gate every bot request passes ----

/// The routes a bot session may call. `path` is the full request path. Deny by default: anything
/// not named here is refused to bots, including routes added later.
pub(crate) fn bot_allows(method: &Method, path: &str) -> bool {
    let path = path.trim_end_matches('/');
    let seg: Vec<&str> = path.split('/').collect();
    let (get, post, put, patch, delete) = (method == Method::GET, method == Method::POST, method == Method::PUT, method == Method::PATCH, method == Method::DELETE);
    match seg.as_slice() {
        // Its own session: who am I, keep the token fresh, sign out, say what it understands.
        ["", "api", "auth", "me"] => get,
        ["", "api", "auth", "rotate"] | ["", "api", "auth", "logout"] => post,
        ["", "api", "auth", "capabilities"] => put,
        // Its one device and the key directory it needs to talk to members. Not linking,
        // pairing, recovery, backups, deleting or renaming devices.
        ["", "api", "e2ee", "devices"] => get,
        ["", "api", "e2ee", "devices", "register"] => post,
        ["", "api", "e2ee", "devices", "pq-identity"] => post,
        ["", "api", "e2ee", "pq-identity"] => get,
        ["", "api", "e2ee", "devices", _, "bind"] => post,
        ["", "api", "e2ee", "devices", _, "delivery-key"] => put,
        ["", "api", "e2ee", "users", _, "devices"] => get,
        ["", "api", "e2ee", "member-devices"] => get,
        ["", "api", "e2ee", "prekey-bundle"] => post,
        ["", "api", "e2ee", "prekeys", "replenish"] => post,
        ["", "api", "e2ee", "prekeys", "count"] => get,
        ["", "api", "e2ee", "spk", "rotate"] => post,
        ["", "api", "e2ee", "trust-root"] => get,
        ["", "api", "e2ee", "certificates"] => post,
        ["", "api", "e2ee", "sealed", "send"] => post,
        ["", "api", "e2ee", "sealed", "inbox"] => get,
        ["", "api", "e2ee", "sealed", "ack"] => post,
        // Its skwod, read-only: the listing, channels, roles, members, approvals, owner
        // statements, bots. (A bot is a member of exactly one skwod; the routes' own membership
        // checks keep it there.)
        ["", "api", "servers"] => get,
        ["", "api", "servers", _, "channels" | "roles" | "members" | "member-approvals" | "owner-attestation" | "statements" | "bots"] => get,
        // Messages in its channels (the routes check its permissions there).
        ["", "api", "channels", _, "messages"] => get || post,
        ["", "api", "channels", _, "pins"] => get,
        ["", "api", "messages", _] => patch || delete,
        ["", "api", "messages", _, "reactions"] => get || post,
        ["", "api", "messages", _, "reactions", _] => delete,
        ["", "api", "messages", _, "attachments"] => get || post,
        ["", "api", "blobs"] => post,
        ["", "api", "blobs", _] => patch || get || delete,
        ["", "api", "blobs", _, "offset"] => get,
        // The instance's public identity and limits, and its own bot record.
        ["", "api", "instance", "identity" | "limits" | "p2p" | "bots"] => get,
        ["", "api", "bots", "me"] => get,
        ["", "api", "bots", "me", "key"] => put,
        ["", "api", "ws"] => get,
        _ => false,
    }
}

/// Called for every authenticated request (and the socket upgrade). Nothing for a person. For a
/// bot: refused while the host or its skwod's owner has bots off, outside [`bot_allows`], and
/// over the host's rate limits.
pub(crate) async fn session_gate(state: &AppState, user_id: &str, method: &Method, path: &str) -> Result<(), ApiError> {
    let Some(bot) = bot_of(state, user_id).await? else { return Ok(()) };
    if !bot_allows(method, path) {
        return Err(ApiError::Forbidden);
    }
    if !host_enabled(state).await? || !skwod_enabled(state, &bot.server_id).await? {
        return Err(ApiError::Forbidden);
    }
    if method != Method::GET {
        state.limiter.check(&format!("bot_write:{user_id}"), BOT_WRITES_PER_MINUTE, crate::limiter::MINUTE)?;
        let p = path.trim_end_matches('/');
        if method == Method::POST {
            if let Some(raw) = p.strip_prefix("/api/channels/").and_then(|r| r.strip_suffix("/messages")) {
                // The id as the route will see it (percent-decoded), so another spelling of the
                // same channel is the same limit.
                let channel = percent_decode(raw);
                state.limiter.check(&format!("bot_send:{user_id}"), BOT_SENDS_PER_MINUTE, crate::limiter::MINUTE)?;
                state.limiter.check(&format!("bot_send:{user_id}:{channel}"), BOT_SENDS_PER_CHANNEL, BOT_CHANNEL_WINDOW_MS)?;
            }
        }
    }
    // Last seen, at most once a minute. Read first: on SQLite an UPDATE waits its turn behind all
    // other writes even when it changes nothing. A note for the bot's manager and nothing else:
    // one that cannot be written does not refuse the bot, a later request writes it (after the
    // same pause as for a session: `may_note_use`).
    let now = now_ms();
    let seen: Option<Option<i64>> = sqlx::query_scalar("SELECT last_seen_at FROM bots WHERE user_id = $1").bind(user_id).fetch_optional(&state.db).await?;
    if seen.flatten().is_none_or(|at| at < now - 60_000) && crate::auth::may_note_use(state, now) {
        let noted = sqlx::query("UPDATE bots SET last_seen_at = $1 WHERE user_id = $2 AND (last_seen_at IS NULL OR last_seen_at < $3)")
            .bind(now)
            .bind(user_id)
            .bind(now - 60_000)
            .execute(&state.db)
            .await;
        match noted {
            Ok(_) => crate::auth::use_noted(state),
            Err(e) => {
                state.touch_failed_at.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(error = %e, "a bot's last-seen time could not be written; a later request does it");
            }
        }
    }
    Ok(())
}

/// Percent-decode a path segment (invalid escapes are kept as they are).
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---- permissions ----

/// The newest approval's channels and permissions for `bot_id`, if any.
async fn approval_scope(state: &AppState, bot_id: &str) -> Result<Option<(Vec<String>, i64)>, ApiError> {
    let mut db = state.db.acquire().await?;
    approval_scope_on(&mut db, bot_id).await
}

/// [`approval_scope`] on one connection: inside a transaction, what it sees.
async fn approval_scope_on(db: &mut sqlx::AnyConnection, bot_id: &str) -> Result<Option<(Vec<String>, i64)>, ApiError> {
    let row: Option<(String, i64)> = sqlx::query_as("SELECT channel_ids, permissions FROM bot_approvals WHERE bot_id = $1").bind(bot_id).fetch_optional(&mut *db).await?;
    Ok(row.map(|(ids, p)| (serde_json::from_str::<Vec<String>>(&ids).unwrap_or_default(), p)))
}

/// May a bot be in `channel_id` at all: a text channel (not voice) and not the feed.
async fn bot_channel_kind_ok(state: &AppState, channel_id: &str) -> Result<bool, ApiError> {
    let mut db = state.db.acquire().await?;
    bot_channel_kind_ok_on(&mut db, channel_id).await
}

/// [`bot_channel_kind_ok`] on one connection: inside a transaction, what it sees.
async fn bot_channel_kind_ok_on(db: &mut sqlx::AnyConnection, channel_id: &str) -> Result<bool, ApiError> {
    let row: Option<(String, Option<String>)> = sqlx::query_as("SELECT type, purpose FROM channels WHERE id = $1").bind(channel_id).fetch_optional(&mut *db).await?;
    Ok(matches!(row, Some((t, None)) if t != "voice"))
}

/// A bot's effective permissions in `server_id` (in `channel_id`, or server-wide): the approval's
/// permissions, only in its channels, ∩ the creator's permissions there now ∩ [`BOT_MAX`].
/// `Forbidden` if the creator is no longer a member (or is somehow a bot).
pub(crate) async fn bot_permissions_on(db: &mut sqlx::AnyConnection, server_id: &str, bot_id: &str, creator_id: &str, channel_id: Option<&str>) -> Result<i64, ApiError> {
    if is_bot_on(&mut *db, creator_id).await? {
        return Err(ApiError::Forbidden);
    }
    let creator = Box::pin(crate::structure::effective_permissions_on(&mut *db, server_id, creator_id, channel_id)).await?;
    // Either switch off: nothing, on EVERY path (sockets re-subscribing, blob downloads, the
    // key directory's reader lists, so members rotate away too).
    if !host_enabled_on(&mut *db).await? || !skwod_enabled_on(&mut *db, server_id).await? {
        return Ok(0);
    }
    let Some((channels, granted)) = approval_scope_on(&mut *db, bot_id).await? else { return Ok(0) };
    let mask = granted & creator & BOT_MAX;
    match channel_id {
        None => Ok(mask),
        Some(ch) if channels.iter().any(|c| c == ch) && bot_channel_kind_ok_on(&mut *db, ch).await? => Ok(mask),
        Some(_) => Ok(0),
    }
}

// ---- membership lists for older apps ----

/// Does this session's app understand bot accounts? (`PUT /api/auth/capabilities`.)
pub(crate) async fn session_knows_bots(state: &AppState, auth: &AuthUser) -> Result<bool, ApiError> {
    let caps: Option<Option<String>> = sqlx::query_scalar("SELECT capabilities FROM sessions WHERE token_hash = $1").bind(&auth.session_hash).fetch_optional(&state.db).await?;
    Ok(caps.flatten().is_some_and(|c| c.split(',').any(|x| x.trim() == CAP_BOTS)))
}

/// Bot account ids in `server_id`.
pub(crate) async fn bot_ids(state: &AppState, server_id: &str) -> Result<std::collections::HashSet<String>, ApiError> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT m.user_id FROM server_members m JOIN users u ON u.id = m.user_id WHERE m.server_id = $1 AND u.kind = 'bot'",
    )
    .bind(server_id)
    .fetch_all(&state.db)
    .await?;
    Ok(ids.into_iter().collect())
}

// ---- removal ----

/// Delete bot accounts (everything they had goes with the account), and tell their skwod's
/// members to rotate keys away from them and their own sockets to drop the skwod.
pub(crate) async fn remove_bots(state: &AppState, bots: &[(String, String)]) -> Result<(), ApiError> {
    for (bot, server) in bots {
        sqlx::query("DELETE FROM users WHERE id = $1 AND kind = 'bot'").bind(bot).execute(&state.db).await?;
        state.rt.publish(&crate::rt::server_topic(server), "member_removed", json!({ "user_id": bot }));
        state.rt.publish(&crate::rt::server_topic(server), "bots_changed", json!({ "server_id": server }));
        state.rt.publish(&crate::rt::user_topic(bot), "revoke", json!({ "server_id": server }));
    }
    Ok(())
}

/// Bot accounts whose bot row is gone (a creator or skwod deleted while a bot was being made):
/// delete them, and tell their skwods' members. They were refused everything meanwhile.
pub(crate) async fn sweep_orphans(state: &AppState) -> Result<(), ApiError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT u.id, m.server_id FROM users u JOIN server_members m ON m.user_id = u.id
          WHERE u.kind = 'bot' AND NOT EXISTS (SELECT 1 FROM bots b WHERE b.user_id = u.id)",
    )
    .fetch_all(&state.db)
    .await?;
    remove_bots(state, &rows).await?;
    sqlx::query("DELETE FROM users WHERE kind = 'bot' AND NOT EXISTS (SELECT 1 FROM bots b WHERE b.user_id = users.id)").execute(&state.db).await?;
    Ok(())
}

/// A member leaving, kicked or banned takes the bots they made in that skwod with them.
pub(crate) async fn remove_bots_of_creator(state: &AppState, server_id: &str, creator_id: &str) -> Result<(), ApiError> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT user_id FROM bots WHERE server_id = $1 AND creator_id = $2").bind(server_id).bind(creator_id).fetch_all(&state.db).await?;
    remove_bots(state, &ids.into_iter().map(|b| (b, server_id.to_string())).collect::<Vec<_>>()).await
}

/// An account deleted takes every bot it made; a skwod deleted takes its bots.
pub(crate) async fn remove_bots_where(state: &AppState, column: &str, value: &str) -> Result<(), ApiError> {
    let sql = match column {
        "creator_id" => "SELECT user_id, server_id FROM bots WHERE creator_id = $1",
        "server_id" => "SELECT user_id, server_id FROM bots WHERE server_id = $1",
        _ => return Err(ApiError::Internal),
    };
    let rows: Vec<(String, String)> = sqlx::query_as(sql).bind(value).fetch_all(&state.db).await?;
    remove_bots(state, &rows).await
}

// ---- listing ----

fn approval_json(row: (String, Vec<u8>, String, i64, i64, i64, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>)) -> Value {
    let (device_id, ik, channels, permissions, seq, at, signature, creator_mac, pq_signature) = row;
    let mut out = json!({
        "v": cbot::BOT_APPROVAL_V1,
        "device_id": device_id,
        "bot_identity_key": B64.encode(ik),
        "channel_ids": serde_json::from_str::<Value>(&channels).unwrap_or(json!([])),
        "permissions": permissions,
        "seq": seq,
        "at": at,
        "signature": B64.encode(signature),
        "creator_mac": creator_mac.map(|m| B64.encode(m)),
    });
    crate::pq_identity::put_b64(&mut out, "pq_signature", pq_signature.as_deref());
    out
}

async fn bot_json(state: &AppState, bot_id: &str, viewer: &str, owner: &str) -> Result<Option<Value>, ApiError> {
    let row: Option<(String, String, String, Option<i64>, Option<Vec<u8>>, Option<i64>, i64, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT b.server_id, b.creator_id, p.username, b.setup_expires_at, b.key_mac, b.registered_at, b.created_at, b.last_seen_at, b.setup_id
           FROM bots b JOIN profiles p ON p.id = b.user_id WHERE b.user_id = $1",
    )
    .bind(bot_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((server_id, creator_id, username, setup_expires_at, key_mac, registered_at, created_at, last_seen_at, setup_id)) = row else { return Ok(None) };
    let device: Option<(String, Vec<u8>)> = sqlx::query_as("SELECT device_id, identity_key FROM user_devices WHERE user_id = $1 ORDER BY created_at LIMIT 1")
        .bind(bot_id)
        .fetch_optional(&state.db)
        .await?;
    let approval: Option<(String, Vec<u8>, String, i64, i64, i64, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT approver_device_id, bot_identity_key, channel_ids, permissions, seq, at, signature, creator_mac, pq_signature FROM bot_approvals WHERE bot_id = $1",
    )
    .bind(bot_id)
    .fetch_optional(&state.db)
    .await?;
    let manager = viewer == creator_id || viewer == owner || viewer == bot_id;
    Ok(Some(json!({
        "bot_id": bot_id,
        "server_id": server_id,
        "username": username,
        "creator_id": creator_id,
        "created_at": created_at,
        "setup_pending": setup_id.is_some() && setup_expires_at.is_some_and(|t| t > now_ms()),
        "setup_expires_at": setup_expires_at,
        "registered": registered_at.is_some(),
        "device_id": device.as_ref().map(|d| d.0.clone()),
        "identity_key": device.as_ref().map(|d| B64.encode(&d.1)),
        "key_mac": key_mac.map(|m| B64.encode(m)),
        "approval": approval.map(approval_json),
        // When it last connected: for its creator and the skwod's owner only.
        "last_seen_at": if manager { json!(last_seen_at) } else { Value::Null },
    })))
}

/// `GET /api/servers/:id/bots`: the skwod's bots, for its members. Clients check every approval
/// against the creator's devices; nothing here is taken on the host's word.
async fn list_bots(State(state): State<AppState>, auth: AuthUser, Path(server_id): Path<String>) -> Result<Json<Value>, ApiError> {
    crate::structure::effective_permissions(&state, &server_id, &auth.user_id, None).await?;
    let owner: String = sqlx::query_scalar("SELECT owner_id FROM servers WHERE id = $1").bind(&server_id).fetch_one(&state.db).await?;
    let ids: Vec<String> = sqlx::query_scalar("SELECT user_id FROM bots WHERE server_id = $1 ORDER BY created_at").bind(&server_id).fetch_all(&state.db).await?;
    let mut bots = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(b) = bot_json(&state, &id, &auth.user_id, &owner).await? {
            bots.push(b);
        }
    }
    Ok(Json(json!({
        "host_enabled": host_enabled(&state).await?,
        "skwod_enabled": skwod_enabled(&state, &server_id).await?,
        "bots": bots,
    })))
}

/// `GET /api/bots/me`: a bot's own record (its skwod, creator, approval).
async fn me(State(state): State<AppState>, auth: AuthUser) -> Result<Json<Value>, ApiError> {
    let bot = bot_of(&state, &auth.user_id).await?.ok_or(ApiError::NotFound)?;
    let owner: String = sqlx::query_scalar("SELECT owner_id FROM servers WHERE id = $1").bind(&bot.server_id).fetch_one(&state.db).await?;
    bot_json(&state, &auth.user_id, &auth.user_id, &owner).await?.map(Json).ok_or(ApiError::NotFound)
}

// ---- the skwod owner's statement ----

#[derive(Deserialize)]
pub struct PutStatement {
    pub statement: crate::channel_ops::StatementWire,
}

/// `POST /api/servers/:id/bots/statement`: the skwod owner turns bots on or off. Refused unless
/// the caller is the owner, the statement is a canonical `bots` statement for this skwod signed
/// by one of the owner's current devices, and a fresh device proof (op `bots-enabled`, payload
/// the statement's signed bytes) comes from that same device. Newest `seq` wins.
async fn put_statement(State(state): State<AppState>, auth: AuthUser, headers: HeaderMap, Path(server_id): Path<String>, Json(req): Json<PutStatement>) -> Result<Json<Value>, ApiError> {
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM servers WHERE id = $1").bind(&server_id).fetch_optional(&state.db).await?;
    if owner.ok_or(ApiError::NotFound)? != auth.user_id {
        return Err(ApiError::Forbidden);
    }
    let (st, signature, pq_signature) = checked_owner_statement(&state, &auth, &headers, &server_id, &req.statement, cbot::STATEMENT_BOTS, "", BOTS_ENABLED_OP).await?;
    let Some(enabled) = cbot::parse_bots_body(&st.body) else { return Err(ApiError::BadRequest("malformed owner statement")) };
    if !store_statement(&state, &st, &signature, pq_signature.as_deref()).await? {
        return Err(ApiError::Conflict("a newer bots statement is already stored"));
    }
    let topic = crate::rt::server_topic(&server_id);
    state.rt.publish(&topic, "bots_changed", json!({ "server_id": server_id }));
    if !enabled {
        // Members' apps rotate keys away from the bots at their next send; the bots' sockets
        // drop now and every later request is refused.
        for bot in bot_ids(&state, &server_id).await? {
            state.rt.publish(&crate::rt::user_topic(&bot), "revoke", json!({ "server_id": server_id }));
        }
    }
    Ok(Json(json!({ "enabled": enabled })))
}

/// An owner statement of `kind` about `object` in `server_id`, from the skwod's owner: signed by
/// one of the owner's current devices, with a fresh device proof (`op`, over the statement's
/// signed bytes) from that same device, from the session bound to it.
#[allow(clippy::too_many_arguments)]
async fn checked_owner_statement(
    state: &AppState,
    auth: &AuthUser,
    headers: &HeaderMap,
    server_id: &str,
    wire: &crate::channel_ops::StatementWire,
    kind: &str,
    object: &str,
    op: &str,
) -> Result<(link::OwnerStatement, Vec<u8>, Option<Vec<u8>>), ApiError> {
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM servers WHERE id = $1").bind(server_id).fetch_optional(&state.db).await?;
    if owner.ok_or(ApiError::NotFound)? != auth.user_id {
        return Err(ApiError::Forbidden);
    }
    let (st, signature) = wire.parse()?;
    if st.kind != kind || st.server_id != server_id || st.object != object {
        return Err(ApiError::BadRequest("the statement is not for this"));
    }
    if st.at > now_ms() + SKEW_MS {
        return Err(ApiError::BadRequest("malformed owner statement"));
    }
    let signer = crate::keydir::device_authority(state, auth, headers, op, server_id, &st.message()).await?;
    if signer != st.device_id {
        return Err(ApiError::Forbidden);
    }
    let identity: Option<Vec<u8>> = sqlx::query_scalar("SELECT identity_key FROM user_devices WHERE user_id = $1 AND device_id = $2")
        .bind(&auth.user_id)
        .bind(&st.device_id)
        .fetch_optional(&state.db)
        .await?;
    let identity = identity.filter(|ik| st.verify(ik, &signature)).ok_or(ApiError::BadRequest("bad owner statement signature"))?;
    let pq_signature = crate::pq_identity::device_cosign(state, &auth.user_id, &st.device_id, &identity, &st.message(), wire.pq_signature.as_deref()).await?;
    Ok((st, signature, pq_signature))
}

/// Keep `st` unless one with an equal or higher seq is stored. `false`: it was not newer.
async fn store_statement(state: &AppState, st: &link::OwnerStatement, signature: &[u8], pq_signature: Option<&[u8]>) -> Result<bool, ApiError> {
    let res = sqlx::query(
        "INSERT INTO owner_statements (server_id, kind, object, seq, body, at, device_id, signature, stored_at, pq_signature)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (server_id, kind, object) DO UPDATE SET
           seq = excluded.seq, body = excluded.body, at = excluded.at, device_id = excluded.device_id,
           signature = excluded.signature, stored_at = excluded.stored_at, pq_signature = excluded.pq_signature
         WHERE owner_statements.seq < excluded.seq",
    )
    .bind(&st.server_id)
    .bind(&st.kind)
    .bind(&st.object)
    .bind(st.seq as i64)
    .bind(&st.body)
    .bind(st.at)
    .bind(&st.device_id)
    .bind(signature)
    .bind(now_ms())
    .bind(pq_signature)
    .execute(&state.db)
    .await?;
    Ok(res.rows_affected() > 0)
}

// ---- creating ----

#[derive(Deserialize)]
pub struct CreateBot {
    /// The bot's name: `[a-z0-9_]`, ends in `_bot`, 3–32 characters.
    pub username: String,
    /// `bot_setup_id(code)`: the code itself stays in the creator's app.
    pub setup_id: String,
}

fn valid_setup_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// `POST /api/servers/:id/bots {username, setup_id}`: any member (not a bot) of a skwod whose
/// owner turned bots on, on a host with bots on. The bot account has no password and no
/// channels until its creator's device signs an approval.
async fn create_bot(State(state): State<AppState>, auth: AuthUser, Path(server_id): Path<String>, Json(req): Json<CreateBot>) -> Result<Json<Value>, ApiError> {
    state.limiter.check(&format!("bot_create:{}", auth.user_id), 10, crate::limiter::HOUR)?;
    crate::structure::effective_permissions(&state, &server_id, &auth.user_id, None).await?;
    if bot_of(&state, &auth.user_id).await?.is_some() {
        return Err(ApiError::Forbidden);
    }
    if !host_enabled(&state).await? {
        return Err(ApiError::NotFound);
    }
    if !skwod_enabled(&state, &server_id).await? {
        return Err(ApiError::Conflict("the skwod's owner has not turned bots on"));
    }
    let username = req.username.to_lowercase();
    if !crate::auth::is_valid_username(&username) || !username.ends_with(BOT_SUFFIX) || username.len() <= BOT_SUFFIX.len() {
        return Err(ApiError::BadRequest("a bot's name is 3-32 of a-z, 0-9 and _, ending in _bot"));
    }
    if !valid_setup_id(&req.setup_id) {
        return Err(ApiError::BadRequest("malformed setup id"));
    }
    let bot_id = new_id();
    let now = now_ms();
    let expires = now + SETUP_TTL_MS;
    // Limits, the name and the creator's membership are read under the write transaction, so
    // two requests at once cannot both pass, and a creator leaving meanwhile leaves no bot.
    let mut tx = crate::state::begin_write(&state.db).await?;
    let member: i64 = sqlx::query_scalar("SELECT count(*) FROM server_members WHERE server_id = $1 AND user_id = $2").bind(&server_id).bind(&auth.user_id).fetch_one(&mut *tx).await?;
    if member == 0 {
        return Err(ApiError::Forbidden);
    }
    let mine: i64 = sqlx::query_scalar("SELECT count(*) FROM bots WHERE server_id = $1 AND creator_id = $2").bind(&server_id).bind(&auth.user_id).fetch_one(&mut *tx).await?;
    let all: i64 = sqlx::query_scalar("SELECT count(*) FROM bots WHERE server_id = $1").bind(&server_id).fetch_one(&mut *tx).await?;
    if mine >= MAX_BOTS_PER_CREATOR || all >= MAX_BOTS_PER_SERVER {
        return Err(ApiError::Conflict("too many bots"));
    }
    let taken: i64 = sqlx::query_scalar("SELECT count(*) FROM profiles WHERE username = $1").bind(&username).fetch_one(&mut *tx).await?;
    if taken > 0 {
        return Err(ApiError::Conflict("that name is taken"));
    }
    // No password: "!" is never a valid PHC string, so no password ever verifies.
    sqlx::query("INSERT INTO users (id, password_hash, created_at, updated_at, kind) VALUES ($1, '!', $2, $2, 'bot')").bind(&bot_id).bind(now).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO profiles (id, username) VALUES ($1, $2)").bind(&bot_id).bind(&username).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO server_members (id, server_id, user_id, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)")
        .bind(new_id())
        .bind(&server_id)
        .bind(&bot_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO bots (user_id, server_id, creator_id, setup_id, setup_expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(&bot_id)
        .bind(&server_id)
        .bind(&auth.user_id)
        .bind(&req.setup_id)
        .bind(expires)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    state.rt.publish(&crate::rt::server_topic(&server_id), "bots_changed", json!({ "server_id": server_id }));
    Ok(Json(json!({ "bot_id": bot_id, "username": username, "setup_expires_at": expires })))
}

#[derive(Deserialize)]
pub struct Reissue {
    pub setup_id: String,
}

/// `POST /api/bots/:id/setup {setup_id}`: a fresh setup code for a bot that has not registered
/// yet (the creator lost the code, or it expired). A registered bot is re-paired by removing it
/// and making a new one.
async fn reissue_setup(State(state): State<AppState>, auth: AuthUser, Path(bot_id): Path<String>, Json(req): Json<Reissue>) -> Result<Json<Value>, ApiError> {
    let bot = bot_of(&state, &bot_id).await?.ok_or(ApiError::NotFound)?;
    if bot.creator_id != auth.user_id {
        return Err(ApiError::Forbidden);
    }
    if !valid_setup_id(&req.setup_id) {
        return Err(ApiError::BadRequest("malformed setup id"));
    }
    let expires = now_ms() + SETUP_TTL_MS;
    let res = sqlx::query("UPDATE bots SET setup_id = $1, setup_expires_at = $2 WHERE user_id = $3 AND registered_at IS NULL AND NOT EXISTS (SELECT 1 FROM user_devices WHERE user_id = $3)")
        .bind(&req.setup_id)
        .bind(expires)
        .bind(&bot_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::Conflict("this bot is already set up; remove it and add a new one"));
    }
    Ok(Json(json!({ "setup_expires_at": expires })))
}

// ---- the bot's side of setup ----

#[derive(Deserialize)]
pub struct Register {
    pub setup_id: String,
}

/// `POST /api/bots/register {setup_id}` (no session; `skwod-bot init`): trade a live, unused
/// setup for the bot's session. Single use: the setup is consumed whether or not the bot goes on
/// to register its device.
async fn register(State(state): State<AppState>, client: crate::client_key::ClientKey, Json(req): Json<Register>) -> Result<Json<Value>, ApiError> {
    client.limit_unauthenticated(&state, "bot_register", 10)?;
    if !host_enabled(&state).await? {
        return Err(ApiError::NotFound);
    }
    if !valid_setup_id(&req.setup_id) {
        return Err(ApiError::Unauthorized);
    }
    // The skwod's switch first: a refused registration must not use the code up.
    let server: Option<String> = sqlx::query_scalar("SELECT server_id FROM bots WHERE setup_id = $1").bind(&req.setup_id).fetch_optional(&state.db).await?;
    match server {
        Some(s) if skwod_enabled(&state, &s).await? => {}
        Some(_) => return Err(ApiError::Forbidden),
        None => return Err(ApiError::Unauthorized),
    }
    let now = now_ms();
    let mut tx = crate::state::begin_write(&state.db).await?;
    let row: Option<(String, String, String)> = sqlx::query_as(
        "UPDATE bots SET setup_id = NULL, setup_expires_at = NULL WHERE setup_id = $1 AND setup_expires_at > $2 AND registered_at IS NULL
         RETURNING user_id, server_id, creator_id",
    )
    .bind(&req.setup_id)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((bot_id, server_id, creator_id)) = row else { return Err(ApiError::Unauthorized) };
    // A bot already holding a device (set up before) is never set up twice.
    let devices: i64 = sqlx::query_scalar("SELECT count(*) FROM user_devices WHERE user_id = $1").bind(&bot_id).fetch_one(&mut *tx).await?;
    if devices > 0 {
        return Err(ApiError::Unauthorized);
    }
    let session = crate::auth::insert_session(&mut tx, &state, &bot_id).await?;
    sqlx::query("UPDATE sessions SET capabilities = $1 WHERE token_hash = $2").bind(CAP_BOTS).bind(crate::auth::token_hash(&session.token)).execute(&mut *tx).await?;
    tx.commit().await?;
    let username: String = sqlx::query_scalar("SELECT username FROM profiles WHERE id = $1").bind(&bot_id).fetch_one(&state.db).await?;
    Ok(Json(json!({
        "user_id": bot_id,
        "token": session.token,
        "expires_at": session.expires_at,
        "server_id": server_id,
        "creator_id": creator_id,
        "username": username,
    })))
}

// ---- signing back in ----

/// How long a login challenge lives.
const CHALLENGE_TTL_MS: i64 = 2 * 60 * 1000;
/// How far a login answer's timestamp may be from the host's clock.
const LOGIN_SKEW_MS: i64 = 5 * 60 * 1000;

#[derive(Deserialize)]
pub struct ChallengeReq {
    pub bot_id: String,
}

/// The live bot account `bot_id`: its skwod, its one device (id, key, generation), and the key its
/// approval names. `None` for anything else, a person's account above all.
async fn login_target(state: &AppState, bot_id: &str) -> Result<Option<(String, String, Vec<u8>, i64)>, ApiError> {
    if bot_id.is_empty() || bot_id.len() > 128 {
        return Ok(None);
    }
    let Ok(Some(bot)) = bot_of(state, bot_id).await else { return Ok(None) };
    let devices: Vec<(String, Vec<u8>, i64)> = sqlx::query_as("SELECT device_id, identity_key, generation FROM user_devices WHERE user_id = $1").bind(bot_id).fetch_all(&state.db).await?;
    let [(device, key, generation)] = devices.as_slice() else { return Ok(None) };
    let approved: Option<Vec<u8>> = sqlx::query_scalar("SELECT bot_identity_key FROM bot_approvals WHERE bot_id = $1").bind(bot_id).fetch_optional(&state.db).await?;
    if approved.as_deref() != Some(key.as_slice()) {
        return Ok(None);
    }
    Ok(Some((bot.server_id, device.clone(), key.clone(), *generation)))
}

/// `POST /api/bots/login/challenge {bot_id}` (no session): a one-time nonce for a live, approved
/// bot, while both switches are on.
async fn login_challenge(State(state): State<AppState>, client: crate::client_key::ClientKey, Json(req): Json<ChallengeReq>) -> Result<Json<Value>, ApiError> {
    client.limit_unauthenticated(&state, "bot_login", 10)?;
    // Per caller AND bot: someone else asking for this bot's challenges never uses up the real
    // bot's allowance.
    state.limiter.check(&format!("bot_login_challenge:{}:{}", client.key, req.bot_id), 20, crate::limiter::HOUR)?;
    if !host_enabled(&state).await? {
        return Err(ApiError::NotFound);
    }
    let Some((server_id, ..)) = login_target(&state, &req.bot_id).await? else { return Err(ApiError::Unauthorized) };
    if !skwod_enabled(&state, &server_id).await? {
        return Err(ApiError::Forbidden);
    }
    let nonce = hex::encode(skwod_crypto::random_bytes::<32>());
    let now = now_ms();
    sqlx::query("DELETE FROM bot_login_challenges WHERE expires_at < $1").bind(now).execute(&state.db).await?;
    sqlx::query("INSERT INTO bot_login_challenges (nonce, bot_id, expires_at) VALUES ($1, $2, $3)").bind(&nonce).bind(&req.bot_id).bind(now + CHALLENGE_TTL_MS).execute(&state.db).await?;
    Ok(Json(json!({ "nonce": nonce, "expires_at": now + CHALLENGE_TTL_MS })))
}

#[derive(Deserialize)]
pub struct LoginReq {
    pub bot_id: String,
    pub device_id: String,
    pub nonce: String,
    pub ts: u64,
    /// base64 device-op signature (op `bot-login`, user the bot, target the nonce, no payload)
    /// by the bot device's identity key.
    pub signature: String,
}

/// `POST /api/bots/login` (no session): a fresh session, bound to the bot's one device, for an
/// answer to a live challenge signed by that device's key, while the bot and its approval are
/// live and both switches are on. The challenge is used up whatever the outcome.
async fn login(State(state): State<AppState>, client: crate::client_key::ClientKey, Json(req): Json<LoginReq>) -> Result<Json<Value>, ApiError> {
    client.limit_unauthenticated(&state, "bot_login", 10)?;
    // Only failed answers count, per caller and bot: a valid answer from the real bot always
    // gets through, whatever anyone else sends.
    let failures = format!("bot_login_fail:{}:{}", client.key, req.bot_id);
    state.limiter.take(&failures, 20, crate::limiter::HOUR)?;
    let r = login_answer(&state, &req).await;
    if r.is_ok() {
        state.limiter.refund(&failures);
    }
    r
}

async fn login_answer(state: &AppState, req: &LoginReq) -> Result<Json<Value>, ApiError> {
    let state = state.clone();
    if !host_enabled(&state).await? {
        return Err(ApiError::NotFound);
    }
    let Some((server_id, device, key, generation)) = login_target(&state, &req.bot_id).await? else { return Err(ApiError::Unauthorized) };
    if device != req.device_id || req.nonce.len() != 64 {
        return Err(ApiError::Unauthorized);
    }
    let now = now_ms();
    let used: Option<String> = sqlx::query_scalar("UPDATE bot_login_challenges SET used = 1 WHERE nonce = $1 AND bot_id = $2 AND used = 0 AND expires_at > $3 RETURNING nonce")
        .bind(&req.nonce)
        .bind(&req.bot_id)
        .bind(now)
        .fetch_optional(&state.db)
        .await?;
    if used.is_none() {
        return Err(ApiError::Unauthorized);
    }
    let sig = B64.decode(&req.signature).map_err(|_| ApiError::Unauthorized)?;
    if (req.ts as i64 - now).abs() > LOGIN_SKEW_MS || !link::verify_device_op(&key, cbot::BOT_LOGIN_OP, &req.bot_id, &req.nonce, req.ts, b"", &sig) {
        return Err(ApiError::Unauthorized);
    }
    if !skwod_enabled(&state, &server_id).await? {
        return Err(ApiError::Forbidden);
    }
    let mut tx = crate::state::begin_write(&state.db).await?;
    let session = crate::auth::insert_session(&mut tx, &state, &req.bot_id).await?;
    sqlx::query("UPDATE sessions SET device_id = $1, device_generation = $2, capabilities = $3 WHERE token_hash = $4")
        .bind(&device)
        .bind(generation)
        .bind(CAP_BOTS)
        .bind(crate::auth::token_hash(&session.token))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "user_id": req.bot_id, "token": session.token, "expires_at": session.expires_at })))
}

#[derive(Deserialize)]
pub struct KeyMac {
    /// base64 `bot_key_mac(code, server, bot, identity key)`.
    pub key_mac: String,
}

/// `PUT /api/bots/me/key {key_mac}`: once, from the bot's session bound to its one device.
async fn put_key_mac(State(state): State<AppState>, auth: AuthUser, Json(req): Json<KeyMac>) -> Result<Json<Value>, ApiError> {
    let bot = bot_of(&state, &auth.user_id).await?.ok_or(ApiError::Forbidden)?;
    let device = auth.device_id.clone().ok_or(ApiError::BindRequired)?;
    let mac = B64.decode(&req.key_mac).ok().filter(|m| m.len() == 32).ok_or(ApiError::BadRequest("malformed key mac"))?;
    let devices: Vec<String> = sqlx::query_scalar("SELECT device_id FROM user_devices WHERE user_id = $1").bind(&auth.user_id).fetch_all(&state.db).await?;
    if devices != [device] {
        return Err(ApiError::Forbidden);
    }
    let res = sqlx::query("UPDATE bots SET key_mac = $1, registered_at = $2 WHERE user_id = $3 AND registered_at IS NULL")
        .bind(&mac)
        .bind(now_ms())
        .bind(&auth.user_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::Conflict("already registered"));
    }
    state.rt.publish(&crate::rt::server_topic(&bot.server_id), "bots_changed", json!({ "server_id": bot.server_id }));
    Ok(Json(json!({ "success": true })))
}

// ---- approvals ----

#[derive(Deserialize)]
pub struct ApprovalWire {
    pub v: u8,
    pub device_id: String,
    pub bot_identity_key: String,
    pub channel_ids: Vec<String>,
    pub permissions: u32,
    pub seq: u64,
    pub at: i64,
    pub signature: String,
    /// base64 `bot_creator_mac(code, …)` over the signing device's key; optional on later
    /// approvals (the bot pinned its creator's device at setup).
    pub creator_mac: Option<String>,
    /// Optional base64 ML-DSA co-signature of the same message (`pq_identity.rs`).
    pub pq_signature: Option<String>,
}

/// `PUT /api/bots/:id/approval`: the creator's device signs which channels (and permissions)
/// the bot may be keyed for. Refused unless the caller is the bot's creator speaking from the
/// session bound to the signing device; the approval verifies under that device's key; it names
/// this skwod, this bot, this creator and the bot's one registered device key; its `seq` is above
/// the stored one; and every channel is a text channel (never voice or the feed) of this skwod
/// the creator can read now. A narrower or empty list is always accepted; widening needs bots on.
async fn put_approval(State(state): State<AppState>, auth: AuthUser, Path(bot_id): Path<String>, Json(req): Json<ApprovalWire>) -> Result<Json<Value>, ApiError> {
    let bot = bot_of(&state, &bot_id).await?.ok_or(ApiError::NotFound)?;
    if bot.creator_id != auth.user_id {
        return Err(ApiError::Forbidden);
    }
    if auth.device_id.as_deref() != Some(req.device_id.as_str()) {
        return Err(ApiError::Forbidden);
    }
    let decode = |s: &str, max: usize| B64.decode(s).ok().filter(|b| !b.is_empty() && b.len() <= max).ok_or(ApiError::BadRequest("malformed approval"));
    let ik = decode(&req.bot_identity_key, 64)?;
    let signature = decode(&req.signature, 100)?;
    let creator_mac = req.creator_mac.as_deref().map(|m| decode(m, 32)).transpose()?;
    let a = BotApproval {
        v: req.v,
        server_id: bot.server_id.clone(),
        bot_user_id: bot_id.clone(),
        creator_user_id: auth.user_id.clone(),
        bot_identity_key: ik.clone(),
        channel_ids: req.channel_ids.clone(),
        permissions: req.permissions,
        seq: req.seq,
        at: req.at,
        device_id: req.device_id.clone(),
    };
    if !a.well_formed() || i64::try_from(a.seq).is_err() || a.at > now_ms() + SKEW_MS {
        return Err(ApiError::BadRequest("malformed approval"));
    }
    let signer_ik: Option<Vec<u8>> = sqlx::query_scalar("SELECT identity_key FROM user_devices WHERE user_id = $1 AND device_id = $2")
        .bind(&auth.user_id)
        .bind(&req.device_id)
        .fetch_optional(&state.db)
        .await?;
    let signer_ik = signer_ik.filter(|k| a.verify(k, &signature)).ok_or(ApiError::BadRequest("bad approval signature"))?;
    let pq_signature = crate::pq_identity::device_cosign(&state, &auth.user_id, &req.device_id, &signer_ik, &a.message(), req.pq_signature.as_deref()).await?;
    let bot_keys: Vec<Vec<u8>> = sqlx::query_scalar("SELECT identity_key FROM user_devices WHERE user_id = $1").bind(&bot_id).fetch_all(&state.db).await?;
    if bot_keys != [ik.clone()] {
        return Err(ApiError::Conflict("the approval is not for the bot's registered device"));
    }
    let previous = approval_scope(&state, &bot_id).await?;
    let widening = match &previous {
        None => !a.channel_ids.is_empty(),
        Some((old, old_perms)) => a.channel_ids.iter().any(|c| !old.contains(c)) || (a.permissions as i64) & !old_perms != 0,
    };
    if widening && (!host_enabled(&state).await? || !skwod_enabled(&state, &bot.server_id).await?) {
        return Err(ApiError::Conflict("bots are off for this skwod"));
    }
    for ch in &a.channel_ids {
        let server: Option<String> = sqlx::query_scalar("SELECT server_id FROM channels WHERE id = $1").bind(ch).fetch_optional(&state.db).await?;
        if server.as_deref() != Some(bot.server_id.as_str()) || !bot_channel_kind_ok(&state, ch).await? {
            return Err(ApiError::BadRequest("a bot can only be in this skwod's text channels"));
        }
        let p = crate::structure::effective_permissions(&state, &bot.server_id, &auth.user_id, Some(ch)).await?;
        if !perms::has_permission(p, perms::READ_MESSAGES) {
            return Err(ApiError::Forbidden);
        }
    }
    let channels = serde_json::to_string(&a.channel_ids).map_err(|_| ApiError::Internal)?;
    let now = now_ms();
    let res = sqlx::query(
        "INSERT INTO bot_approvals (bot_id, approver_device_id, bot_identity_key, channel_ids, permissions, seq, at, signature, creator_mac, stored_at, pq_signature)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (bot_id) DO UPDATE SET
           approver_device_id = excluded.approver_device_id, bot_identity_key = excluded.bot_identity_key,
           channel_ids = excluded.channel_ids, permissions = excluded.permissions, seq = excluded.seq, at = excluded.at,
           signature = excluded.signature, creator_mac = COALESCE(excluded.creator_mac, bot_approvals.creator_mac), stored_at = excluded.stored_at,
           pq_signature = excluded.pq_signature
         WHERE bot_approvals.seq < excluded.seq",
    )
    .bind(&bot_id)
    .bind(&req.device_id)
    .bind(&ik)
    .bind(&channels)
    .bind(a.permissions as i64)
    .bind(a.seq as i64)
    .bind(a.at)
    .bind(&signature)
    .bind(&creator_mac)
    .bind(now)
    .bind(pq_signature)
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::Conflict("a newer approval is already stored"));
    }
    // Members re-read the bots (and rotate keys away from channels the bot left); the bot
    // re-reads its scope.
    state.rt.publish(&crate::rt::server_topic(&bot.server_id), "bots_changed", json!({ "server_id": bot.server_id }));
    state.rt.publish(&crate::rt::user_topic(&bot_id), "bots_changed", json!({ "server_id": bot.server_id }));
    Ok(Json(json!({ "success": true, "seq": a.seq })))
}

// ---- removing ----

/// `DELETE /api/bots/:id`: the bot's creator or the skwod's owner. The bot account and all it
/// had go; members rotate keys away from it at their next send.
#[derive(Deserialize, Default)]
pub struct DeleteBot {
    /// The skwod owner removing someone else's bot: a `bot-removed` owner statement (object: the
    /// bot), sent with op `bot-removed`, which members' devices keep and honor.
    pub statement: Option<crate::channel_ops::StatementWire>,
}

async fn delete_bot(State(state): State<AppState>, auth: AuthUser, headers: HeaderMap, Path(bot_id): Path<String>, body: Option<Json<DeleteBot>>) -> Result<Json<Value>, ApiError> {
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT b.server_id, b.creator_id, s.owner_id FROM bots b JOIN servers s ON s.id = b.server_id WHERE b.user_id = $1").bind(&bot_id).fetch_optional(&state.db).await?;
    let (server_id, creator, owner) = row.ok_or(ApiError::NotFound)?;
    if auth.user_id != creator && auth.user_id != owner {
        return Err(ApiError::Forbidden);
    }
    // The owner removing a bot someone else made: only with a signed statement, kept for every
    // member's device (so a host cannot quietly bring the bot back to them).
    if auth.user_id != creator {
        let wire = body.and_then(|Json(b)| b.statement).ok_or(ApiError::UpgradeRequired("update Skwod to remove someone else's bot"))?;
        let (st, signature, pq_signature) = checked_owner_statement(&state, &auth, &headers, &server_id, &wire, cbot::STATEMENT_BOT_REMOVED, &bot_id, cbot::STATEMENT_BOT_REMOVED).await?;
        if cbot::parse_bot_removed_body(&st.body).is_none() {
            return Err(ApiError::BadRequest("malformed owner statement"));
        }
        store_statement(&state, &st, &signature, pq_signature.as_deref()).await?;
    }
    remove_bots(&state, &[(bot_id, server_id)]).await?;
    Ok(Json(json!({ "success": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bot_gate_is_deny_by_default() {
        for (m, p) in [
            (Method::GET, "/api/auth/me"),
            (Method::POST, "/api/auth/rotate"),
            (Method::POST, "/api/e2ee/devices/register"),
            (Method::GET, "/api/e2ee/member-devices"),
            (Method::POST, "/api/e2ee/sealed/send"),
            (Method::GET, "/api/e2ee/sealed/inbox"),
            (Method::GET, "/api/servers"),
            (Method::GET, "/api/servers/s1/channels"),
            (Method::GET, "/api/servers/s1/members"),
            (Method::GET, "/api/servers/s1/bots"),
            (Method::GET, "/api/channels/c1/messages"),
            (Method::POST, "/api/channels/c1/messages"),
            (Method::PATCH, "/api/messages/m1"),
            (Method::DELETE, "/api/messages/m1"),
            (Method::POST, "/api/messages/m1/reactions"),
            (Method::DELETE, "/api/messages/m1/reactions/h"),
            (Method::POST, "/api/blobs"),
            (Method::GET, "/api/ws"),
            (Method::PUT, "/api/bots/me/key"),
        ] {
            assert!(bot_allows(&m, p), "{m} {p} should be open to bots");
        }
        for (m, p) in [
            (Method::POST, "/api/auth/password"),
            (Method::DELETE, "/api/auth/users/b1"),
            (Method::GET, "/api/auth/users"),
            (Method::GET, "/api/users/lookup"),
            (Method::POST, "/api/dms"),
            (Method::GET, "/api/dms"),
            (Method::POST, "/api/dms/c1/messages"),
            (Method::POST, "/api/servers"),
            (Method::PATCH, "/api/servers/s1"),
            (Method::POST, "/api/servers/s1/invites"),
            (Method::POST, "/api/invites/ABC/accept"),
            (Method::POST, "/api/servers/s1/channels"),
            (Method::POST, "/api/servers/s1/bots"),
            (Method::POST, "/api/servers/s1/bots/statement"),
            (Method::POST, "/api/servers/s1/member-approvals"),
            (Method::DELETE, "/api/servers/s1/members/u1"),
            (Method::PUT, "/api/profiles/me/status"),
            (Method::DELETE, "/api/channels/c1/messages"),
            (Method::PUT, "/api/messages/m1/pin"),
            (Method::PUT, "/api/channels/c1/pins/m1"),
            (Method::POST, "/api/channels/c1/voice-token"),
            (Method::POST, "/api/channels/c1/ring"),
            (Method::GET, "/api/rings"),
            (Method::POST, "/api/push/register"),
            (Method::POST, "/api/e2ee/link-requests"),
            (Method::POST, "/api/e2ee/pair-offers"),
            (Method::PUT, "/api/e2ee/key-backup"),
            (Method::DELETE, "/api/e2ee/devices/d1"),
            (Method::PUT, "/api/e2ee/devices/d1/name"),
            (Method::POST, "/api/reports"),
            (Method::PUT, "/api/blocks/u1"),
            (Method::POST, "/api/music/preview"),
            (Method::PUT, "/api/read-states/c1"),
            (Method::PUT, "/api/bots/b1/approval"),
            (Method::DELETE, "/api/bots/b1"),
            (Method::PUT, "/api/instance/bots"),
            (Method::GET, "/api/servers/s1/voice-state"),
            (Method::GET, "/api/updates/manifest"),
            (Method::GET, "/api/dm-messages/m1/attachments"),
            (Method::GET, "/api/servers/s1/channels/extra"),
        ] {
            assert!(!bot_allows(&m, p), "{m} {p} should be closed to bots");
        }
    }
}
