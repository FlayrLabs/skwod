//! Ciphertext message relay — channel messages and DMs.
//!
//! The server stores and routes opaque envelopes; edit/delete/pin/reactions/read-states are
//! METADATA operations on those envelopes. Deleting a message blanks its ciphertext (the server
//! shouldn't keep bytes the author asked to remove). Reactions carry a client-computed keyed
//! `emoji_hash` so uniqueness is enforceable without the server learning the emoji.

#![allow(clippy::type_complexity)]

use axum::extract::{Path, Query, State};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::perms;
use crate::rt::{channel_topic, dm_topic};
use crate::state::{new_id, now_ms, AppState};
use crate::structure::{channel_server, effective_permissions};

/// Channel sends per account per minute. One allowance for everything a client sends into a
/// channel — the server cannot (and must not be able to) tell a chat line from a whiteboard
/// stroke — so it is sized for a person drawing, not only for a person typing.
const SENDS_PER_MINUTE: u32 = 600;
/// Reactions added per account per minute (channel and DM together).
const REACTIONS_PER_MINUTE: u32 = 120;
/// Conversations opened per account per hour.
const DMS_PER_HOUR: u32 = 30;
const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
/// Most bytes of messages (with their reactions) in one page. Every shipped client refuses an
/// answer over 8 MiB whole and asks for the same page again: 24 messages of the largest size
/// kept everyone from reading on in a channel. A page that would be
/// larger is shorter instead, and says that there is `more`.
const PAGE_BYTES: usize = 7 * 1024 * 1024;
/// …but never shorter than this, or a client could not move on: catching up starts AT the
/// newest change it has, so that row comes again first.
const PAGE_ROWS_MIN: usize = 2;
/// Rows a page may have over its limit, to finish a millisecond ([`page_ids`]); clients take up
/// to 1,000 in one answer.
const PAGE_TIES_MAX: i64 = 800;
/// Reactions loaded for one page. (More than this do not fit in one, however short they are.)
const PAGE_REACTIONS_MAX: i64 = 50_000;
/// Bytes of history served to one account in a minute. Not how often it asks: a bot looks into
/// each of its channels every two seconds (6,000 pages a minute with 200 of them), and all of a
/// person's devices catch up at once when the server is back. Those pages are small.
pub(crate) const PAGE_BYTES_PER_MINUTE: u32 = 1024 * 1024 * 1024;
/// …and of the newest message an app already has, with which every catching up begins. Counted by
/// itself: room for 200 channels, each ending in a message of the largest size, every two seconds.
pub(crate) const KNOWN_BYTES_PER_MINUTE: u32 = 3 * 1024 * 1024 * 1024;

pub fn routes() -> Router<AppState> {
    use axum::routing::{delete, post, put};
    Router::new()
        .route("/channels/:channel_id/messages", post(send_message).get(list_messages).delete(clear_channel))
        .route("/messages/:message_id", axum::routing::patch(edit_message).delete(delete_message))
        .route("/messages/:message_id/pin", put(pin_message).delete(unpin_message))
        .route("/messages/:message_id/reactions", post(add_reaction).get(list_reactions))
        .route("/messages/:message_id/reactions/:emoji_hash", delete(remove_reaction))
        .route("/dms", post(create_dm).get(list_dms))
        .route("/dms/:conversation_id/messages", post(send_dm).get(list_dm_messages))
        .route("/dms/:conversation_id/leave", post(leave_dm))
        .route("/dm-messages/:message_id", axum::routing::patch(edit_dm).delete(delete_dm))
        .route("/dm-messages/:message_id/reactions", post(add_dm_reaction))
        .route("/dm-messages/:message_id/reactions/:emoji_hash", delete(remove_dm_reaction))
        .route("/read-states/:channel_id", put(put_read_state))
        // One message per request, and a message is at most `MAX_MESSAGE_CIPHERTEXT`.
        .layer(axum::extract::DefaultBodyLimit::max(crate::storage::MESSAGE_BODY_LIMIT))
}

/// Decode a message ciphertext, refusing an empty one and one larger than any client accepts.
fn message_ciphertext(b64: &str) -> Result<Vec<u8>, ApiError> {
    // Checked on the encoded length first, so an oversized body is not even decoded.
    if b64.len() > crate::storage::MAX_MESSAGE_CIPHERTEXT.div_ceil(3) * 4 {
        return Err(ApiError::PayloadTooLarge("that message is too big to send"));
    }
    let ciphertext = b64_decode(b64)?;
    if ciphertext.is_empty() {
        return Err(ApiError::BadRequest("empty ciphertext"));
    }
    if ciphertext.len() > crate::storage::MAX_MESSAGE_CIPHERTEXT {
        return Err(ApiError::PayloadTooLarge("that message is too big to send"));
    }
    Ok(ciphertext)
}

/// Most user ids one message may name in `mention_user_ids`.
pub(crate) const MAX_MENTIONS: usize = 64;
/// Longest id accepted in `mention_user_ids`, `reply_to_id` and a DM's `author_device_id`.
pub(crate) const MAX_REF_ID: usize = 64;

/// The plaintext fields a send stores beside its ciphertext, bounded (audit 2026-12-03, M5):
/// they were stored at any size the body limit allowed and outside the storage quota. Returns
/// the mentions as stored (a JSON array) — the caller charges its length with the ciphertext.
/// (The shipped apps send none of these; they are routing metadata for other clients.)
fn checked_refs(req: &SendMessage) -> Result<Option<String>, ApiError> {
    let too_long = |id: &Option<String>| id.as_ref().is_some_and(|id| id.len() > MAX_REF_ID);
    if too_long(&req.reply_to_id) || too_long(&req.author_device_id) {
        return Err(ApiError::BadRequest("ids are at most 64 characters"));
    }
    match &req.mention_user_ids {
        None => Ok(None),
        Some(ids) if ids.len() > MAX_MENTIONS || ids.iter().any(|id| id.len() > MAX_REF_ID) => {
            Err(ApiError::BadRequest("at most 64 mentions of at most 64 characters each"))
        }
        Some(ids) => Ok(Some(serde_json::to_string(ids).expect("string vec"))),
    }
}

/// A reaction's two fields, size-checked; the limiter and the quota are charged here too, so
/// the channel and DM routes cannot drift apart.
async fn checked_reaction(state: &AppState, user_id: &str, req: &AddReaction) -> Result<Vec<u8>, ApiError> {
    state.limiter.check(&format!("reaction:{user_id}"), REACTIONS_PER_MINUTE, crate::limiter::MINUTE)?;
    if req.emoji_hash.is_empty() || req.emoji_hash.len() > crate::storage::MAX_REACTION_HASH {
        return Err(ApiError::BadRequest("emoji_hash size"));
    }
    if req.emoji_ciphertext.len() > crate::storage::MAX_REACTION_CIPHERTEXT * 2 {
        return Err(ApiError::BadRequest("reaction too large"));
    }
    let emoji = b64_decode(&req.emoji_ciphertext)?;
    if emoji.len() > crate::storage::MAX_REACTION_CIPHERTEXT {
        return Err(ApiError::BadRequest("reaction too large"));
    }
    crate::storage::charge(state, user_id, emoji.len() + req.emoji_hash.len()).await?;
    Ok(emoji)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, ApiError> {
    B64.decode(s).map_err(|_| ApiError::BadRequest("invalid base64"))
}

async fn require_channel_permission(
    state: &AppState,
    channel_id: &str,
    user_id: &str,
    permission: i64,
) -> Result<(), ApiError> {
    let server_id = channel_server(state, channel_id).await?;
    let p = effective_permissions(state, &server_id, user_id, Some(channel_id)).await?;
    if perms::has_permission(p, permission) {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

/// Writing into a channel (a post, an edit, an attachment, a reaction): `permission` there,
/// AND Read Messages — or Send allowed by an override on this very channel (a deliberate
/// send-only "drop box"), the same rule the readers list applies (`ChannelAudience::may_ask`).
/// Next version: a member a private channel keeps out still held the server's Send, so they
/// could store ciphertext there that readers' apps would try to open under the key they hold
/// for that member.
pub(crate) async fn require_channel_write(state: &AppState, channel_id: &str, user_id: &str, permission: i64) -> Result<(), ApiError> {
    let server_id = channel_server(state, channel_id).await?;
    let p = effective_permissions(state, &server_id, user_id, Some(channel_id)).await?;
    if !perms::has_permission(p, permission) {
        return Err(ApiError::Forbidden);
    }
    if perms::has_permission(p, perms::READ_MESSAGES)
        || (perms::has_permission(p, perms::SEND_MESSAGES)
            && crate::structure::channel_allows_explicitly(state, &server_id, user_id, channel_id, perms::SEND_MESSAGES).await?)
    {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

pub(crate) async fn require_dm_participant(state: &AppState, conversation_id: &str, user_id: &str) -> Result<(), ApiError> {
    let ok: i64 = sqlx::query_scalar("SELECT CAST(CASE WHEN EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id = $1 AND user_id = $2) THEN 1 ELSE 0 END AS BIGINT)")
        .bind(conversation_id)
        .bind(user_id)
        .fetch_one(&state.db)
        .await?;
    if ok == 1 {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

// ---- channel messages ----

#[derive(Deserialize)]
pub struct SendMessage {
    pub ciphertext: String, // b64 opaque envelope
    pub reply_to_id: Option<String>,
    pub mention_user_ids: Option<Vec<String>>,
    pub author_device_id: Option<String>,
    /// The id the CLIENT chose for this message (a UUID). Current clients always send one: the
    /// id is sealed inside the ciphertext and receivers drop a ciphertext filed under any other
    /// id, so the server must use exactly it — or refuse. Absent only from build-42 clients.
    pub message_id: Option<String>,
    /// Blobs this message's (encrypted) body refers to. Linked to the message in the same
    /// transaction, so whoever can read the message can fetch them (`blobs.rs`).
    #[serde(default)]
    pub blob_ids: Vec<String>,
}

// Deliberately NOT here: any field that says what KIND of message this is ("silent", a
// separate lane for game moves, …). To the server every channel message is the same opaque
// envelope — a chat line, a like, a chess move and an avatar update are indistinguishable, are
// stored the same way and wake devices the same way (coalesced and jittered, `gateway.rs`).
// What deserves a notification is decided by the recipient after decrypting.

/// A send whose id is already taken. `Some(created_at)` when it is the SAME author's message in
/// the SAME channel: the client is retrying a send whose answer it never saw (its outbox), so
/// it gets the original's answer and nothing is stored or announced twice. Anything else — the
/// id belongs to another author or channel — is `409`: an id never shadows an existing message.
/// A message the author has since deleted also answers as sent (the retry must not revive it).
async fn resent(state: &AppState, id: &str, channel_id: &str, author: &str) -> Result<Option<i64>, ApiError> {
    let row: Option<(String, Option<String>, i64)> =
        sqlx::query_as("SELECT channel_id, author_id, created_at FROM messages WHERE id = $1").bind(id).fetch_optional(&state.db).await?;
    match row {
        None => Ok(None),
        Some((c, a, created_at)) if c == channel_id && a.as_deref() == Some(author) => Ok(Some(created_at)),
        Some(_) => Err(ApiError::Conflict("message id already exists")),
    }
}

/// The two times of a change to `channel_id`, taken INSIDE the transaction that makes it:
/// (`created_at` of a message written now, `updated_at` of the change).
///
/// Readers catch up by `updated_at` (`?after=`), so the stamps must rise in the order the changes
/// become visible. Read before the transaction — while it waited for its turn — or from a clock
/// that was set back, a stamp could land behind a reader's cursor, and that reader never got the
/// message. And nothing written after a clear may be dated before it: members drop what is.
async fn change_times(tx: &mut sqlx::Transaction<'_, sqlx::Any>, postgres: bool, channel_id: &str) -> Result<(i64, i64), ApiError> {
    if postgres {
        // (SQLite's write transaction already is the only one.)
        sqlx::query("SELECT id FROM channels WHERE id = $1 FOR NO KEY UPDATE").bind(channel_id).fetch_optional(&mut **tx).await?;
    }
    let (changed, cleared): (i64, i64) = sqlx::query_as(
        "SELECT CAST(COALESCE((SELECT MAX(updated_at) FROM messages WHERE channel_id = $1), 0) AS BIGINT),
                CAST(COALESCE((SELECT cleared_at FROM channels WHERE id = $2), 0) AS BIGINT)",
    )
    .bind(channel_id)
    .bind(channel_id)
    .fetch_one(&mut **tx)
    .await?;
    let created = now_ms().max(cleared + 1);
    Ok((created, created.max(changed + 1)))
}

/// Run `work` to its end even if the request it belongs to is dropped (the sender's connection
/// went away): a message that was stored is also announced.
async fn to_the_end<T: Send + 'static>(work: impl std::future::Future<Output = Result<T, ApiError>> + Send + 'static) -> Result<T, ApiError> {
    tokio::spawn(work).await.map_err(|_| ApiError::Internal)?
}

async fn send_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<SendMessage>,
) -> Result<Json<Value>, ApiError> {
    state.limiter.check(&format!("msg_send:{}", auth.user_id), SENDS_PER_MINUTE, crate::limiter::MINUTE)?;
    require_channel_write(&state, &channel_id, &auth.user_id, perms::SEND_MESSAGES).await?;
    let ciphertext = message_ciphertext(&req.ciphertext)?;
    let mentions = checked_refs(&req)?;
    require_author_device(&state, &auth, req.author_device_id.as_deref()).await?;
    // Honour a client-chosen id exactly: it must be a canonical UUID, and one that is already
    // taken (by ANY message, deleted or not) is refused with 409 — never silently replaced by an
    // id of ours, and never allowed to shadow an existing message.
    let id = match req.message_id {
        Some(id) => {
            if uuid::Uuid::parse_str(&id).map(|u| u.hyphenated().to_string()) != Ok(id.clone()) {
                return Err(ApiError::BadRequest("message_id must be a lowercase UUID"));
            }
            crate::oldbuilds::seen_current(&state, &auth.user_id, req.author_device_id.as_deref());
            if let Some(created_at) = resent(&state, &id, &channel_id, &auth.user_id).await? {
                return Ok(Json(json!({ "message_id": id, "created_at": created_at, "duplicate": true })));
            }
            id
        }
        // Builds 41/42 let the server choose the id. Their messages cannot carry what newer
        // members check (the id inside the ciphertext), and they cannot read anything a newer
        // member writes — so the send is refused with a sentence those builds show.
        None => {
            crate::oldbuilds::seen_old(&state, &auth.user_id, req.author_device_id.as_deref());
            return Err(ApiError::UpgradeRequired(crate::oldbuilds::UPDATE_REQUIRED));
        }
    };
    if !req.blob_ids.is_empty() {
        require_channel_write(&state, &channel_id, &auth.user_id, perms::ATTACH_FILES).await?;
    }
    // (After the duplicate check: a retry of a message that is stored is not refused for space.)
    crate::storage::charge(&state, &auth.user_id, ciphertext.len() + mentions.as_ref().map_or(0, String::len)).await?;
    to_the_end(store_message(state, auth.user_id, channel_id, id, ciphertext, mentions, req.ciphertext, req.reply_to_id, req.author_device_id, req.blob_ids)).await
}

#[allow(clippy::too_many_arguments)]
async fn store_message(
    state: AppState,
    author: String,
    channel_id: String,
    id: String,
    ciphertext: Vec<u8>,
    mentions: Option<String>,
    sealed: String,
    reply_to_id: Option<String>,
    author_device_id: Option<String>,
    blob_ids: Vec<String>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = crate::state::begin_write(&state.db).await?;
    let (now, changed) = change_times(&mut tx, !crate::state::is_sqlite(&state.db), &channel_id).await?;
    let inserted = sqlx::query(
        "INSERT INTO messages (id, channel_id, author_id, author_device_id, ciphertext, reply_to_id, mention_user_ids, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&id)
    .bind(&channel_id)
    .bind(&author)
    .bind(&author_device_id)
    .bind(&ciphertext)
    .bind(&reply_to_id)
    .bind(&mentions)
    .bind(now)
    .bind(changed)
    .execute(&mut *tx)
    .await;
    if let Err(e) = inserted {
        // Two sends racing on one id: the primary key decides. The loser is told what a retry
        // would be told — its own message is there — or 409 when the id is someone else's.
        drop(tx);
        return match ApiError::from(e) {
            ApiError::Conflict(_) => match resent(&state, &id, &channel_id, &author).await? {
                Some(created_at) => Ok(Json(json!({ "message_id": id, "created_at": created_at, "duplicate": true }))),
                None => Err(ApiError::Conflict("message id already exists")),
            },
            other => Err(other),
        };
    }
    // The attachments become readable by the channel in the same commit as the message.
    crate::blobs::link_to_message(&mut tx, &author, &id, &blob_ids, now).await?;
    tx.commit().await?;
    state.rt.publish(
        &channel_topic(&channel_id),
        "message",
        json!({
            "message_id": id,
            "channel_id": channel_id,
            "author_id": author,
            "author_device_id": author_device_id,
            "ciphertext": sealed,
            "reply_to_id": reply_to_id,
            "created_at": now,
        }),
    );
    let answer = json!({ "message_id": id, "created_at": now });
    // Who is to be woken takes several lookups per member: the sender does not wait for them.
    tokio::spawn(async move {
        dispatch_push(&state, &format!("channel:{channel_id}"), &id, &author, PushScope::Channel(&channel_id)).await;
    });
    Ok(Json(answer))
}

/// A message (or an edit) names the device that sealed it; readers decrypt it as that device.
/// It must be a device REGISTERED on the author's account right now — a removed device cannot
/// post, whatever session it still holds — and the session must speak for exactly that device at
/// its current generation (`keydir::require_device_session`: a superseded install gets 409).
pub(crate) async fn require_author_device(state: &AppState, auth: &AuthUser, device_id: Option<&str>) -> Result<(), ApiError> {
    let Some(device_id) = device_id else {
        // No device named (a build-42 edit; nothing can decrypt a new message without one).
        // A session that speaks for a device must say so.
        return if auth.device_id.is_some() { Err(ApiError::BadRequest("author_device_id required")) } else { Ok(()) };
    };
    crate::keydir::require_device_session(state, auth, device_id).await
}

/// Data-only push wakeup for ONE user: "you have sealed mail". Carries no sender, scope or message
/// id — the server does not know them. Best-effort.
pub(crate) async fn wake_user(state: &AppState, user_id: &str) {
    crate::gateway::wake_users(state, &[user_id.to_string()], crate::gateway::Kind::Message).await;
    if state.apns.is_none() && state.fcm.is_none() {
        return;   // no key of its own to send with
    }
    let Ok(wakeups) = crate::push::build_wakeups(state, "sealed", "", "", &[user_id.to_string()]).await else { return };
    for w in wakeups {
        match w.platform.as_str() {
            "ios" | "macos" => {
                if let Some(apns) = state.apns.clone() {
                    tokio::spawn(async move { apns.send(&w.token, &w.scope, &w.message_id).await; });
                }
            }
            "android" => {
                if let Some(fcm) = state.fcm.clone() {
                    tokio::spawn(async move { fcm.send(&w.token, &w.scope, &w.message_id).await; });
                }
            }
            _ => {}
        }
    }
}

/// The same for sealed mail addressed to ONE device: only that device is woken
/// (`gateway::wake_device`). Tokens registered directly are tied to a session, and the session
/// says which device it speaks for; one that names none is woken as before.
pub(crate) async fn wake_device(state: &AppState, user_id: &str, device_id: &str) {
    crate::gateway::wake_device(state, user_id, device_id, crate::gateway::Kind::Message).await;
    if state.apns.is_none() && state.fcm.is_none() {
        return;
    }
    let tokens: Vec<(String, String)> = sqlx::query_as(
        "SELECT t.token, t.platform FROM push_tokens t JOIN sessions s ON s.token_hash = t.session_hash
         WHERE t.user_id = $1 AND s.expires_at > $2 AND (s.device_id = $3 OR s.device_id IS NULL) ORDER BY t.created_at DESC LIMIT 8",
    )
    .bind(user_id)
    .bind(now_ms())
    .bind(device_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    for (token, platform) in tokens {
        if !crate::push::valid_direct_token(&token, &platform) {
            continue;
        }
        match platform.as_str() {
            "ios" | "macos" => {
                if let Some(apns) = state.apns.clone() {
                    tokio::spawn(async move { apns.send(&token, "sealed", "").await; });
                }
            }
            "android" => {
                if let Some(fcm) = state.fcm.clone() {
                    tokio::spawn(async move { fcm.send(&token, "sealed", "").await; });
                }
            }
            _ => {}
        }
    }
}

/// Which recipient set a push wakeup targets.
enum PushScope<'a> {
    Channel(&'a str),
    Dm(&'a str),
}

/// Build and hand off data-only wakeups for a new message. Best-effort: a push failure never
/// fails the send. No plaintext is ever included (SECURITY.md invariant #4).
async fn dispatch_push(state: &AppState, scope: &str, message_id: &str, author_id: &str, target: PushScope<'_>) {
    let recipients = match target {
        PushScope::Channel(id) => crate::push::channel_wake_recipients(state, id).await,
        PushScope::Dm(id) => crate::push::dm_recipients(state, id).await,
    };
    let Ok(recipients) = recipients else { return };
    // Nobody who has blocked the author is woken for them (a failed lookup wakes nobody).
    let Ok(recipients) = crate::push::without_blockers(state, author_id, recipients).await else { return };
    // Blind gateway installs: a contentless, coalesced, jittered wake (gateway.rs). `scope` is
    // the realtime topic the message was published on: an install is left alone only if a
    // socket of it is subscribed to that topic.
    let others: Vec<String> = recipients.iter().filter(|u| u.as_str() != author_id).cloned().collect();
    crate::gateway::wake_users_on(state, &others, crate::gateway::Kind::Message, scope).await;
    if state.apns.is_none() && state.fcm.is_none() {
        return;   // no key of its own to send with
    }
    match crate::push::build_wakeups(state, scope, message_id, author_id, &recipients).await {
        Ok(wakeups) if !wakeups.is_empty() => {
            // Deliver via APNs when configured (silent wakeups; the device fetches + decrypts and
            // posts its own local notification). Fire-and-forget so send latency never blocks chat.
            for w in wakeups {
                match w.platform.as_str() {
                    "ios" | "macos" => {
                        if let Some(apns) = state.apns.clone() {
                            tokio::spawn(async move { apns.send(&w.token, &w.scope, &w.message_id).await; });
                        }
                    }
                    "android" => {
                        if let Some(fcm) = state.fcm.clone() {
                            tokio::spawn(async move { fcm.send(&w.token, &w.scope, &w.message_id).await; });
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

#[derive(Deserialize)]
pub struct PageQuery {
    /// Return messages created strictly before this unix-ms timestamp (backfill cursor),
    /// newest first.
    pub before: Option<i64>,
    /// Catch-up cursor: return messages whose `updated_at` is at or after this unix-ms time —
    /// new ones, edited ones and tombstones alike — OLDEST change first. A client keeps the
    /// highest `updated_at` it has seen and asks again from there; rows it already has are
    /// served again at the boundary and are harmless. Takes precedence over `before`.
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

/// Reactions on a page of messages, grouped per message: `(user_id, emoji_hash, sealed emoji)`.
async fn reactions_for(state: &AppState, ids: &[String]) -> Result<std::collections::HashMap<String, Vec<Value>>, ApiError> {
    let mut out: std::collections::HashMap<String, Vec<Value>> = std::collections::HashMap::new();
    if ids.is_empty() {
        return Ok(out);
    }
    let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("${i}")).collect();
    let sql = format!("SELECT message_id, user_id, emoji_hash, emoji_ciphertext FROM reactions WHERE message_id IN ({}) ORDER BY created_at LIMIT {PAGE_REACTIONS_MAX}", placeholders.join(", "));
    let mut q = sqlx::query_as::<_, (String, String, String, Vec<u8>)>(&sql);
    for id in ids {
        q = q.bind(id);
    }
    for (message_id, user_id, emoji_hash, sealed) in q.fetch_all(&state.db).await? {
        out.entry(message_id).or_default().push(json!({ "user_id": user_id, "emoji_hash": emoji_hash, "emoji_ciphertext": B64.encode(sealed) }));
    }
    Ok(out)
}

fn message_row_json(
    (id, author_id, author_device_id, ciphertext, is_edited, is_pinned, reply_to_id, deleted_at, mentions, created_at, updated_at): (
        String,
        Option<String>,
        Option<String>,
        Vec<u8>,
        i64,
        i64,
        Option<String>,
        Option<i64>,
        Option<String>,
        i64,
        i64,
    ),
) -> Value {
    json!({
        "message_id": id,
        "author_id": author_id,
        "author_device_id": author_device_id,
        "ciphertext": B64.encode(ciphertext),
        "is_edited": is_edited == 1,
        "is_pinned": is_pinned == 1,
        "reply_to_id": reply_to_id,
        "deleted_at": deleted_at,
        "mention_user_ids": mentions.and_then(|m| serde_json::from_str::<Value>(&m).ok()),
        "created_at": created_at,
        "updated_at": updated_at,
    })
}

#[cfg(test)]
async fn mid_page(state: &AppState) {
    let waiting = std::mem::take(&mut *state.mid_page.lock().unwrap());
    for sql in waiting {
        sqlx::query(&sql).execute(&state.db).await.unwrap();
    }
}

/// Which rows a page of up to `limit` holds: their ids, and whether rows were left out. Decided
/// from the rows' sizes, before any of them is loaded; those are then read in the same snapshot
/// (`db`, [`begin_snapshot`](crate::state::begin_snapshot)). `table` and `scope` name the messages
/// table and its channel (or conversation) column; `select` is the page's own condition on
/// `$2` and its order.
///
/// Going back (`before`), the next page starts strictly before the oldest time in this one, and
/// that time is not unique: the rest of the last row's millisecond comes with it while it fits,
/// or it would be skipped for good.
async fn page_ids(db: &mut sqlx::AnyConnection, table: &str, scope: &str, id: &str, select: &str, cursor: i64, limit: i64) -> Result<(Vec<String>, bool), ApiError> {
    const SIZE: &str = "id, CAST(length(ciphertext) + COALESCE(length(mention_user_ids), 0) AS BIGINT), created_at";
    let mut sizes: Vec<(String, i64, i64)> = sqlx::query_as(&format!("SELECT {SIZE} FROM {table} WHERE {scope} = $1 AND {select} LIMIT $3"))
        .bind(id)
        .bind(cursor)
        .bind(limit + 1)
        .fetch_all(&mut *db)
        .await?;
    let mut limit = limit as usize;
    let mut more = sizes.len() > limit;
    let backwards = select.starts_with("created_at <");
    if let (true, [.., (last_id, _, last), (_, _, next)]) = (backwards && more, &sizes[..]) {
        if last == next {
            let ties: Vec<(String, i64, i64)> =
                sqlx::query_as(&format!("SELECT {SIZE} FROM {table} WHERE {scope} = $1 AND created_at = $2 AND id < $3 ORDER BY id DESC LIMIT $4"))
                    .bind(id)
                    .bind(*last)
                    .bind(last_id)
                    .bind(PAGE_TIES_MAX)
                    .fetch_all(&mut *db)
                    .await?;
            sizes.truncate(limit);
            limit += ties.len();
            sizes.extend(ties);
        }
    }
    let mut bytes = 0;
    let n = sizes
        .iter()
        .take(limit)
        .enumerate()
        .take_while(|(i, (_, len, _))| {
            bytes += (*len as usize).div_ceil(3) * 4;
            *i < PAGE_ROWS_MIN || bytes <= PAGE_BYTES
        })
        .count();
    more |= n < sizes.len();
    Ok((sizes[..n].iter().map(|(id, ..)| id.clone()).collect(), more))
}

/// Cut `messages` (as they will be sent) to [`PAGE_BYTES`]. Returns whether any was left out, and
/// the size of the first one and of all.
/// Of the first [`PAGE_ROWS_MIN`], which always stay, surplus reactions go if nothing else helps.
fn cut_page(messages: &mut Vec<Value>) -> (bool, usize, usize) {
    let size = |v: &Value| v.to_string().len() + 1;
    let (mut bytes, mut first, mut keep) = (0, 0, 0);
    for m in messages.iter_mut() {
        let mut len = size(m);
        if bytes + len > PAGE_BYTES {
            if keep >= PAGE_ROWS_MIN {
                break;
            }
            while len > PAGE_BYTES / PAGE_ROWS_MIN {
                let Some(gone) = m.get_mut("reactions").and_then(Value::as_array_mut).and_then(Vec::pop) else { break };
                len -= size(&gone);
            }
        }
        bytes += len;
        if keep == 0 {
            first = len;
        }
        keep += 1;
    }
    let cut = keep < messages.len();
    messages.truncate(keep);
    (cut, first, bytes)
}

async fn list_messages(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<String>,
    Query(page): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let read = format!("msg_page_bytes:{}", auth.user_id);
    let known = format!("msg_known_bytes:{}", auth.user_id);
    let read = state.limiter.reserve(read, PAGE_BYTES as u32, PAGE_BYTES_PER_MINUTE, crate::limiter::MINUTE)?;
    if page.after.is_some() {
        state.limiter.has_room(&known, KNOWN_BYTES_PER_MINUTE)?;
    }
    require_channel_permission(&state, &channel_id, &auth.user_id, perms::READ_MESSAGES).await?;
    let limit = page.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let (select, order, cursor) = match page.after {
        Some(after) => ("updated_at >= $2", "ORDER BY updated_at ASC, id ASC", after),
        None => ("created_at < $2", "ORDER BY created_at DESC, id DESC", page.before.unwrap_or(i64::MAX)),
    };
    // One snapshot for both steps. Somebody reacting to, editing or pinning a message between them
    // made its `updated_at` the newest on the page: an app catching up goes on from there, and
    // never asked for what lay in between.
    let mut db = crate::state::begin_snapshot(&state.db).await?;
    let (ids, left_out) = page_ids(&mut db, "messages", "channel_id", &channel_id, &format!("{select} {order}"), cursor, limit).await?;
    #[cfg(test)]
    mid_page(&state).await;
    let mut rows: Vec<(String, Option<String>, Option<String>, Vec<u8>, i64, i64, Option<String>, Option<i64>, Option<String>, i64, i64)> = Vec::new();
    if !ids.is_empty() {
        let sql = format!(
            "SELECT id, author_id, author_device_id, ciphertext, is_edited, is_pinned, reply_to_id, deleted_at, mention_user_ids, created_at, updated_at
             FROM messages WHERE id IN ({}) {order}",
            (1..=ids.len()).map(|i| format!("${i}")).collect::<Vec<_>>().join(", ")
        );
        let mut q = sqlx::query_as(&sql);
        for id in &ids {
            q = q.bind(id);
        }
        rows = q.fetch_all(&mut *db).await?;
    }
    db.commit().await?;
    // Reactions ride along, so a client never has to ask per message.
    let mut reactions = reactions_for(&state, &ids).await?;
    let mut messages: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let r = reactions.remove(&row.0).unwrap_or_default();
            let mut v = message_row_json(row);
            v["reactions"] = Value::Array(r);
            v
        })
        .collect();
    let (cut, first, bytes) = cut_page(&mut messages);
    let more = cut || left_out;
    // Catching up starts at the newest change the app has. That one is no history being read: a
    // few large messages would use up the allowance of a bot that asks every two seconds.
    let again = if page.after.is_some() { first } else { 0 };
    read.used(bytes - again);
    state.limiter.add(&known, again, crate::limiter::MINUTE);
    let cleared_at: Option<i64> = sqlx::query_scalar("SELECT cleared_at FROM channels WHERE id = $1").bind(&channel_id).fetch_optional(&state.db).await?.flatten();
    Ok(Json(json!({ "messages": messages, "cleared_at": cleared_at, "more": more })))
}

#[derive(Deserialize)]
pub struct EditMessage {
    pub ciphertext: String,
    /// The device that made THIS edit. An edit is re-encrypted under the editing device's
    /// sender key, so readers must be told which device to decrypt it as — which is not
    /// necessarily the one that sent the original.
    pub author_device_id: Option<String>,
}

/// Resolve a channel message to (channel_id, author_id).
async fn message_meta(state: &AppState, message_id: &str) -> Result<(String, Option<String>), ApiError> {
    sqlx::query_as("SELECT channel_id, author_id FROM messages WHERE id = $1 AND deleted_at IS NULL")
        .bind(message_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound)
}

async fn edit_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
    Json(req): Json<EditMessage>,
) -> Result<Json<Value>, ApiError> {
    let (channel_id, author) = message_meta(&state, &message_id).await?;
    // Only the author can edit (re-encrypt) their message — MANAGE_MESSAGES doesn't help,
    // moderators can't forge content they can't read.
    if author.as_deref() != Some(auth.user_id.as_str()) {
        return Err(ApiError::Forbidden);
    }
    // ...and only while they may still post there: a kicked or banned author (no membership ⇒
    // no permissions), or one whose SEND_MESSAGES was taken away, must not be able to rewrite
    // what is on show in a channel they were removed from.
    require_channel_write(&state, &channel_id, &auth.user_id, perms::SEND_MESSAGES).await?;
    require_author_device(&state, &auth, req.author_device_id.as_deref()).await?;
    // An edit stores a ciphertext like a send does: same allowance, same size cap, same quota.
    state.limiter.check(&format!("msg_send:{}", auth.user_id), SENDS_PER_MINUTE, crate::limiter::MINUTE)?;
    let ciphertext = message_ciphertext(&req.ciphertext)?;
    crate::storage::charge(&state, &auth.user_id, ciphertext.len()).await?;
    // COALESCE: a build-42 client sends no device and keeps the original (its edits only ever
    // decrypted when made on the sending device).
    let mut tx = crate::state::begin_write(&state.db).await?;
    let (_, changed) = change_times(&mut tx, !crate::state::is_sqlite(&state.db), &channel_id).await?;
    // (Not onto one deleted meanwhile: its content is gone for good.)
    let edited = sqlx::query("UPDATE messages SET ciphertext = $1, is_edited = 1, updated_at = $2, author_device_id = COALESCE($3, author_device_id) WHERE id = $4 AND deleted_at IS NULL")
        .bind(&ciphertext)
        .bind(changed)
        .bind(&req.author_device_id)
        .bind(&message_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if edited == 0 {
        return Err(ApiError::NotFound);
    }
    tx.commit().await?;
    let device: Option<String> = sqlx::query_scalar("SELECT author_device_id FROM messages WHERE id = $1").bind(&message_id).fetch_optional(&state.db).await?.flatten();
    state.rt.publish(
        &channel_topic(&channel_id),
        "message_update",
        json!({ "message_id": message_id, "channel_id": channel_id, "author_id": auth.user_id, "author_device_id": device, "ciphertext": req.ciphertext, "is_edited": true }),
    );
    Ok(Json(json!({ "success": true })))
}

async fn delete_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (channel_id, author) = message_meta(&state, &message_id).await?;
    if author.as_deref() != Some(auth.user_id.as_str()) {
        // A moderator acts on what they can read (next version): not in a channel kept from them.
        require_channel_permission(&state, &channel_id, &auth.user_id, perms::MANAGE_MESSAGES | perms::READ_MESSAGES).await?;
    } else {
        // The author may delete their own message only while they are still a member (audit
        // 2026-12-03, D18): a kicked or banned author used to be able to tombstone everything
        // they had posted — the very messages a moderator acted on. `effective_permissions`
        // refuses a non-member. (Losing SEND_MESSAGES does not take this away.)
        let server_id = channel_server(&state, &channel_id).await?;
        effective_permissions(&state, &server_id, &auth.user_id, None).await?;
    }
    // Tombstone: keep the row for ordering/references, drop the payload (empty blob bound, not the
    // SQLite-only `x''` literal which Postgres reads as a bit-string). The attachment links and
    // the deleter's own no-longer-referenced blobs go in the same transaction (`blobs.rs`).
    let mut tx = crate::state::begin_write(&state.db).await?;
    let (now, changed) = change_times(&mut tx, !crate::state::is_sqlite(&state.db), &channel_id).await?;
    sqlx::query("UPDATE messages SET ciphertext = $1, mention_user_ids = NULL, deleted_at = $2, updated_at = $3 WHERE id = $4")
        .bind(Vec::<u8>::new())
        .bind(now)
        .bind(changed)
        .bind(&message_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM reactions WHERE message_id = $1").bind(&message_id).execute(&mut *tx).await?;
    let blobs = crate::blobs::unlink_message(&mut tx, &auth.user_id, &message_id).await?;
    let was_pinned = crate::pins::unpin_deleted(&mut tx, &message_id).await?;
    tx.commit().await?;
    crate::blobs::remove_files(&state, &blobs);
    if was_pinned {
        crate::pins::announce_unpinned(&state, &channel_id);
    }
    state.rt.publish(&channel_topic(&channel_id), "message_delete", json!({ "message_id": message_id, "channel_id": channel_id }));
    Ok(Json(json!({ "success": true })))
}

/// Owner/moderator action: HARD-delete every message in a channel — keeping the channel, its
/// members, and roles. Attachment/reaction/link-preview rows cascade with the messages; the blob
/// files they point at and the channel's relayed sender keys (neither FK-cascaded) are removed
/// explicitly. Gated on MANAGE_MESSAGES, the same permission single-message moderation uses.
async fn clear_channel(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: axum::http::HeaderMap,
    Path(channel_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_channel_permission(&state, &channel_id, &auth.user_id, perms::MANAGE_MESSAGES | perms::READ_MESSAGES).await?;
    // Irreversible: a device, not just a token (audit M-3).
    crate::keydir::destructive_authority(&state, &auth, &headers, "clear-channel", &channel_id, b"").await?;

    // One step: the messages, their attachments and the time of the clear. A message posted
    // while the files were being removed used to be older than the clear, and every member's
    // device dropped it.
    let mut tx = crate::state::begin_write(&state.db).await?;
    let (now, changed) = change_times(&mut tx, !crate::state::is_sqlite(&state.db), &channel_id).await?;
    let cleared_at = now.max(changed - 1);
    // Capture attachment blob files before the rows cascade away.
    let blob_ids: Vec<String> = sqlx::query_scalar(
        "SELECT a.storage_path FROM message_attachments a
         JOIN messages m ON m.id = a.message_id WHERE m.channel_id = $1",
    )
    .bind(&channel_id)
    .fetch_all(&mut *tx)
    .await?;

    let res = sqlx::query("DELETE FROM messages WHERE channel_id = $1")
        .bind(&channel_id)
        .execute(&mut *tx)
        .await?;
    let gone = crate::blobs::delete_unreferenced(&mut tx, blob_ids).await?;
    // Remembered on the channel: a member whose device was offline for the event below learns of
    // the clear from its next history page and purges its cache too.
    sqlx::query("UPDATE channels SET cleared_at = $1 WHERE id = $2").bind(cleared_at).bind(&channel_id).execute(&mut *tx).await?;
    tx.commit().await?;
    state.rt.publish(&channel_topic(&channel_id), "channel_cleared", json!({ "channel_id": channel_id, "cleared_at": cleared_at }));
    let cleared_blobs = gone.len();
    crate::blobs::remove_files_later(&state, gone).await;
    Ok(Json(json!({ "cleared_messages": res.rows_affected(), "cleared_blobs": cleared_blobs })))
}

async fn set_pinned(state: &AppState, auth: &AuthUser, message_id: &str, pinned: bool) -> Result<Json<Value>, ApiError> {
    let (channel_id, _) = message_meta(state, message_id).await?;
    require_channel_permission(state, &channel_id, &auth.user_id, perms::MANAGE_MESSAGES | perms::READ_MESSAGES).await?;
    let mut tx = crate::state::begin_write(&state.db).await?;
    let (_, changed) = change_times(&mut tx, !crate::state::is_sqlite(&state.db), &channel_id).await?;
    sqlx::query("UPDATE messages SET is_pinned = $1, updated_at = $2 WHERE id = $3")
        .bind(pinned as i64)
        .bind(changed)
        .bind(message_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true })))
}

async fn pin_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    set_pinned(&state, &auth, &message_id, true).await
}

async fn unpin_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    set_pinned(&state, &auth, &message_id, false).await
}

// ---- reactions ----

#[derive(Deserialize)]
pub struct AddReaction {
    pub emoji_ciphertext: String, // b64
    pub emoji_hash: String,       // client-side keyed hash (uniqueness without plaintext)
}

async fn add_reaction(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
    Json(req): Json<AddReaction>,
) -> Result<Json<Value>, ApiError> {
    let (channel_id, _) = message_meta(&state, &message_id).await?;
    require_channel_write(&state, &channel_id, &auth.user_id, perms::ADD_REACTIONS).await?;
    let emoji = checked_reaction(&state, &auth.user_id, &req).await?;
    let insert = sqlx::query(
        "INSERT INTO reactions (id, message_id, user_id, emoji_hash, emoji_ciphertext, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(new_id())
    .bind(&message_id)
    .bind(&auth.user_id)
    .bind(&req.emoji_hash)
    .bind(&emoji)
    .bind(now_ms())
    .execute(&state.db)
    .await;
    match insert {
        Ok(_) => {
            reactions_changed(&state, &channel_id, &message_id).await;
            Ok(Json(json!({ "success": true })))
        }
        Err(e) => match ApiError::from(e) {
            ApiError::Conflict(_) => Ok(Json(json!({ "success": true, "already_reacted": true }))),
            other => Err(other),
        },
    }
}

/// A message's reactions changed: bump its `updated_at` so the catch-up cursor (`?after=`)
/// serves it again with the new set, and tell connected readers. Never pushes.
async fn reactions_changed(state: &AppState, channel_id: &str, message_id: &str) {
    let bump = async {
        let mut tx = crate::state::begin_write(&state.db).await?;
        let (_, changed) = change_times(&mut tx, !crate::state::is_sqlite(&state.db), channel_id).await?;
        sqlx::query("UPDATE messages SET updated_at = $1 WHERE id = $2").bind(changed).bind(message_id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok::<(), ApiError>(())
    };
    if bump.await.is_err() {
        tracing::warn!("a reaction was stored, but devices that are offline now may show it late");
    }
    state.rt.publish(&channel_topic(channel_id), "reaction", json!({ "message_id": message_id, "channel_id": channel_id }));
}

async fn remove_reaction(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((message_id, emoji_hash)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let removed = sqlx::query("DELETE FROM reactions WHERE message_id = $1 AND user_id = $2 AND emoji_hash = $3")
        .bind(&message_id)
        .bind(&auth.user_id)
        .bind(&emoji_hash)
        .execute(&state.db)
        .await?
        .rows_affected();
    if removed > 0 {
        if let Ok((channel_id, _)) = message_meta(&state, &message_id).await {
            reactions_changed(&state, &channel_id, &message_id).await;
        }
    }
    Ok(Json(json!({ "success": true })))
}

/// Reactions on a message — (user_id, emoji_hash) pairs, so clients can count each reaction and see
/// which ones they added. The emoji itself stays E2EE (only its hash is public).
async fn list_reactions(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (channel_id, _) = message_meta(&state, &message_id).await?;
    require_channel_permission(&state, &channel_id, &auth.user_id, perms::READ_MESSAGES).await?;
    let rows: Vec<(String, String, Vec<u8>)> =
        sqlx::query_as("SELECT user_id, emoji_hash, emoji_ciphertext FROM reactions WHERE message_id = $1")
            .bind(&message_id)
            .fetch_all(&state.db)
            .await?;
    // `emoji_hash` is a keyed tag (HMAC under the space key) the server can group and count by
    // but not read; `emoji_ciphertext` is the emoji sealed under the same key, for members.
    let reactions: Vec<Value> = rows
        .into_iter()
        .map(|(user_id, emoji_hash, sealed)| json!({ "user_id": user_id, "emoji_hash": emoji_hash, "emoji_ciphertext": B64.encode(sealed) }))
        .collect();
    Ok(Json(json!({ "reactions": reactions })))
}

// ---- DMs ----

/// For a 1:1 conversation, the OTHER participant's user id; None for group DMs (or if `user_id`
/// somehow has no counterpart). Used for block enforcement, which is pairwise by design.
/// A 1:1 conversation whose two sides have blocked each other (either way) takes nothing more
/// from either: no send, edit or reaction (audit 2026-12-03, L14 — the send was refused, an
/// edit or a reaction still reached the blocker). Group conversations are left alone: a member
/// who wants out of one leaves it (`leave_dm`).
async fn refuse_if_blocked(state: &AppState, conversation_id: &str, user_id: &str) -> Result<(), ApiError> {
    if let Some(peer) = dm_peer(state, conversation_id, user_id).await? {
        if crate::safety::pair_blocked(state, user_id, &peer).await? {
            return Err(ApiError::Forbidden);
        }
    }
    Ok(())
}

/// Leave a group conversation: the caller's participant row goes, so nothing more in it is
/// delivered to, listed for or accepted from them (audit 2026-12-03, L14: there was no way
/// out of a group). A 1:1 conversation has no leave; blocking is the way out of that.
async fn leave_dm(State(state): State<AppState>, auth: AuthUser, Path(conversation_id): Path<String>) -> Result<Json<Value>, ApiError> {
    require_dm_participant(&state, &conversation_id, &auth.user_id).await?;
    let is_group: Option<i64> = sqlx::query_scalar("SELECT is_group FROM dm_conversations WHERE id = $1").bind(&conversation_id).fetch_optional(&state.db).await?;
    if is_group != Some(1) {
        return Err(ApiError::BadRequest("only a group conversation can be left"));
    }
    sqlx::query("DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2").bind(&conversation_id).bind(&auth.user_id).execute(&state.db).await?;
    // Whoever left is out of the conversation's call at the reconciler's next look: now.
    state.voice_states.nudge();
    state.rt.publish(&format!("dm:{conversation_id}"), "dm_participant_left", json!({ "conversation_id": conversation_id, "user_id": auth.user_id }));
    Ok(Json(json!({ "success": true })))
}

pub(crate) async fn dm_peer(state: &AppState, conversation_id: &str, user_id: &str) -> Result<Option<String>, ApiError> {
    let is_group: Option<i64> = sqlx::query_scalar("SELECT is_group FROM dm_conversations WHERE id = $1")
        .bind(conversation_id)
        .fetch_optional(&state.db)
        .await?;
    if is_group != Some(0) {
        return Ok(None);
    }
    Ok(sqlx::query_scalar("SELECT user_id FROM dm_participants WHERE conversation_id = $1 AND user_id != $2 LIMIT 1")
        .bind(conversation_id)
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?)
}

/// Participants of one conversation, the caller included (the apps allow 10 in a group).
const MAX_DM_PARTICIPANTS: usize = 32;
/// Largest sealed conversation name (decoded bytes), as for the other names a server stores
/// (`structure::bounded_name`). Every conversation's name comes with the list of conversations,
/// in one answer that clients refuse whole when it is over 8 MiB.
const MAX_DM_NAME: usize = 2048;

#[derive(Deserialize)]
pub struct CreateDm {
    pub participant_ids: Vec<String>,
    pub name_ciphertext: Option<String>,
}

async fn create_dm(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateDm>,
) -> Result<Json<Value>, ApiError> {
    let mut participants: Vec<String> = req.participant_ids;
    if !participants.contains(&auth.user_id) {
        participants.push(auth.user_id.clone());
    }
    participants.sort();
    participants.dedup();
    if participants.is_empty() {
        return Err(ApiError::BadRequest("a DM needs at least one participant"));
    }
    if participants.len() > MAX_DM_PARTICIPANTS {
        return Err(ApiError::BadRequest("too many participants"));
    }

    // A single participant (only the caller) is a SELF-conversation: the channel a user's own
    // devices use to sync — provisioning + sender-key hand-off between the phone and the Mac of one
    // account. Messages still travel device-to-device over pairwise E2EE sessions; the server sees
    // one participant row and only ciphertext.
    let is_self = participants.len() == 1;
    let is_group = participants.len() > 2;

    // Block enforcement (metadata-only — user ids, never content): refuse to open a conversation
    // between any pair with a block in either direction. Applies to groups too, so a blocked user
    // can't reach their blocker by wrapping the DM in a 3-person group.
    for other in participants.iter().filter(|p| **p != auth.user_id) {
        if crate::safety::pair_blocked(&state, &auth.user_id, other).await? {
            return Err(ApiError::Forbidden);
        }
    }
    // No direct messages with bots in this version (docs/BOTS.md).
    for other in participants.iter().filter(|p| **p != auth.user_id) {
        if crate::bots::is_bot(&state, other).await? {
            return Err(ApiError::Forbidden);
        }
    }

    // Singleton reuse: a self-conversation is unique per user (exactly one participant = me); a 1:1
    // is unique per pair. Group DMs are never deduped.
    if is_self {
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT c.id FROM dm_conversations c
             WHERE c.is_group = 0
               AND (SELECT count(*) FROM dm_participants WHERE conversation_id = c.id) = 1
               AND EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id = c.id AND user_id = $1)",
        )
        .bind(&auth.user_id)
        .fetch_optional(&state.db)
        .await?;
        if let Some(id) = existing {
            return Ok(Json(json!({ "conversation_id": id, "existing": true })));
        }
    } else if !is_group {
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT c.id FROM dm_conversations c
             WHERE c.is_group = 0
               AND (SELECT count(*) FROM dm_participants WHERE conversation_id = c.id) = 2
               AND EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id = c.id AND user_id = $1)
               AND EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id = c.id AND user_id = $2)",
        )
        .bind(&participants[0])
        .bind(&participants[1])
        .fetch_optional(&state.db)
        .await?;
        if let Some(id) = existing {
            return Ok(Json(json!({ "conversation_id": id, "existing": true })));
        }
    }

    // A conversation row is not a way to reach a stranger: the caller must already know every
    // other participant — share a server with them, or have a conversation in which both have
    // written (`keydir::knows`). An unknown id and a real account the caller has no business
    // with get the same answer, so this does not enumerate accounts either.
    for user in participants.iter().filter(|p| **p != auth.user_id) {
        if !crate::keydir::knows(&state, &auth.user_id, user).await? {
            return Err(ApiError::NotFound);
        }
    }
    let name = req.name_ciphertext.as_deref().map(b64_decode).transpose()?;
    if let Some(name) = &name {
        if name.len() > MAX_DM_NAME {
            return Err(ApiError::BadRequest("conversation name too long"));
        }
        crate::storage::charge(&state, &auth.user_id, name.len()).await?;
    }
    // Counted only when a row is actually created (re-opening an existing one is free).
    state.limiter.check(&format!("dm_create:{}", auth.user_id), DMS_PER_HOUR, crate::limiter::HOUR)?;

    let id = new_id();
    let now = now_ms();
    let mut tx = crate::state::begin_write(&state.db).await?;
    sqlx::query(
        "INSERT INTO dm_conversations (id, is_group, name_ciphertext, owner_id, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&id)
    .bind(is_group as i64)
    .bind(name)
    .bind(is_group.then_some(&auth.user_id))
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    for user in &participants {
        sqlx::query("INSERT INTO dm_participants (id, conversation_id, user_id, created_at) VALUES ($1, $2, $3, $4)")
            .bind(new_id())
            .bind(&id)
            .bind(user)
            .bind(now)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({ "conversation_id": id })))
}

async fn list_dms(State(state): State<AppState>, auth: AuthUser) -> Result<Json<Value>, ApiError> {
    let rows: Vec<(String, i64, Option<Vec<u8>>, i64)> = sqlx::query_as(
        // (A name stored before there was a limit is not served.)
        "SELECT c.id, c.is_group, CASE WHEN length(c.name_ciphertext) <= $1 THEN c.name_ciphertext END, c.updated_at
         FROM dm_conversations c JOIN dm_participants p ON p.conversation_id = c.id
         WHERE p.user_id = $2 ORDER BY c.updated_at DESC",
    )
    .bind(MAX_DM_NAME as i64)
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await?;
    let mut conversations = Vec::with_capacity(rows.len());
    for (id, is_group, name, updated_at) in rows {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT dp.user_id, p.username FROM dm_participants dp JOIN profiles p ON p.id = dp.user_id WHERE dp.conversation_id = $1 ORDER BY dp.user_id",
        )
        .bind(&id)
        .fetch_all(&state.db)
        .await?;
        let participants: Vec<&str> = rows.iter().map(|(u, _)| u.as_str()).collect();
        // Usernames ride along so a device that did not start the conversation can label it.
        let names: serde_json::Map<String, Value> = rows.iter().map(|(u, n)| (u.clone(), json!(n))).collect();
        conversations.push(json!({
            "conversation_id": id,
            "participant_names": names,
            "is_group": is_group == 1,
            "name_ciphertext": name.map(|n| B64.encode(n)),
            "participants": participants,
            "updated_at": updated_at,
        }));
    }
    Ok(Json(json!({ "conversations": conversations })))
}

async fn send_dm(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(conversation_id): Path<String>,
    Json(req): Json<SendMessage>,
) -> Result<Json<Value>, ApiError> {
    state.limiter.check(&format!("msg_send:{}", auth.user_id), SENDS_PER_MINUTE, crate::limiter::MINUTE)?;
    require_dm_participant(&state, &conversation_id, &auth.user_id).await?;
    // Block enforcement on existing 1:1 conversations: if the other participant has blocked the
    // sender (or vice versa), the relay refuses the send. Keys on user ids only — the envelope
    // stays opaque. Group DMs are left alone (a member who wants out of a group can leave it).
    if let Some(peer) = dm_peer(&state, &conversation_id, &auth.user_id).await? {
        if crate::safety::pair_blocked(&state, &auth.user_id, &peer).await? {
            return Err(ApiError::Forbidden);
        }
        // A row left over from before conversations needed a relationship (or from a server
        // the two no longer share) is not a licence to keep writing to a stranger.
        if !crate::keydir::knows(&state, &auth.user_id, &peer).await? {
            return Err(ApiError::Forbidden);
        }
    }
    let ciphertext = message_ciphertext(&req.ciphertext)?;
    let mentions = checked_refs(&req)?;
    crate::storage::charge(&state, &auth.user_id, ciphertext.len() + mentions.as_ref().map_or(0, String::len)).await?;
    let id = new_id();
    let now = now_ms();
    let mut tx = crate::state::begin_write(&state.db).await?;
    sqlx::query(
        "INSERT INTO dm_messages (id, conversation_id, author_id, author_device_id, ciphertext, reply_to_id, mention_user_ids, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&id)
    .bind(&conversation_id)
    .bind(&auth.user_id)
    .bind(&req.author_device_id)
    .bind(&ciphertext)
    .bind(&req.reply_to_id)
    .bind(&mentions)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE dm_conversations SET updated_at = $1 WHERE id = $2")
        .bind(now)
        .bind(&conversation_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    state.rt.publish(
        &dm_topic(&conversation_id),
        "message",
        json!({
            "message_id": id,
            "conversation_id": conversation_id,
            "author_id": auth.user_id,
            "author_device_id": req.author_device_id,
            "ciphertext": req.ciphertext,
            "reply_to_id": req.reply_to_id,
            "created_at": now,
        }),
    );
    dispatch_push(&state, &format!("dm:{conversation_id}"), &id, &auth.user_id, PushScope::Dm(&conversation_id)).await;
    Ok(Json(json!({ "message_id": id, "created_at": now })))
}

async fn list_dm_messages(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(conversation_id): Path<String>,
    Query(page): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let read = format!("msg_page_bytes:{}", auth.user_id);
    let read = state.limiter.reserve(read, PAGE_BYTES as u32, PAGE_BYTES_PER_MINUTE, crate::limiter::MINUTE)?;
    require_dm_participant(&state, &conversation_id, &auth.user_id).await?;
    let limit = page.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let before = page.before.unwrap_or(i64::MAX);
    // (One snapshot: a message sent in between pushed the oldest one off the page.)
    let mut db = crate::state::begin_snapshot(&state.db).await?;
    let (ids, left_out) =
        page_ids(&mut db, "dm_messages", "conversation_id", &conversation_id, "created_at < $2 ORDER BY created_at DESC, id DESC", before, limit).await?;
    #[cfg(test)]
    mid_page(&state).await;
    // (The same rows from the top: as many of them as fit.)
    let limit = ids.len() as i64;
    let rows: Vec<(String, Option<String>, Option<String>, Vec<u8>, i64, Option<String>, Option<i64>, Option<String>, i64, i64)> =
        sqlx::query_as(
            "SELECT id, author_id, author_device_id, ciphertext, is_edited, reply_to_id, deleted_at, mention_user_ids, created_at, updated_at
             FROM dm_messages WHERE conversation_id = $1 AND created_at < $2
             ORDER BY created_at DESC, id DESC LIMIT $3",
        )
        .bind(&conversation_id)
        .bind(before)
        .bind(limit)
        .fetch_all(&mut *db)
        .await?;
    db.commit().await?;
    let mut messages: Vec<Value> = rows
        .into_iter()
        .map(|(id, author_id, author_device_id, ciphertext, is_edited, reply_to_id, deleted_at, mentions, created_at, updated_at)| {
            json!({
                "message_id": id,
                "author_id": author_id,
                "author_device_id": author_device_id,
                "ciphertext": B64.encode(ciphertext),
                "is_edited": is_edited == 1,
                "reply_to_id": reply_to_id,
                "deleted_at": deleted_at,
                "mention_user_ids": mentions.and_then(|m| serde_json::from_str::<Value>(&m).ok()),
                "created_at": created_at,
                "updated_at": updated_at,
            })
        })
        .collect();
    let (cut, _, bytes) = cut_page(&mut messages);
    let more = cut || left_out;
    read.used(bytes);
    Ok(Json(json!({ "messages": messages, "more": more })))
}

/// Resolve a DM message to (conversation_id, author_id).
async fn dm_message_meta(state: &AppState, message_id: &str) -> Result<(String, Option<String>), ApiError> {
    sqlx::query_as("SELECT conversation_id, author_id FROM dm_messages WHERE id = $1 AND deleted_at IS NULL")
        .bind(message_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound)
}

async fn edit_dm(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
    Json(req): Json<EditMessage>,
) -> Result<Json<Value>, ApiError> {
    let (conversation_id, author) = dm_message_meta(&state, &message_id).await?;
    if author.as_deref() != Some(auth.user_id.as_str()) {
        return Err(ApiError::Forbidden);
    }
    // Still in the conversation, and not blocked in it.
    require_dm_participant(&state, &conversation_id, &auth.user_id).await?;
    refuse_if_blocked(&state, &conversation_id, &auth.user_id).await?;
    state.limiter.check(&format!("msg_send:{}", auth.user_id), SENDS_PER_MINUTE, crate::limiter::MINUTE)?;
    let ciphertext = message_ciphertext(&req.ciphertext)?;
    crate::storage::charge(&state, &auth.user_id, ciphertext.len()).await?;
    sqlx::query("UPDATE dm_messages SET ciphertext = $1, is_edited = 1, updated_at = $2 WHERE id = $3 AND deleted_at IS NULL")
        .bind(&ciphertext)
        .bind(now_ms())
        .bind(&message_id)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "success": true })))
}

async fn delete_dm(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (_, author) = dm_message_meta(&state, &message_id).await?;
    // DMs have no moderators: only the author may delete.
    if author.as_deref() != Some(auth.user_id.as_str()) {
        return Err(ApiError::Forbidden);
    }
    sqlx::query("UPDATE dm_messages SET ciphertext = $1, mention_user_ids = NULL, deleted_at = $2, updated_at = $3 WHERE id = $4")
        .bind(Vec::<u8>::new())
        .bind(now_ms())
        .bind(now_ms())
        .bind(&message_id)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "success": true })))
}

async fn add_dm_reaction(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(message_id): Path<String>,
    Json(req): Json<AddReaction>,
) -> Result<Json<Value>, ApiError> {
    let (conversation_id, _) = dm_message_meta(&state, &message_id).await?;
    require_dm_participant(&state, &conversation_id, &auth.user_id).await?;
    refuse_if_blocked(&state, &conversation_id, &auth.user_id).await?;
    let emoji = checked_reaction(&state, &auth.user_id, &req).await?;
    let insert = sqlx::query(
        "INSERT INTO dm_reactions (id, dm_message_id, user_id, emoji_hash, emoji_ciphertext, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(new_id())
    .bind(&message_id)
    .bind(&auth.user_id)
    .bind(&req.emoji_hash)
    .bind(&emoji)
    .bind(now_ms())
    .execute(&state.db)
    .await;
    match insert {
        Ok(_) => Ok(Json(json!({ "success": true }))),
        Err(e) => match ApiError::from(e) {
            ApiError::Conflict(_) => Ok(Json(json!({ "success": true, "already_reacted": true }))),
            other => Err(other),
        },
    }
}

async fn remove_dm_reaction(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((message_id, emoji_hash)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    sqlx::query("DELETE FROM dm_reactions WHERE dm_message_id = $1 AND user_id = $2 AND emoji_hash = $3")
        .bind(&message_id)
        .bind(&auth.user_id)
        .bind(&emoji_hash)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "success": true })))
}

// ---- read states ----

#[derive(Deserialize)]
pub struct PutReadState {
    pub last_read_message_id: Option<String>,
    #[serde(default)]
    pub mention_count: i64,
}

async fn put_read_state(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<PutReadState>,
) -> Result<Json<Value>, ApiError> {
    require_channel_permission(&state, &channel_id, &auth.user_id, perms::READ_MESSAGES).await?;
    sqlx::query(
        "INSERT INTO read_states (id, user_id, channel_id, last_read_message_id, mention_count, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (user_id, channel_id) DO UPDATE SET last_read_message_id = excluded.last_read_message_id,
             mention_count = excluded.mention_count, updated_at = excluded.updated_at",
    )
    .bind(new_id())
    .bind(&auth.user_id)
    .bind(&channel_id)
    .bind(&req.last_read_message_id)
    .bind(req.mention_count)
    .bind(now_ms())
    .execute(&state.db)
    .await?;
    Ok(Json(json!({ "success": true })))
}
