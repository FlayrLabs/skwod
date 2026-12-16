//! 0.58: pinned messages (docs/THREADS-PINS-REPLIES.md "Pinned messages").
//!
//! A pin is a message id on the host: `(channel_id, message_id, pinned_by, pinned_at)`. The host
//! learns which messages are pinned in a channel, by whom and when; never what they say (the
//! client shows a pinned message only if it opens, in that channel, under its own sealed id).
//!
//! Every route needs **Read Messages in that channel** — pins of a private channel never reach a
//! member it keeps out, and a moderator acts only on what they can read — and pinning or
//! unpinning also needs **Manage Messages** there. At most [`MAX_PINS`] per channel. Changes
//! are announced as `pins_changed { channel_id }` on the channel's topic, which is delivered to
//! its readers only (`ws::may_subscribe`, re-checked per delivery).

// Row-shaped tuples from sqlx look "complex" to clippy but are the idiomatic untyped-query form.
#![allow(clippy::type_complexity)]

use axum::extract::{Path, State};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::perms;
use crate::state::{now_ms, AppState};
use crate::structure::{channel_server, effective_permissions};

/// Pins a channel holds, at most.
pub const MAX_PINS: i64 = 50;
/// Pin and unpin requests per member per minute.
const PIN_CHANGES_PER_MINUTE: u32 = 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/channels/:channel_id/pins", get(list_pins))
        .route("/channels/:channel_id/pins/:message_id", put(pin).delete(unpin))
}

/// Read Messages in `channel_id`, plus `extra` (0 for none). `NotFound` for no such channel,
/// `Forbidden` for a non-member or a missing permission.
async fn require_reader(state: &AppState, channel_id: &str, user_id: &str, extra: i64) -> Result<(), ApiError> {
    let server_id = channel_server(state, channel_id).await?;
    let p = effective_permissions(state, &server_id, user_id, Some(channel_id)).await?;
    if perms::has_permission(p, perms::READ_MESSAGES) && perms::has_permission(p, extra) {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

fn announce(state: &AppState, channel_id: &str) {
    state.rt.publish(&crate::rt::channel_topic(channel_id), "pins_changed", json!({ "channel_id": channel_id }));
}

/// `GET /api/channels/:id/pins`: the live pinned messages of a channel, newest pin first:
/// message id, who pinned it and when (the host's record), and the message's author and time
/// (so a client that does not hold it can page back to it). No ciphertext: a client shows only
/// what it opened itself.
async fn list_pins(State(state): State<AppState>, auth: AuthUser, Path(channel_id): Path<String>) -> Result<Json<Value>, ApiError> {
    require_reader(&state, &channel_id, &auth.user_id, 0).await?;
    let rows: Vec<(String, Option<String>, i64, Option<String>, i64)> = sqlx::query_as(
        "SELECT p.message_id, p.pinned_by, p.pinned_at, m.author_id, m.created_at
           FROM channel_pins p JOIN messages m ON m.id = p.message_id AND m.channel_id = p.channel_id
          WHERE p.channel_id = $1 AND m.deleted_at IS NULL
          ORDER BY p.pinned_at DESC, p.message_id LIMIT $2",
    )
    .bind(&channel_id)
    .bind(MAX_PINS)
    .fetch_all(&state.db)
    .await?;
    let pins: Vec<Value> = rows
        .into_iter()
        .map(|(message_id, pinned_by, pinned_at, author_id, created_at)| {
            json!({ "message_id": message_id, "pinned_by": pinned_by, "pinned_at": pinned_at, "author_id": author_id, "created_at": created_at })
        })
        .collect();
    Ok(Json(json!({ "pins": pins, "max_pins": MAX_PINS })))
}

/// `PUT /api/channels/:id/pins/:message_id`: pin a live message OF THIS CHANNEL. Pinning one that
/// is already pinned changes nothing. The 51st is refused (409).
async fn pin(State(state): State<AppState>, auth: AuthUser, Path((channel_id, message_id)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    require_reader(&state, &channel_id, &auth.user_id, perms::MANAGE_MESSAGES).await?;
    state.limiter.check(&format!("pins:{}", auth.user_id), PIN_CHANGES_PER_MINUTE, crate::limiter::MINUTE)?;
    let mut tx = crate::state::begin_write(&state.db).await?;
    // Serializes pins of one channel on PostgreSQL (a row lock on the channel); SQLite already
    // holds the write lock. So the count below and the insert cannot race past the cap.
    sqlx::query("UPDATE channels SET updated_at = updated_at WHERE id = $1").bind(&channel_id).execute(&mut *tx).await?;
    let live: Option<String> = sqlx::query_scalar("SELECT id FROM messages WHERE id = $1 AND channel_id = $2 AND deleted_at IS NULL")
        .bind(&message_id)
        .bind(&channel_id)
        .fetch_optional(&mut *tx)
        .await?;
    if live.is_none() {
        return Err(ApiError::NotFound);
    }
    let already: Option<i64> = sqlx::query_scalar("SELECT pinned_at FROM channel_pins WHERE channel_id = $1 AND message_id = $2")
        .bind(&channel_id)
        .bind(&message_id)
        .fetch_optional(&mut *tx)
        .await?;
    if already.is_some() {
        return Ok(Json(json!({ "success": true, "changed": false })));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM channel_pins WHERE channel_id = $1").bind(&channel_id).fetch_one(&mut *tx).await?;
    if count >= MAX_PINS {
        return Err(ApiError::Conflict("this channel already has 50 pinned messages; unpin one first"));
    }
    sqlx::query("INSERT INTO channel_pins (channel_id, message_id, pinned_by, pinned_at) VALUES ($1, $2, $3, $4)")
        .bind(&channel_id)
        .bind(&message_id)
        .bind(&auth.user_id)
        .bind(now_ms())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    announce(&state, &channel_id);
    Ok(Json(json!({ "success": true, "changed": true })))
}

/// `DELETE /api/channels/:id/pins/:message_id`: unpin. Unpinning what is not pinned changes nothing.
async fn unpin(State(state): State<AppState>, auth: AuthUser, Path((channel_id, message_id)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    require_reader(&state, &channel_id, &auth.user_id, perms::MANAGE_MESSAGES).await?;
    state.limiter.check(&format!("pins:{}", auth.user_id), PIN_CHANGES_PER_MINUTE, crate::limiter::MINUTE)?;
    let gone = sqlx::query("DELETE FROM channel_pins WHERE channel_id = $1 AND message_id = $2").bind(&channel_id).bind(&message_id).execute(&state.db).await?.rows_affected();
    if gone > 0 {
        announce(&state, &channel_id);
    }
    Ok(Json(json!({ "success": true, "changed": gone > 0 })))
}

/// A message was deleted (tombstoned, so nothing cascades): unpin it, in the deleting
/// transaction. Returns whether it was pinned (the caller announces after committing).
pub(crate) async fn unpin_deleted(tx: &mut sqlx::Transaction<'_, sqlx::Any>, message_id: &str) -> Result<bool, ApiError> {
    Ok(sqlx::query("DELETE FROM channel_pins WHERE message_id = $1").bind(message_id).execute(&mut **tx).await?.rows_affected() > 0)
}

/// After [`unpin_deleted`] committed.
pub(crate) fn announce_unpinned(state: &AppState, channel_id: &str) {
    announce(state, channel_id);
}
