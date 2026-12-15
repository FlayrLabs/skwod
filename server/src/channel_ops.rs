//! 0.58: renaming and deleting channels (docs/CHANNEL-RENAME-DELETE.md), and the owner
//! statements a deletion carries (docs/RETENTION.md "Owner statements").
//!
//! - **Rename** keeps the existing gate (Manage Channels, `structure::update_channel`) and adds a
//!   second, bound name column: `name_v2_ciphertext`, sealed by the client under the space key
//!   with an AAD naming the server and the channel. The host stores and serves it; it cannot
//!   read it, and it can no longer move one channel's name onto another unnoticed.
//! - **Delete** is the skwod OWNER's alone (not a permission: Administrator is not enough, the
//!   owner's decision for 0.58), needs a fresh device proof (op `delete-channel`) over the exact
//!   owner statement it carries, from the session bound to the device that signed the statement,
//!   and takes the channel's messages, reactions, attachment links, unreferenced blob files,
//!   pins and overrides with it (sender keys are relayed through the sealed mailbox only, so the
//!   host keeps no per-channel key rows: migration 0008 dropped `sender_key_distributions`).
//!   Devices act on the STATEMENT (checked against the owner they pinned), never on the host's
//!   word that a channel is gone.
//! - **Statements** are stored per (server, kind, object), newest `seq` wins, and served to
//!   members.

// Row-shaped tuples from sqlx look "complex" to clippy but are the idiomatic untyped-query form.
#![allow(clippy::type_complexity)]

use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use skwod_crypto::link::{self, OwnerStatement};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::{now_ms, AppState};

/// Device-signed op name of a channel deletion.
pub(crate) const DELETE_CHANNEL_OP: &str = "delete-channel";
/// How far ahead of the host's clock a statement may be dated.
const STATEMENT_SKEW_MS: i64 = 10 * 60 * 1000;
/// Statements served per request, at most (newest first).
const MAX_SERVED_STATEMENTS: i64 = 1000;

pub fn routes() -> Router<AppState> {
    Router::new().route("/servers/:server_id/statements", get(list_statements))
}

// ---- rename ----

/// `PATCH /api/channels/:id` with `name_v2_ciphertext`: store the bound name. The caller has
/// already passed the route's Manage Channels gate.
pub(crate) async fn store_bound_name(state: &AppState, channel_id: &str, sealed_b64: &str, now: i64) -> Result<(), ApiError> {
    let sealed = bounded_sealed_name(sealed_b64)?;
    sqlx::query("UPDATE channels SET name_v2_ciphertext = $1, updated_at = $2 WHERE id = $3")
        .bind(sealed)
        .bind(now)
        .bind(channel_id)
        .execute(&state.db)
        .await?;
    Ok(())
}

/// A sealed channel name (legacy or bound): non-empty, at most [`crate::structure::MAX_NAME_CIPHERTEXT`]
/// bytes once decoded.
pub(crate) fn bounded_sealed_name(b64: &str) -> Result<Vec<u8>, ApiError> {
    if b64.len() > crate::structure::MAX_NAME_CIPHERTEXT * 2 {
        return Err(ApiError::BadRequest("channel name ciphertext too large"));
    }
    let bytes = B64.decode(b64).map_err(|_| ApiError::BadRequest("invalid base64"))?;
    if bytes.is_empty() || bytes.len() > crate::structure::MAX_NAME_CIPHERTEXT {
        return Err(ApiError::BadRequest("channel name ciphertext must be 1..=2048 bytes"));
    }
    Ok(bytes)
}

/// `GET /api/servers/:id/channels`: add each channel's bound name (`name_v2_ciphertext`, or
/// null) to the listing built by `structure::list_channels`. Older apps ignore the field.
pub(crate) async fn with_bound_names(state: &AppState, server_id: &str, mut channels: Vec<Value>) -> Result<Vec<Value>, ApiError> {
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT id, name_v2_ciphertext FROM channels WHERE server_id = $1 AND name_v2_ciphertext IS NOT NULL")
        .bind(server_id)
        .fetch_all(&state.db)
        .await?;
    let bound: std::collections::HashMap<String, Vec<u8>> = rows.into_iter().collect();
    for c in &mut channels {
        let id = c["channel_id"].as_str().unwrap_or_default().to_string();
        c["name_v2_ciphertext"] = bound.get(&id).map_or(Value::Null, |b| Value::String(B64.encode(b)));
    }
    Ok(channels)
}

// ---- owner statements ----

/// An owner statement as it travels (JSON).
#[derive(Deserialize)]
pub struct StatementWire {
    pub v: u8,
    pub kind: String,
    pub server_id: String,
    pub object: String,
    pub body: String,
    pub seq: u64,
    pub at: i64,
    pub device_id: String,
    /// base64 XEdDSA signature by `device_id`'s identity key.
    pub signature: String,
    /// Optional base64 ML-DSA co-signature of the same bytes (`pq_identity.rs`).
    pub pq_signature: Option<String>,
}

impl StatementWire {
    pub(crate) fn parse(&self) -> Result<(OwnerStatement, Vec<u8>), ApiError> {
        let st = OwnerStatement {
            v: self.v,
            kind: self.kind.clone(),
            server_id: self.server_id.clone(),
            object: self.object.clone(),
            body: self.body.clone(),
            seq: self.seq,
            at: self.at,
            device_id: self.device_id.clone(),
        };
        if !st.well_formed() || i64::try_from(st.seq).is_err() {
            return Err(ApiError::BadRequest("malformed owner statement"));
        }
        if self.signature.len() > 200 {
            return Err(ApiError::BadRequest("malformed owner statement"));
        }
        let signature = B64.decode(&self.signature).map_err(|_| ApiError::BadRequest("malformed owner statement"))?;
        Ok((st, signature))
    }
}

fn statement_json(row: (String, String, String, i64, String, i64, String, Vec<u8>, Option<Vec<u8>>)) -> Value {
    let (server_id, kind, object, seq, body, at, device_id, signature, pq_signature) = row;
    let mut out = json!({
        "v": link::OWNER_STATEMENT_V1,
        "server_id": server_id,
        "kind": kind,
        "object": object,
        "seq": seq,
        "body": body,
        "at": at,
        "device_id": device_id,
        "signature": B64.encode(signature),
    });
    crate::pq_identity::put_b64(&mut out, "pq_signature", pq_signature.as_deref());
    out
}

#[derive(Deserialize)]
pub struct StatementQuery {
    pub kind: Option<String>,
}

/// `GET /api/servers/:id/statements[?kind=…]`: the stored owner statements of a skwod, for its
/// members (the owner included). Clients check every one against the owner they pinned; the
/// host's own check at storing time is not relied on.
async fn list_statements(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(server_id): Path<String>,
    Query(q): Query<StatementQuery>,
) -> Result<Json<Value>, ApiError> {
    // Errors `Forbidden` for a non-member, `NotFound` for no such server.
    crate::structure::effective_permissions(&state, &server_id, &auth.user_id, None).await?;
    let rows: Vec<(String, String, String, i64, String, i64, String, Vec<u8>, Option<Vec<u8>>)> = match q.kind.as_deref() {
        Some(kind) => {
            sqlx::query_as(
                "SELECT server_id, kind, object, seq, body, at, device_id, signature, pq_signature FROM owner_statements
                 WHERE server_id = $1 AND kind = $2 ORDER BY stored_at DESC, object LIMIT $3",
            )
            .bind(&server_id)
            .bind(kind)
            .bind(MAX_SERVED_STATEMENTS)
            .fetch_all(&state.db)
            .await?
        }
        None => {
            sqlx::query_as(
                "SELECT server_id, kind, object, seq, body, at, device_id, signature, pq_signature FROM owner_statements
                 WHERE server_id = $1 ORDER BY stored_at DESC, kind, object LIMIT $2",
            )
            .bind(&server_id)
            .bind(MAX_SERVED_STATEMENTS)
            .fetch_all(&state.db)
            .await?
        }
    };
    Ok(Json(json!({ "statements": rows.into_iter().map(statement_json).collect::<Vec<_>>() })))
}

// ---- delete ----

#[derive(Deserialize)]
pub struct DeleteChannel {
    pub statement: StatementWire,
}

/// `DELETE /api/channels/:id` (called from `structure::delete_channel`, whose route it is).
///
/// Refused unless: the caller is the skwod's owner; the body carries a `channel-delete` owner
/// statement for exactly this server and channel, signed by one of the owner's current devices;
/// the request carries a fresh device proof (op [`DELETE_CHANNEL_OP`], target the channel, payload
/// the statement's signed bytes) by that SAME device, from a session bound to it; and the
/// channel is neither the skwod's feed channel nor its last text channel. An older app's bare
/// `DELETE` (no statement, no proof) is refused.
pub(crate) async fn delete_channel(state: &AppState, auth: &AuthUser, headers: &axum::http::HeaderMap, channel_id: &str, body: Option<DeleteChannel>) -> Result<Json<Value>, ApiError> {
    let row: Option<(String, String, Option<String>, String)> =
        sqlx::query_as("SELECT c.server_id, s.owner_id, c.purpose, c.type FROM channels c JOIN servers s ON s.id = c.server_id WHERE c.id = $1")
            .bind(channel_id)
            .fetch_optional(&state.db)
            .await?;
    let (server_id, owner, purpose, kind) = row.ok_or(ApiError::NotFound)?;
    // Owner only — deliberately NOT a permission (an Administrator cannot delete a channel).
    if owner != auth.user_id {
        return Err(ApiError::Forbidden);
    }
    let req = body.ok_or(ApiError::UpgradeRequired("update Skwod to delete channels"))?;
    let (statement, signature) = req.statement.parse()?;
    if statement.kind != link::STATEMENT_CHANNEL_DELETE || statement.server_id != server_id || statement.object != channel_id {
        return Err(ApiError::BadRequest("the statement is not for this channel"));
    }
    if link::parse_channel_delete_body(&statement.body).is_none() || statement.at > now_ms() + STATEMENT_SKEW_MS {
        return Err(ApiError::BadRequest("malformed owner statement"));
    }
    // A device, not a token: the proof covers the statement's exact bytes, and the device that
    // proved is the device that signed the statement.
    let signer = crate::keydir::device_authority(state, auth, headers, DELETE_CHANNEL_OP, channel_id, &statement.message()).await?;
    if signer != statement.device_id {
        return Err(ApiError::Forbidden);
    }
    let identity: Option<Vec<u8>> = sqlx::query_scalar("SELECT identity_key FROM user_devices WHERE user_id = $1 AND device_id = $2")
        .bind(&owner)
        .bind(&statement.device_id)
        .fetch_optional(&state.db)
        .await?;
    let identity = identity.filter(|ik| statement.verify(ik, &signature)).ok_or(ApiError::BadRequest("bad owner statement signature"))?;
    let pq_signature = crate::pq_identity::device_cosign(state, &owner, &statement.device_id, &identity, &statement.message(), req.statement.pq_signature.as_deref()).await?;
    if purpose.as_deref() == Some("feed") {
        return Err(ApiError::Conflict("the skwod's feed channel can't be deleted"));
    }
    if kind != "voice" {
        let text_channels: i64 = sqlx::query_scalar("SELECT count(*) FROM channels WHERE server_id = $1 AND type <> 'voice' AND purpose IS NULL")
            .bind(&server_id)
            .fetch_one(&state.db)
            .await?;
        if text_channels <= 1 {
            return Err(ApiError::Conflict("a skwod keeps at least one text channel"));
        }
    }

    let mut tx = crate::state::begin_write(&state.db).await?;
    // Blob files only this channel's messages refer to (anything linked elsewhere — another
    // channel, a DM, a story, a feed post, a download token — is kept).
    let blobs: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT a.storage_path FROM message_attachments a
           JOIN messages m ON m.id = a.message_id
           JOIN blobs b ON b.id = a.storage_path
          WHERE m.channel_id = $1 AND b.token_hash IS NULL
            AND NOT EXISTS (SELECT 1 FROM message_attachments o JOIN messages om ON om.id = o.message_id
                             WHERE o.storage_path = a.storage_path AND om.channel_id <> $1)
            AND NOT EXISTS (SELECT 1 FROM dm_attachments d WHERE d.storage_path = a.storage_path)
            AND NOT EXISTS (SELECT 1 FROM story_media sm WHERE sm.storage_path = a.storage_path)
            AND NOT EXISTS (SELECT 1 FROM feed_posts fp WHERE fp.storage_path = a.storage_path)",
    )
    .bind(channel_id)
    .fetch_all(&mut *tx)
    .await?;
    // Messages (and with them attachments, link previews, reactions and pins), overrides, read
    // states, notification settings, canvas and chess state all cascade with the channel.
    sqlx::query("DELETE FROM channels WHERE id = $1").bind(channel_id).execute(&mut *tx).await?;
    for blob in &blobs {
        sqlx::query("DELETE FROM blobs WHERE id = $1").bind(blob).execute(&mut *tx).await?;
    }
    // Newest wins: a statement never replaces one with a higher or equal seq.
    sqlx::query(
        "INSERT INTO owner_statements (server_id, kind, object, seq, body, at, device_id, signature, stored_at, pq_signature)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (server_id, kind, object) DO UPDATE SET
           seq = excluded.seq, body = excluded.body, at = excluded.at, device_id = excluded.device_id,
           signature = excluded.signature, stored_at = excluded.stored_at, pq_signature = excluded.pq_signature
         WHERE owner_statements.seq < excluded.seq",
    )
    .bind(&statement.server_id)
    .bind(&statement.kind)
    .bind(&statement.object)
    .bind(statement.seq as i64)
    .bind(&statement.body)
    .bind(statement.at)
    .bind(&statement.device_id)
    .bind(&signature)
    .bind(now_ms())
    .bind(pq_signature)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    crate::blobs::remove_files(state, &blobs);
    // Members re-list (`channels_changed`), and fetch the statement (`channel_deleted`). Both go
    // to the server's members only; a private channel's id was already in every member's list.
    let topic = crate::rt::server_topic(&server_id);
    state.rt.publish(&topic, "channels_changed", json!({ "server_id": server_id }));
    state.rt.publish(&topic, "channel_deleted", json!({ "server_id": server_id, "channel_id": channel_id }));
    Ok(Json(json!({ "success": true, "removed_blobs": blobs.len() })))
}
