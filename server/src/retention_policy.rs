//! 0.58: message retention set by the skwod's owner (docs/RETENTION.md).
//!
//! - **The policy is an owner statement** (`kind: "retention"`, `object: ""`, body
//!   `{"max_age_ms":N}` with N one of [`link::RETENTION_CHOICES_MS`]; 0 is Off). It is set
//!   with `PUT /api/servers/:id/retention` by the skwod's OWNER only (not a permission:
//!   Administrator and Manage Server are not enough), with a fresh device proof (op
//!   [`RETENTION_OP`]) over the statement's exact signed bytes, from the session bound to the
//!   very device that signed the statement. Newest `seq` wins; an older or equal one is refused.
//! - **The host enforces it** on its own copy: [`sweep`] (every retention pass, and once at
//!   once when a policy is set) hard-deletes the skwod's channel messages (feed included) older
//!   than the period, in batches, with their attachment links, reactions, link previews and pins
//!   (all cascade) and the blob files nothing else references.
//! - **Devices obey the statement, not the host**: each checks it against the owner it pinned
//!   and deletes by when IT first stored a row (`docs/RETENTION.md` "What a device does"). This
//!   file is only the host's half.

// Row-shaped tuples from sqlx look "complex" to clippy but are the idiomatic untyped-query form.
#![allow(clippy::type_complexity)]

use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use skwod_crypto::link;

use crate::auth::AuthUser;
use crate::channel_ops::StatementWire;
use crate::error::ApiError;
use crate::state::{now_ms, AppState};

/// Device-signed op name of setting a retention policy.
pub(crate) const RETENTION_OP: &str = "retention-policy";
/// How far ahead of the host's clock a statement may be dated.
const STATEMENT_SKEW_MS: i64 = 10 * 60 * 1000;
/// Messages deleted per skwod per sweep, at most, so a first run on a large skwod never holds
/// the write lock for long. The rest go on the next passes (every 5 minutes).
pub(crate) const SWEEP_BATCH: i64 = 500;
/// Batches per skwod in one sweep, at most.
const SWEEP_BATCHES: usize = 4;

pub fn routes() -> Router<AppState> {
    Router::new().route("/servers/:server_id/retention", get(get_retention).put(put_retention))
}

#[derive(Deserialize)]
pub struct PutRetention {
    pub statement: StatementWire,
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

/// `GET /api/servers/:id/retention`: the skwod's retention statement as signed, or
/// `{"statement": null}`. Members only (any member: everyone's device obeys it).
async fn get_retention(State(state): State<AppState>, auth: AuthUser, Path(server_id): Path<String>) -> Result<Json<Value>, ApiError> {
    // `Forbidden` for a non-member, `NotFound` for no such server.
    crate::structure::effective_permissions(&state, &server_id, &auth.user_id, None).await?;
    let row: Option<(String, String, String, i64, String, i64, String, Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT server_id, kind, object, seq, body, at, device_id, signature, pq_signature FROM owner_statements
          WHERE server_id = $1 AND kind = $2 AND object = ''",
    )
    .bind(&server_id)
    .bind(link::STATEMENT_RETENTION)
    .fetch_optional(&state.db)
    .await?;
    Ok(Json(json!({ "statement": row.map(statement_json) })))
}

/// `PUT /api/servers/:id/retention` with `{"statement": …}`.
///
/// Refused unless: the caller is the skwod's owner; the statement is a well-formed `retention`
/// statement for exactly this skwod with an empty object and a canonical body naming one of the
/// allowed periods, not dated more than 10 minutes ahead; it is signed by one of the owner's
/// current devices; the request carries a fresh device proof (op [`RETENTION_OP`], target the
/// skwod, payload the statement's signed bytes) by that SAME device from a session bound to it;
/// and its `seq` is above the stored one (409 otherwise).
async fn put_retention(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: axum::http::HeaderMap,
    Path(server_id): Path<String>,
    Json(req): Json<PutRetention>,
) -> Result<Json<Value>, ApiError> {
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM servers WHERE id = $1").bind(&server_id).fetch_optional(&state.db).await?;
    let owner = owner.ok_or(ApiError::NotFound)?;
    // Owner only — deliberately NOT a permission.
    if owner != auth.user_id {
        return Err(ApiError::Forbidden);
    }
    let (statement, signature) = req.statement.parse()?;
    if statement.kind != link::STATEMENT_RETENTION || statement.server_id != server_id || !statement.object.is_empty() {
        return Err(ApiError::BadRequest("the statement is not this skwod's retention policy"));
    }
    let Some(max_age_ms) = link::parse_retention_body(&statement.body) else {
        return Err(ApiError::BadRequest("malformed owner statement"));
    };
    if statement.at > now_ms() + STATEMENT_SKEW_MS {
        return Err(ApiError::BadRequest("malformed owner statement"));
    }
    let signer = crate::keydir::device_authority(&state, &auth, &headers, RETENTION_OP, &server_id, &statement.message()).await?;
    if signer != statement.device_id {
        return Err(ApiError::Forbidden);
    }
    let identity: Option<Vec<u8>> = sqlx::query_scalar("SELECT identity_key FROM user_devices WHERE user_id = $1 AND device_id = $2")
        .bind(&owner)
        .bind(&statement.device_id)
        .fetch_optional(&state.db)
        .await?;
    let identity = identity.filter(|ik| statement.verify(ik, &signature)).ok_or(ApiError::BadRequest("bad owner statement signature"))?;
    let pq_signature = crate::pq_identity::device_cosign(&state, &owner, &statement.device_id, &identity, &statement.message(), req.statement.pq_signature.as_deref()).await?;
    // Newest wins: a statement never replaces one with a higher or equal seq.
    let stored = sqlx::query(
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
    .execute(&state.db)
    .await?
    .rows_affected();
    if stored == 0 {
        return Err(ApiError::Conflict("a newer retention policy is already set"));
    }
    // The new age applies at once (one pass; the next sweeps take what is left).
    let removed = if max_age_ms > 0 { sweep_server(&state, &server_id, max_age_ms, now_ms()).await } else { 0 };
    state.rt.publish(&crate::rt::server_topic(&server_id), "retention_changed", json!({ "server_id": server_id }));
    Ok(Json(json!({ "success": true, "max_age_ms": max_age_ms, "removed_messages": removed })))
}

/// One sweep step: every skwod with a retention policy loses its channel messages older than
/// the period (at most [`SWEEP_BATCH`] × [`SWEEP_BATCHES`] per skwod per pass). Returns how many
/// messages went.
pub(crate) async fn sweep(state: &AppState) -> u64 {
    let rows: Vec<(String, String)> = match sqlx::query_as("SELECT server_id, body FROM owner_statements WHERE kind = $1 AND object = ''")
        .bind(link::STATEMENT_RETENTION)
        .fetch_all(&state.db)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "retention policy sweep failed");
            return 0;
        }
    };
    let now = now_ms();
    let mut removed = 0;
    for (server_id, body) in rows {
        if let Some(max_age_ms) = link::parse_retention_body(&body).filter(|n| *n > 0) {
            removed += sweep_server(state, &server_id, max_age_ms, now).await;
        }
    }
    removed
}

/// Delete `server_id`'s channel messages created before `now - max_age_ms`, oldest first, in
/// batches. Errors are logged and end the pass for this skwod (the next pass tries again).
pub(crate) async fn sweep_server(state: &AppState, server_id: &str, max_age_ms: i64, now: i64) -> u64 {
    let cutoff = now.saturating_sub(max_age_ms);
    let mut removed = 0;
    for _ in 0..SWEEP_BATCHES {
        match sweep_batch(state, server_id, cutoff).await {
            Ok(n) => {
                removed += n;
                if (n as i64) < SWEEP_BATCH {
                    break;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "retention policy sweep step failed");
                break;
            }
        }
    }
    removed
}

async fn sweep_batch(state: &AppState, server_id: &str, cutoff: i64) -> Result<u64, sqlx::Error> {
    // The batch: the skwod's oldest messages past the cutoff (index messages(channel_id,
    // created_at)). Selected once, deleted as a set, inside one write transaction.
    const BATCH: &str = "SELECT m.id FROM messages m JOIN channels c ON c.id = m.channel_id
                          WHERE c.server_id = $1 AND m.created_at < $2
                          ORDER BY m.created_at, m.id LIMIT $3";
    let mut tx = crate::state::begin_write(&state.db).await?;
    // Blob files of the batch's attachments that nothing outside the batch refers to: no other
    // message (in any channel or skwod: a post shared to several feeds links the same blob), no
    // direct message, story or feed post, and no download token.
    let orphaned: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT DISTINCT a.storage_path FROM message_attachments a
           JOIN blobs b ON b.id = a.storage_path
          WHERE a.message_id IN ({BATCH}) AND b.token_hash IS NULL
            AND NOT EXISTS (SELECT 1 FROM message_attachments o
                             WHERE o.storage_path = a.storage_path AND o.message_id NOT IN ({BATCH}))
            AND NOT EXISTS (SELECT 1 FROM dm_attachments d WHERE d.storage_path = a.storage_path)
            AND NOT EXISTS (SELECT 1 FROM story_media sm WHERE sm.storage_path = a.storage_path)
            AND NOT EXISTS (SELECT 1 FROM feed_posts fp WHERE fp.storage_path = a.storage_path)"
    ))
    .bind(server_id)
    .bind(cutoff)
    .bind(SWEEP_BATCH)
    .fetch_all(&mut *tx)
    .await?;
    // Attachment links, reactions, link previews and pins cascade; replies to a deleted message
    // keep their own row (reply_to_id is set to null; indexed by 0035).
    let removed = sqlx::query(&format!("DELETE FROM messages WHERE id IN ({BATCH})"))
        .bind(server_id)
        .bind(cutoff)
        .bind(SWEEP_BATCH)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    for blob in &orphaned {
        sqlx::query("DELETE FROM blobs WHERE id = $1").bind(blob).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    // Off the async runtime: these are blocking file deletes.
    crate::blobs::remove_files_later(state, orphaned).await;
    Ok(removed)
}
