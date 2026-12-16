//! Co-signing records signed before their device had a post-quantum key (docs/SECURITY.md →
//! "Post-quantum device-operation co-signatures").
//!
//! A member approval, an owner statement or a bot approval stored with no `pq_signature` can get
//! one later from the SAME device that signed it, once that device has a PQ key: the device
//! co-signs exactly the stored record's message. Nothing else about the record changes (its
//! time, sequence number and EC signature stay), so this cannot change what the record says,
//! only add the second signature to it. Only a record with no co-signature yet is touched.
//!
//! `POST /api/pq/cosign-record` with `{ kind, pq_signature, ... }`:
//! - `member_approval`: `server_id`, `user_id` (the caller is the approver);
//! - `owner_statement`: `server_id`, `statement_kind`, `object`;
//! - `bot_approval`: `bot_id`.
//!
//! The caller must be signed in as the signing device (a session bound to it), the device must
//! have a stored PQ key, the stored EC signature must still verify under the device's identity
//! key over the rebuilt message (so the message is the one that was signed), and the
//! co-signature must verify under the stored PQ key.

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use skwod_crypto::bot::{BotApproval, BOT_APPROVAL_V1};
use skwod_crypto::link::{self, OwnerStatement};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/pq/cosign-record", post(cosign_record))
}

#[derive(Deserialize)]
pub(crate) struct CosignRecord {
    kind: String,
    pq_signature: String,
    #[serde(default)]
    server_id: String,
    #[serde(default)]
    user_id: String,
    #[serde(default)]
    statement_kind: String,
    #[serde(default)]
    object: String,
    #[serde(default)]
    bot_id: String,
}

/// Checks an EC signature under an identity key.
type EcCheck = Box<dyn Fn(&[u8]) -> bool + Send>;

/// A stored bot approval with its bot's skwod and creator.
type BotApprovalRow = (String, String, String, Vec<u8>, String, i64, i64, i64, Vec<u8>);

/// The device that signed a stored record, the bytes it signed, and its EC signature.
struct Stored {
    device_id: String,
    message: Vec<u8>,
    signature: Vec<u8>,
    /// Verifies the EC signature under an identity key.
    ec_ok: EcCheck,
}

async fn cosign_record(State(state): State<AppState>, auth: AuthUser, Json(req): Json<CosignRecord>) -> Result<Json<Value>, ApiError> {
    state.limiter.check(&format!("pq_cosign_record:{}", auth.user_id), 600, crate::limiter::HOUR)?;
    let stored = match req.kind.as_str() {
        "member_approval" => member_approval(&state, &auth, &req).await?,
        "owner_statement" => owner_statement(&state, &req).await?,
        "bot_approval" => bot_approval(&state, &auth, &req).await?,
        _ => return Err(ApiError::BadRequest("unknown record kind")),
    };
    let Some(stored) = stored else { return Ok(Json(json!({ "updated": false }))) };
    crate::keydir::require_bound_device_session(&state, &auth, &stored.device_id).await?;
    let identity: Option<Vec<u8>> = sqlx::query_scalar("SELECT identity_key FROM user_devices WHERE user_id = $1 AND device_id = $2")
        .bind(&auth.user_id)
        .bind(&stored.device_id)
        .fetch_optional(&state.db)
        .await?;
    // The signer is one of the caller's devices, with the identity key the record was signed by.
    let identity = identity.filter(|ik| (stored.ec_ok)(ik)).ok_or(ApiError::Forbidden)?;
    let key = crate::pq_identity::device_key(&state.db, &auth.user_id, &stored.device_id).await?.ok_or(ApiError::Conflict("pq_identity_required"))?;
    let sig = crate::pq_identity::signature(Some(&req.pq_signature))?.ok_or(ApiError::BadRequest("bad pq_signature"))?;
    if !key.verify_cosign(&stored.message, &identity, &sig) {
        return Err(ApiError::BadRequest("bad pq_signature"));
    }
    let res = match req.kind.as_str() {
        "member_approval" => {
            sqlx::query("UPDATE member_approvals SET pq_signature = $1 WHERE server_id = $2 AND user_id = $3 AND approver_user_id = $4 AND signature = $5 AND pq_signature IS NULL")
                .bind(&sig)
                .bind(&req.server_id)
                .bind(&req.user_id)
                .bind(&auth.user_id)
                .bind(&stored.signature)
                .execute(&state.db)
                .await?
        }
        "owner_statement" => {
            sqlx::query("UPDATE owner_statements SET pq_signature = $1 WHERE server_id = $2 AND kind = $3 AND object = $4 AND signature = $5 AND pq_signature IS NULL")
                .bind(&sig)
                .bind(&req.server_id)
                .bind(&req.statement_kind)
                .bind(&req.object)
                .bind(&stored.signature)
                .execute(&state.db)
                .await?
        }
        _ => {
            sqlx::query("UPDATE bot_approvals SET pq_signature = $1 WHERE bot_id = $2 AND signature = $3 AND pq_signature IS NULL")
                .bind(&sig)
                .bind(&req.bot_id)
                .bind(&stored.signature)
                .execute(&state.db)
                .await?
        }
    };
    Ok(Json(json!({ "updated": res.rows_affected() > 0 })))
}

/// A member approval by the caller, with no co-signature yet.
async fn member_approval(state: &AppState, auth: &AuthUser, req: &CosignRecord) -> Result<Option<Stored>, ApiError> {
    let row: Option<(String, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT approver_device_id, ts, signature FROM member_approvals WHERE server_id = $1 AND user_id = $2 AND approver_user_id = $3 AND pq_signature IS NULL",
    )
    .bind(&req.server_id)
    .bind(&req.user_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?;
    Ok(row.map(|(device_id, ts, signature)| {
        let (server, user, approver) = (req.server_id.clone(), req.user_id.clone(), auth.user_id.clone());
        let sig = signature.clone();
        Stored {
            device_id,
            message: link::member_approval_message(&req.server_id, &req.user_id, &auth.user_id, ts),
            signature,
            ec_ok: Box::new(move |ik| link::verify_member_approval(ik, &server, &user, &approver, ts, &sig)),
        }
    }))
}

/// An owner statement with no co-signature yet (signed by a device of the caller: checked by
/// the caller of this function against the identity key).
async fn owner_statement(state: &AppState, req: &CosignRecord) -> Result<Option<Stored>, ApiError> {
    let row: Option<(i64, String, i64, String, Vec<u8>)> = sqlx::query_as(
        "SELECT seq, body, at, device_id, signature FROM owner_statements WHERE server_id = $1 AND kind = $2 AND object = $3 AND pq_signature IS NULL",
    )
    .bind(&req.server_id)
    .bind(&req.statement_kind)
    .bind(&req.object)
    .fetch_optional(&state.db)
    .await?;
    Ok(row.and_then(|(seq, body, at, device_id, signature)| {
        let statement = OwnerStatement {
            v: link::OWNER_STATEMENT_V1,
            kind: req.statement_kind.clone(),
            server_id: req.server_id.clone(),
            object: req.object.clone(),
            body,
            seq: u64::try_from(seq).ok()?,
            at,
            device_id: device_id.clone(),
        };
        let sig = signature.clone();
        let message = statement.message();
        Some(Stored { device_id, message, signature, ec_ok: Box::new(move |ik| statement.verify(ik, &sig)) })
    }))
}

/// A bot approval the caller (the bot's creator) signed, with no co-signature yet.
async fn bot_approval(state: &AppState, auth: &AuthUser, req: &CosignRecord) -> Result<Option<Stored>, ApiError> {
    let row: Option<BotApprovalRow> = sqlx::query_as(
        "SELECT b.server_id, b.creator_id, a.approver_device_id, a.bot_identity_key, a.channel_ids, a.permissions, a.seq, a.at, a.signature
           FROM bot_approvals a JOIN bots b ON b.user_id = a.bot_id WHERE a.bot_id = $1 AND a.pq_signature IS NULL",
    )
    .bind(&req.bot_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((server_id, creator, device_id, bot_ik, channels, permissions, seq, at, signature)) = row else { return Ok(None) };
    if creator != auth.user_id {
        return Err(ApiError::Forbidden);
    }
    let approval = BotApproval {
        v: BOT_APPROVAL_V1,
        server_id,
        bot_user_id: req.bot_id.clone(),
        creator_user_id: creator,
        bot_identity_key: bot_ik,
        channel_ids: serde_json::from_str(&channels).map_err(|_| ApiError::Internal)?,
        permissions: u32::try_from(permissions).map_err(|_| ApiError::Internal)?,
        seq: u64::try_from(seq).map_err(|_| ApiError::Internal)?,
        at,
        device_id: device_id.clone(),
    };
    let sig = signature.clone();
    let message = approval.message();
    Ok(Some(Stored { device_id, message, signature, ec_ok: Box::new(move |ik| approval.verify(ik, &sig)) }))
}
