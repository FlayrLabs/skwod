//! Post-quantum mailbox keys, the server's half (`skwod_crypto::mailbox`).
//!
//! A device publishes, next to its delivery key, an ML-KEM-1024 **mailbox key**: a record signed
//! by its EC identity key and co-signed by its ML-DSA identity key. Senders wrap the sealed
//! envelopes they deposit for that device under it (`skwod-pq-seal-v1`). The server stores the
//! wrapped blob exactly as it stores an unwrapped one; it cannot open either.
//!
//! - `POST /devices/mailbox-key`: device proof (op `mailbox-key`, payload `record ‖ signature ‖
//!   pq_signature`) from the device's bound session. The device must already have a PQ identity
//!   here, and BOTH signatures must verify (an EC-only record is refused). Newer records replace
//!   older ones; the same record again is a no-op; an older one is 409.
//! - `GET /mailbox-key?user_id&device_id`: the current record with its signatures (same access
//!   as `/pq-identity`), `{"mailbox_key": null}` when there is none. Clients verify it against
//!   the keys THEY pinned and anchored; this route is only a mailbox.
//! - Deposits: wrapped and unwrapped envelopes are both accepted while `SKWOD_PQ_SEAL_REQUIRED`
//!   is off (the default). When the operator turns it on, an unwrapped deposit for a device that
//!   HAS a mailbox key is refused with 426; devices without one still take unwrapped mail.

use axum::extract::{Query, State};
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use skwod_crypto::mailbox::{self, MailboxKey, Outer};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::pq_identity::exact;
use crate::state::AppState;

/// What a 426 says when `SKWOD_PQ_SEAL_REQUIRED` refuses an unwrapped deposit.
pub(crate) const SEAL_REQUIRED: &str = "this server requires post-quantum sealed envelopes; update the app";

#[derive(Deserialize)]
pub struct MailboxKeyUpload {
    pub device_id: String,
    pub record: String,
    pub signature: String,
    pub pq_signature: String,
}

/// `POST /devices/mailbox-key`.
pub(crate) async fn publish(State(state): State<AppState>, auth: AuthUser, headers: axum::http::HeaderMap, Json(req): Json<MailboxKeyUpload>) -> Result<Json<Value>, ApiError> {
    state.limiter.check(&format!("e2ee_mailbox_key:{}", auth.user_id), 30, crate::limiter::HOUR)?;
    let identity_key = crate::keydir::own_device_identity(&state, &auth.user_id, &req.device_id).await?;
    let record = exact(&req.record, mailbox::RECORD_LEN, "bad record")?;
    let signature = exact(&req.signature, 64, "bad signature")?;
    let pq_signature = exact(&req.pq_signature, skwod_crypto::pq::DSA_SIGNATURE_LEN, "bad pq_signature")?;
    let payload = skwod_crypto::link::op_payload(&[&record, &signature, &pq_signature]);
    let signer = crate::keydir::device_authority(&state, &auth, &headers, "mailbox-key", &req.device_id, &payload).await?;
    if signer != req.device_id {
        return Err(ApiError::Forbidden);
    }
    // Both halves, under the identity key and the PQ identity this server holds for the device.
    let pq = crate::pq_identity::device_key(&state.db, &auth.user_id, &req.device_id).await?.ok_or(ApiError::Conflict("pq_identity_required"))?;
    let key: MailboxKey = mailbox::verify_record(&auth.user_id, &identity_key, &pq, &record, &signature, &pq_signature).ok_or(ApiError::BadRequest("bad mailbox key signature"))?;
    let created = i64::try_from(key.created_ms).map_err(|_| ApiError::BadRequest("bad record"))?;
    let set = sqlx::query(
        "UPDATE user_devices SET mailbox_key = $1, mailbox_key_sig = $2, mailbox_key_pq_sig = $3, mailbox_key_created_at = $4
         WHERE user_id = $5 AND device_id = $6 AND identity_key = $7 AND (mailbox_key_created_at IS NULL OR mailbox_key_created_at < $4)",
    )
    .bind(&record)
    .bind(&signature)
    .bind(&pq_signature)
    .bind(created)
    .bind(&auth.user_id)
    .bind(&req.device_id)
    .bind(&identity_key)
    .execute(&state.db)
    .await?
    .rows_affected();
    if set == 0 {
        let stored: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT mailbox_key FROM user_devices WHERE user_id = $1 AND device_id = $2 AND identity_key = $3")
            .bind(&auth.user_id)
            .bind(&req.device_id)
            .bind(&identity_key)
            .fetch_optional(&state.db)
            .await?;
        match stored {
            None => return Err(ApiError::DeviceRemoved),
            // A retry of an upload whose answer was lost.
            Some(Some(r)) if r == record => {}
            Some(_) => return Err(ApiError::Conflict("mailbox_key_older")),
        }
    }
    Ok(Json(json!({ "mailbox_key_id": mailbox::record_hint(&record) })))
}

#[derive(Deserialize)]
pub struct MailboxKeyQuery {
    pub user_id: String,
    pub device_id: String,
}

/// The served form of a stored record (`None` when the device has none).
pub(crate) fn served(record: Option<Vec<u8>>, signature: Option<Vec<u8>>, pq_signature: Option<Vec<u8>>) -> Value {
    match (record, signature, pq_signature) {
        (Some(r), Some(s), Some(p)) => json!({ "record": B64.encode(r), "signature": B64.encode(s), "pq_signature": B64.encode(p) }),
        _ => Value::Null,
    }
}

/// A stored record and its two signatures, each NULL while the device has none.
type StoredRow = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);

/// A device's current record, for the prekey bundle (`None` when there is none).
pub(crate) async fn stored(state: &AppState, user_id: &str, device_id: &str) -> Result<Value, ApiError> {
    let row: Option<StoredRow> =
        sqlx::query_as("SELECT mailbox_key, mailbox_key_sig, mailbox_key_pq_sig FROM user_devices WHERE user_id = $1 AND device_id = $2")
            .bind(user_id)
            .bind(device_id)
            .fetch_optional(&state.db)
            .await?;
    Ok(row.map_or(Value::Null, |(r, s, p)| served(r, s, p)))
}

/// `GET /mailbox-key?user_id=…&device_id=…`.
pub(crate) async fn fetch(State(state): State<AppState>, auth: AuthUser, Query(q): Query<MailboxKeyQuery>) -> Result<Json<Value>, ApiError> {
    state.limiter.check(&format!("e2ee_devices:{}", auth.user_id), 600, crate::limiter::MINUTE)?;
    crate::keydir::require_contact(&state, &auth.user_id, &q.user_id).await?;
    let key = stored(&state, &q.user_id, &q.device_id).await?;
    Ok(Json(json!({ "user_id": q.user_id, "device_id": q.device_id, "mailbox_key": key })))
}

/// The deposit-side check for one envelope to `user_id`'s `device_id`, run over a whole request
/// before anything is queued. A blob that starts like a wrapped envelope must be a well-formed
/// one (anything else could never be opened). An unwrapped one is refused only under
/// `SKWOD_PQ_SEAL_REQUIRED`, and only for a device that published a mailbox key (the lookup is
/// made only then).
pub(crate) async fn check_deposit(state: &AppState, user_id: &str, device_id: &str, envelope: &[u8]) -> Result<(), ApiError> {
    match mailbox::classify(envelope) {
        Outer::Wrapped { .. } => Ok(()),
        Outer::Malformed => Err(ApiError::BadRequest("malformed sealed envelope")),
        Outer::Plain if !state.pq_seal_required => Ok(()),
        Outer::Plain => {
            let has_key: Option<Option<i64>> = sqlx::query_scalar("SELECT mailbox_key_created_at FROM user_devices WHERE user_id = $1 AND device_id = $2")
                .bind(user_id)
                .bind(device_id)
                .fetch_optional(&state.db)
                .await?;
            if has_key.flatten().is_some() {
                return Err(ApiError::UpgradeRequired(SEAL_REQUIRED));
            }
            Ok(())
        }
    }
}

/// Whether `envelope` may be stored for a device whose current record is `record`: an unwrapped
/// one always (the cutover switch is checked apart); a wrapped one only under the current key.
pub(crate) fn wrapped_to_current(envelope: &[u8], record: Option<&[u8]>) -> bool {
    match mailbox::classify(envelope) {
        Outer::Wrapped { key_id } => record.and_then(MailboxKey::decode).is_some_and(|k| k.key_id == key_id),
        _ => true,
    }
}
