//! Hybrid post-quantum device identity, the server's half (`skwod_crypto::pq`).
//!
//! A device may publish, next to its libsignal identity key, an ML-DSA-65 + ML-KEM-1024 key
//! (`pq_public`) with a self-binding (`pq_bind`, signed by both keys), and may add an ML-DSA
//! co-signature (`pq_signature`) to anything its identity key signs. All of it is optional:
//! a request without these fields is handled exactly as before. When a device HAS a stored PQ
//! key, a co-signature it sends must verify under it (400 otherwise); a device without one may
//! send co-signatures that are stored as given (clients verify them against the key they pin).
//!
//! Every blob's length is checked on the base64 text before it is decoded.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::Value;
use skwod_crypto::pq::{self, PqPublic};

use crate::error::ApiError;
use crate::state::AppState;

/// Upper bound of an opaque PQ blob the server relays without reading (`proof_v2`,
/// `approval_mac_v2`).
pub(crate) const MAX_OPAQUE: usize = 16 * 1024;
/// Most sibling hashes a batch path can have (`MAX_KYBER_BATCH` = 2^10 leaves).
pub(crate) const MAX_PATH: usize = 10;

/// What a [`ApiError::UpgradeRequired`] says when `SKWOD_PQ_REQUIRED` refuses a request.
pub(crate) const PQ_REQUIRED: &str = "this server requires post-quantum device keys; update the app";

/// Base64 `field` decoding to exactly `len` bytes.
pub(crate) fn exact(field: &str, len: usize, what: &'static str) -> Result<Vec<u8>, ApiError> {
    if field.len() != len.div_ceil(3) * 4 {
        return Err(ApiError::BadRequest(what));
    }
    B64.decode(field).ok().filter(|b| b.len() == len).ok_or(ApiError::BadRequest(what))
}

pub(crate) fn opt_exact(field: Option<&str>, len: usize, what: &'static str) -> Result<Option<Vec<u8>>, ApiError> {
    field.map(|f| exact(f, len, what)).transpose()
}

/// Base64 `field` decoding to 1..=[`MAX_OPAQUE`] bytes.
pub(crate) fn opt_opaque(field: Option<&str>, what: &'static str) -> Result<Option<Vec<u8>>, ApiError> {
    field
        .map(|f| {
            if f.len() > MAX_OPAQUE.div_ceil(3) * 4 {
                return Err(ApiError::BadRequest(what));
            }
            B64.decode(f).ok().filter(|b| !b.is_empty() && b.len() <= MAX_OPAQUE).ok_or(ApiError::BadRequest(what))
        })
        .transpose()
}

/// An optional ML-DSA-65 co-signature.
pub(crate) fn signature(field: Option<&str>) -> Result<Option<Vec<u8>>, ApiError> {
    opt_exact(field, pq::DSA_SIGNATURE_LEN, "bad pq_signature")
}

/// An optional encoded PQ public key, relayed as is (length only).
pub(crate) fn public_blob(field: Option<&str>) -> Result<Option<Vec<u8>>, ApiError> {
    opt_exact(field, pq::PQ_PUBLIC_LEN, "bad pq_public")
}

/// A PQ identity a device presents for itself, verified.
pub(crate) struct Identity {
    pub public: Vec<u8>,
    pub bind: Vec<u8>,
    pub key: PqPublic,
}

/// Decode `pq_public` + `pq_bind` and check the binding to (`user_id`, `identity_key`).
pub(crate) fn verified_identity(user_id: &str, identity_key: &[u8], pq_public: &str, pq_bind: &str) -> Result<Identity, ApiError> {
    let public = exact(pq_public, pq::PQ_PUBLIC_LEN, "bad pq_public")?;
    let bind = exact(pq_bind, pq::PQ_BIND_LEN, "bad pq_bind")?;
    let key = PqPublic::decode(&public).ok_or(ApiError::BadRequest("bad pq_public"))?;
    if !key.verify_bind(user_id, identity_key, &bind) {
        return Err(ApiError::BadRequest("bad pq_bind"));
    }
    Ok(Identity { public, bind, key })
}

/// Both of `pq_public` / `pq_bind`, or neither.
pub(crate) fn optional_identity(user_id: &str, identity_key: &[u8], pq_public: Option<&str>, pq_bind: Option<&str>) -> Result<Option<Identity>, ApiError> {
    match (pq_public, pq_bind) {
        (None, None) => Ok(None),
        (Some(p), Some(b)) => verified_identity(user_id, identity_key, p, b).map(Some),
        _ => Err(ApiError::BadRequest("pq_public and pq_bind go together")),
    }
}

/// The stored PQ key of a device, if it has one.
pub(crate) async fn device_key<'e>(db: impl sqlx::Executor<'e, Database = sqlx::Any>, user_id: &str, device_id: &str) -> Result<Option<PqPublic>, ApiError> {
    let stored: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT pq_identity FROM user_devices WHERE user_id = $1 AND device_id = $2")
        .bind(user_id)
        .bind(device_id)
        .fetch_optional(db)
        .await?;
    Ok(stored.flatten().and_then(|b| PqPublic::decode(&b)))
}

/// The listing id of a stored PQ key (hex), if any.
pub(crate) fn id_hex(stored: Option<&[u8]>) -> Option<String> {
    stored.and_then(PqPublic::decode).map(|k| k.id_hex())
}

/// A co-signature of `message` (the bytes the EC signature of `ec_identity_key` covers): when
/// the signer has a PQ key, it must verify under it.
pub(crate) fn check_cosign(key: Option<&PqPublic>, message: &[u8], ec_identity_key: &[u8], sig: Option<&[u8]>) -> Result<(), ApiError> {
    match (key, sig) {
        (Some(k), Some(s)) if !k.verify_cosign(message, ec_identity_key, s) => Err(ApiError::BadRequest("bad pq_signature")),
        _ => Ok(()),
    }
}

/// Decode an optional co-signature by `user_id`'s `device_id` over `message` and check it
/// against that device's stored PQ key.
pub(crate) async fn device_cosign(state: &AppState, user_id: &str, device_id: &str, ec_identity_key: &[u8], message: &[u8], field: Option<&str>) -> Result<Option<Vec<u8>>, ApiError> {
    let sig = signature(field)?;
    if sig.is_some() {
        let key = device_key(&state.db, user_id, device_id).await?;
        check_cosign(key.as_ref(), message, ec_identity_key, sig.as_deref())?;
    }
    Ok(sig)
}

/// Set `key` on a JSON object to the base64 of `value`, only when there is one.
pub(crate) fn put_b64(obj: &mut Value, key: &str, value: Option<&[u8]>) {
    if let (Some(v), Some(map)) = (value, obj.as_object_mut()) {
        map.insert(key.to_string(), Value::String(B64.encode(v)));
    }
}

/// Set `key` on a JSON object, only when there is a value.
pub(crate) fn put(obj: &mut Value, key: &str, value: Option<Value>) {
    if let (Some(v), Some(map)) = (value, obj.as_object_mut()) {
        map.insert(key.to_string(), v);
    }
}

/// Split stored concatenated 32-byte hashes into base64 strings.
pub(crate) fn path_json(path: &[u8]) -> Value {
    Value::Array(path.chunks(32).map(|h| Value::String(B64.encode(h))).collect())
}
