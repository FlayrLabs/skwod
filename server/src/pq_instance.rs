//! The server's post-quantum instance key (docs/SECURITY.md, "Post-quantum server identity").
//!
//! An ML-DSA-65 key generated on first start and kept in `instance_secrets` next to the Ed25519
//! instance key, in a versioned record (`skwod_crypto::instance::PQ_INSTANCE_SECRET_MAGIC`). A
//! record that does not decode is an error: the server never quietly makes a new key, because
//! every member that pinned the old one would see "host key changed" and be blocked.
//!
//! It co-signs everything the Ed25519 key signs (the sealed-sender root binding, the address
//! record, owner attestations, the instance-owner record, origin-bound proofs: a `pq_signature`
//! field next to `signature`), and answers the channel-bound host proof on every p2p connection
//! (`skwod_net::hostproof`). Everything is additive: older apps ignore the new fields and never
//! ask for the proof.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use skwod_crypto::instance;
use skwod_crypto::pq::{PqPublic, PqSecret};

use crate::error::ApiError;
use crate::state::AppState;

pub(crate) struct PqInstance {
    secret: PqSecret,
    public: PqPublic,
    ed_public: Vec<u8>,
}

impl PqInstance {
    /// The instance PQ key's co-signature of an Ed25519-signed message.
    pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
        instance::pq_sign(&self.secret, &self.ed_public, msg)
    }

    /// The fields `/api/instance/identity` adds.
    pub(crate) fn identity_fields(&self) -> (String, String) {
        (B64.encode(self.public.as_bytes()), instance::pq_id_b32(&self.public.id()))
    }

    /// A host proof answer for `msg` (`instance::pq_host_message`).
    pub(crate) fn host_answer(&self, msg: &[u8]) -> Option<Vec<u8>> {
        instance::pq_host_answer(&self.secret, &self.ed_public, msg)
    }
}

/// Load (or create on first use) the instance PQ key. Cached per server state.
pub(crate) async fn pq_instance(state: &AppState) -> Result<Arc<PqInstance>, ApiError> {
    state
        .pq_instance
        .get_or_try_init(|| async {
            let stored = crate::keydir::load_or_create_secret(state, instance::PQ_INSTANCE_SECRET_NAME, || Ok(instance::encode_pq_instance_secret(&PqSecret::generate()))).await?;
            let secret = instance::decode_pq_instance_secret(&stored).ok_or_else(|| {
                tracing::error!("the stored post-quantum instance key does not decode; refusing to replace it");
                ApiError::Internal
            })?;
            let (_secret, ed_public) = crate::keydir::server_signing_key(state).await?;
            let public = tokio::task::spawn_blocking({
                let secret = secret.clone();
                move || secret.public()
            })
            .await
            .map_err(|_| ApiError::Internal)?;
            Ok(Arc::new(PqInstance { secret, public, ed_public }))
        })
        .await
        .cloned()
}

/// `pq_signature` (base64) over `msg`, signed off the async workers.
pub(crate) async fn cosign(state: &AppState, msg: Vec<u8>) -> Result<String, ApiError> {
    let key = pq_instance(state).await?;
    let sig = tokio::task::spawn_blocking(move || key.sign(&msg)).await.map_err(|_| ApiError::Internal)?;
    Ok(B64.encode(sig))
}

/// Add `pq_signature` over `msg` to a JSON object.
pub(crate) async fn with_cosign(state: &AppState, mut body: Value, msg: Vec<u8>) -> Result<Value, ApiError> {
    body["pq_signature"] = json!(cosign(state, msg).await?);
    Ok(body)
}

/// The p2p host proof for one connection (`skwod_net::HostBackend::pq_host_proof`).
pub(crate) async fn host_proof(state: &AppState, nonce: [u8; 32], exporter: [u8; 32], host_node_id: [u8; 32]) -> Option<Vec<u8>> {
    let key = match pq_instance(state).await {
        Ok(k) => k,
        Err(_) => return None,
    };
    tokio::task::spawn_blocking(move || {
        let msg = instance::pq_host_message(&nonce, instance::HostBinding::TlsExporter { exporter: &exporter, node_id: &host_node_id });
        key.host_answer(&msg)
    })
    .await
    .ok()
    .flatten()
}
