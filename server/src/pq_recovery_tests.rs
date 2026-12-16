//! The post-quantum recovery verifier (`skwod_crypto::backup::recovery_verifier_pq`): uploaded
//! beside the classical one with a proof by both keys, and checked with a restore's PQ half.

use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use skwod_crypto::SignalStore;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::accounts_tests::{app, b64, first_device, keys, proof, season};
use crate::state::AppState;
use crate::tests::{login, send, send_proved, signup};

/// A backup upload by `signer` with the classical verifier and, when `pq` is given, the PQ
/// verifier fields as they are sent (`(verifier_pq, ec_sig, pq_sig)`).
async fn put_backup(app: &Router, token: &str, signer: &SignalStore, user_id: &str, backup_key: &[u8; 32], pq: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>) -> (StatusCode, Value) {
    let blob = b"backup".as_slice();
    let verifier = skwod_crypto::backup::recovery_verifier(backup_key).unwrap();
    let mut body = json!({ "encrypted_blob": b64(blob), "salt": b64(&[0u8; 16]), "version": 3, "kdf_params": { "m_kib": 65536, "t": 3, "p": 1 }, "auth_verifier": b64(&verifier) });
    if let Some((v, ec, sig)) = pq {
        body["auth_verifier_pq"] = json!(b64(&v));
        body["auth_verifier_pq_ec_sig"] = json!(b64(&ec));
        body["auth_verifier_pq_sig"] = json!(b64(&sig));
    }
    let payload = skwod_crypto::link::op_payload(&[&crate::keydir::backup_payload(blob, &[0u8; 16], 3, &body["kdf_params"]), &verifier]);
    send_proved(app, "PUT", "/api/e2ee/key-backup", token, Some(body), &proof(signer, "backup-put", user_id, "backup", &payload)).await
}

/// A fresh challenge answered for a re-key of `device` by `install`: the classical half by
/// `backup_key`, the PQ half (if any) by `pq_key`.
async fn proofs(app: &Router, token: &str, backup_key: &[u8; 32], pq_key: Option<&[u8; 32]>, user_id: &str, device: &str, install: &[u8; 32]) -> (String, Option<String>) {
    let (status, challenge) = send(app, "POST", "/api/e2ee/key-backup/challenge", Some(token), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let message = skwod_crypto::backup::recovery_auth_message(user_id, "rekey", device.as_bytes(), challenge["nonce"].as_str().unwrap(), &Sha256::digest(install));
    let ec = b64(&skwod_crypto::backup::sign_recovery_auth(backup_key, &message).unwrap());
    // (A PQ half by another backup key is bound to that key's classical verifier: it fails here.)
    let pq = pq_key.map(|k| b64(&skwod_crypto::backup::sign_recovery_auth_pq(k, &message).unwrap()));
    (ec, pq)
}

async fn rekey(app: &Router, token: &str, store: &mut SignalStore, install: &[u8; 32], user_id: &str, device: &str, auth: (String, Option<String>)) -> (StatusCode, Value) {
    let (mut body, _) = keys(store);
    let hash = Sha256::digest(install);
    body["install_hash"] = json!(b64(&hash));
    body["install_secret"] = json!(b64(install));
    body["recovery_auth"] = json!(auth.0);
    body["recovery_auth_pq"] = json!(auth.1);
    let empty = skwod_crypto::link::op_payload(&[]);
    let unb = |v: &Value| B64.decode(v.as_str().unwrap()).unwrap();
    let inner = skwod_crypto::link::op_payload(&[&store.registration_id().to_be_bytes(), &unb(&body["signed_prekey"]["public"]), &unb(&body["last_resort_kyber_prekey"]["public"]), &[9u8; 32], &empty, &empty]);
    let payload = skwod_crypto::link::op_payload(&[&inner, &hash]);
    send_proved(app, "POST", &format!("/api/e2ee/devices/{device}/rekey"), token, Some(body), &proof(store, "rekey", user_id, device, &payload)).await
}

async fn stored_pq(state: &AppState, user_id: &str) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT verifier_pq FROM backup_keys WHERE user_id = $1 AND retired_at IS NULL").bind(user_id).fetch_one(&state.db).await.unwrap()
}

#[tokio::test]
async fn the_pq_verifier_is_kept_only_with_both_signatures_and_a_restore_with_a_bad_pq_half_is_refused() {
    let (app, state) = app().await;
    let (user_id, token) = signup(&app, "alice").await;
    let (original, device) = first_device(&app, &token).await;
    let key = [0x5au8; 32];
    let other = [0x5bu8; 32];

    // An older app: no PQ fields, nothing stored for it.
    assert_eq!(put_backup(&app, &token, &original, &user_id, &key, None).await.0, StatusCode::OK);
    assert_eq!(stored_pq(&state, &user_id).await, None);
    // A PQ verifier whose proof is not by this backup key (or is incomplete) is refused.
    let (pq, ec, sig) = skwod_crypto::backup::recovery_verifier_pq_proof(&key).unwrap();
    let (other_pq, other_ec, other_sig) = skwod_crypto::backup::recovery_verifier_pq_proof(&other).unwrap();
    for (what, bad) in [
        ("another key's verifier", (other_pq.clone(), other_ec.clone(), other_sig.clone())),
        ("classical signature by another key", (pq.clone(), other_ec.clone(), sig.clone())),
        ("PQ signature by another key", (pq.clone(), ec.clone(), other_sig.clone())),
    ] {
        let (status, body) = put_backup(&app, &token, &original, &user_id, &key, Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {body}");
    }
    assert_eq!(stored_pq(&state, &user_id).await, None, "nothing was kept");
    // The next upload by a current app fills it in, on the same key row (its age carries on).
    let (status, body) = put_backup(&app, &token, &original, &user_id, &key, Some((pq.clone(), ec, sig))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(stored_pq(&state, &user_id).await.as_deref(), Some(pq.as_slice()));
    season(&state, &user_id).await;

    let restorer = login(&app, "alice").await;
    let mut restored = SignalStore::from_bytes(&original.export_identity()).unwrap();
    let secret = [42u8; 32];
    // A PQ half that does not hold under the stored PQ verifier: refused, not downgraded.
    let bad = proofs(&app, &restorer, &key, Some(&other), &user_id, &device, &secret).await;
    let (status, body) = rekey(&app, &restorer, &mut restored, &secret, &user_id, &device, bad).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // Both halves: at once.
    let good = proofs(&app, &restorer, &key, Some(&key), &user_id, &device, &secret).await;
    let (status, body) = rekey(&app, &restorer, &mut restored, &secret, &user_id, &device, good).await;
    assert_eq!((status, body["generation"].as_i64()), (StatusCode::OK, Some(1)), "{body}");
}

#[tokio::test]
async fn while_the_host_does_not_require_it_a_classical_proof_alone_still_restores() {
    let (app, state) = app().await;
    let (user_id, token) = signup(&app, "alice").await;
    let (original, device) = first_device(&app, &token).await;
    let key = [0x5au8; 32];
    let pq = skwod_crypto::backup::recovery_verifier_pq_proof(&key).unwrap();
    assert_eq!(put_backup(&app, &token, &original, &user_id, &key, Some(pq)).await.0, StatusCode::OK);
    season(&state, &user_id).await;
    let restorer = login(&app, "alice").await;
    let mut restored = SignalStore::from_bytes(&original.export_identity()).unwrap();
    let secret = [42u8; 32];
    let classical = proofs(&app, &restorer, &key, None, &user_id, &device, &secret).await;
    let (status, body) = rekey(&app, &restorer, &mut restored, &secret, &user_id, &device, classical).await;
    assert_eq!((status, body["generation"].as_i64()), (StatusCode::OK, Some(1)), "an older app: {body}");
}

#[tokio::test]
async fn a_host_that_requires_post_quantum_proofs_refuses_a_backup_without_the_pq_verifier() {
    let (app, state) = app().await;
    let (user_id, token) = signup(&app, "alice").await;
    let (original, _) = first_device(&app, &token).await;
    let mut strict = state.clone();
    strict.pq_required = true;
    let strict_app = crate::api::router(strict);
    let key = [0x5au8; 32];
    assert_eq!(put_backup(&strict_app, &token, &original, &user_id, &key, None).await.0, StatusCode::UPGRADE_REQUIRED);
    let pq = skwod_crypto::backup::recovery_verifier_pq_proof(&key).unwrap();
    assert_eq!(put_backup(&strict_app, &token, &original, &user_id, &key, Some(pq)).await.0, StatusCode::OK);
}

#[test]
fn the_pq_half_is_checked_when_both_sides_have_it_and_required_only_by_a_strict_host() {
    use crate::keydir::pq_half_holds;
    let (key, other) = ([1u8; 32], [2u8; 32]);
    let verifier = skwod_crypto::backup::recovery_verifier(&key).unwrap();
    let pq = skwod_crypto::backup::recovery_verifier_pq(&key).unwrap();
    let msg = skwod_crypto::backup::recovery_auth_message("u", "rekey", b"d", "n", &[0u8; 32]);
    let good = skwod_crypto::backup::sign_recovery_auth_pq(&key, &msg).unwrap();
    let bad = skwod_crypto::backup::sign_recovery_auth_pq(&other, &msg).unwrap();
    for strict in [false, true] {
        assert!(pq_half_holds(strict, &verifier, Some(&pq), &msg, Some(&good)));
        assert!(!pq_half_holds(strict, &verifier, Some(&pq), &msg, Some(&bad)), "a PQ half that fails is never ignored");
    }
    // Missing on either side: the classical proof alone, only while PQ is not required.
    for (stored, sent) in [(Some(pq.as_slice()), None), (None, Some(good.as_slice())), (None, None)] {
        assert!(pq_half_holds(false, &verifier, stored, &msg, sent));
        assert!(!pq_half_holds(true, &verifier, stored, &msg, sent));
    }
}
