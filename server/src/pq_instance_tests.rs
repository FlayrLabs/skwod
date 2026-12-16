//! The post-quantum instance key (`pq_instance.rs`): generated once, versioned in storage, served
//! with the identity, co-signing everything the Ed25519 instance key signs, and answering the
//! channel-bound p2p host proof.

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use skwod_crypto::instance::{self, HostBinding};
use skwod_crypto::pq::PqPublic;

use crate::api;
use crate::tests::{send, signup, test_app, test_state};

fn unb64(v: &Value) -> Vec<u8> {
    B64.decode(v.as_str().unwrap()).unwrap()
}

async fn identity(app: &axum::Router) -> (Vec<u8>, PqPublic) {
    let (status, id) = send(app, "GET", "/api/instance/identity", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let ed = unb64(&id["server_public"]);
    let pq = PqPublic::decode(&unb64(&id["pq_instance_key"])).expect("a PQ instance key");
    assert_eq!(id["pq_instance_id"].as_str().unwrap(), instance::pq_id_b32(&pq.id()), "the id names the key");
    (ed, pq)
}

#[tokio::test]
async fn the_pq_instance_key_is_made_once_and_served_with_the_identity() {
    let state = test_state().await;
    let app = api::router(state.clone());
    let (_, pq1) = identity(&app).await;
    let (_, pq2) = identity(&app).await;
    assert_eq!(pq1, pq2, "stable");
    // Stored versioned; a fresh state over the same database loads the same key.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT value FROM instance_secrets WHERE name = $1").bind(instance::PQ_INSTANCE_SECRET_NAME).fetch_one(&state.db).await.unwrap();
    assert!(stored.starts_with(instance::PQ_INSTANCE_SECRET_MAGIC));
    assert_eq!(instance::decode_pq_instance_secret(&stored).unwrap().public(), pq1);
    // The exporter label is the one the transport uses.
    assert_eq!(instance::PQ_HOST_EXPORTER_LABEL, skwod_net::hostproof::EXPORTER_LABEL);
}

#[tokio::test]
async fn a_stored_key_that_does_not_read_is_never_replaced() {
    let state = test_state().await;
    sqlx::query("INSERT INTO instance_secrets (name, value, created_at) VALUES ($1, $2, 0)")
        .bind(instance::PQ_INSTANCE_SECRET_NAME)
        .bind(b"SKWDPQI\x02garbage".to_vec())
        .execute(&state.db)
        .await
        .unwrap();
    assert!(crate::pq_instance::pq_instance(&state).await.is_err());
    let app = api::router(state.clone());
    let (status, _) = send(&app, "GET", "/api/instance/identity", None, None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let stored: Vec<u8> = sqlx::query_scalar("SELECT value FROM instance_secrets WHERE name = $1").bind(instance::PQ_INSTANCE_SECRET_NAME).fetch_one(&state.db).await.unwrap();
    assert_eq!(stored, b"SKWDPQI\x02garbage".to_vec(), "left as it was");
}

#[tokio::test]
async fn everything_the_instance_key_signs_is_pq_cosigned() {
    let (app, db) = test_app().await;
    let (ed, pq) = identity(&app).await;
    // The sealed-sender root binding.
    let (_, tr) = send(&app, "GET", "/api/e2ee/trust-root", None, None).await;
    let root = unb64(&tr["trust_root_public"]);
    let m = skwod_crypto::certs::root_binding_message(&root);
    assert!(instance::pq_verify(&pq, &ed, &m, &unb64(&tr["pq_signature"])));
    assert!(!instance::pq_verify(&pq, &ed, b"other", &unb64(&tr["pq_signature"])));
    // Owner attestations.
    let (owner_id, owner) = signup(&app, "pqowner").await;
    let (status, body) = send(&app, "POST", "/api/servers", Some(&owner), Some(json!({ "name_ciphertext": B64.encode(b"s") }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let server_id = body["server_id"].as_str().unwrap().to_string();
    let (_, att) = send(&app, "GET", &format!("/api/servers/{server_id}/owner-attestation"), Some(&owner), None).await;
    let m = instance::owner_attestation_message(&server_id, &owner_id).unwrap();
    assert!(instance::pq_verify(&pq, &ed, &m, &unb64(&att["pq_signature"])));
    // The instance-owner record.
    sqlx::query("INSERT INTO instance_secrets (name, value, created_at) VALUES ('owner_user_id', $1, 0)").bind(owner_id.as_bytes()).execute(&db).await.unwrap();
    let (_, io) = send(&app, "GET", "/api/instance/owner-attestation", Some(&owner), None).await;
    assert!(instance::pq_verify(&pq, &ed, &instance::instance_owner_message(&owner_id), &unb64(&io["pq_signature"])));
}

#[tokio::test]
async fn address_records_and_origin_proofs_are_pq_cosigned() {
    let mut state = test_state().await;
    state.public_urls = std::sync::Arc::new(vec!["https://real.example".to_string()]);
    let app = api::router(state);
    let (ed, pq) = identity(&app).await;
    let (_, rec) = send(&app, "GET", "/api/instance/address-record", None, None).await;
    let m = instance::address_record_message(rec["address"].as_str().unwrap(), rec["ts"].as_i64().unwrap());
    assert!(instance::pq_verify(&pq, &ed, &m, &unb64(&rec["pq_signature"])));
    let nonce = [3u8; 32];
    let (status, proof) = send(&app, "POST", "/api/instance/prove", None, Some(json!({ "nonce": B64.encode(nonce), "origin": "https://real.example" }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(proof["pq_binding"], "origin");
    let m = instance::pq_host_message(&nonce, HostBinding::Origin("https://real.example"));
    assert!(instance::pq_verify(&pq, &ed, &m, &unb64(&proof["pq_signature"])));
    assert!(!instance::pq_verify(&pq, &ed, &instance::pq_host_message(&nonce, HostBinding::Origin("https://other.example")), &unb64(&proof["pq_signature"])));
}

#[tokio::test]
async fn the_p2p_host_proof_is_bound_to_the_connection() {
    let state = test_state().await;
    let app = api::router(state.clone());
    let (_, pq) = identity(&app).await;
    let (nonce, exporter, node) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let answer = crate::pq_instance::host_proof(&state, nonce, exporter, node).await.unwrap();
    let msg = instance::pq_host_message(&nonce, HostBinding::TlsExporter { exporter: &exporter, node_id: &node });
    assert_eq!(instance::pq_check_host_answer(&answer, &msg, Some(&pq.id())).unwrap(), pq);
    let other = instance::pq_host_message(&nonce, HostBinding::TlsExporter { exporter: &[9u8; 32], node_id: &node });
    assert!(instance::pq_check_host_answer(&answer, &other, Some(&pq.id())).is_none(), "another TLS session");
}
