//! Hybrid post-quantum device identity (`pq_identity.rs`): optional PQ keys and co-signatures
//! next to the libsignal ones. Run on SQLite, and on PostgreSQL under `SKWOD_TEST_POSTGRES`.

use axum::http::StatusCode;
use axum::Router;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use skwod_crypto::pq::{self, PqSecret};
use skwod_crypto::store::KyberPreKeyUpload;
use skwod_crypto::SignalStore;

use crate::accounts_tests::{app, b64, devices, first_device, keys, proof, register, secret};
use crate::tests::{login, send, send_proved, share_server, signup};

fn unb64(v: &Value) -> Vec<u8> {
    B64.decode(v.as_str().unwrap()).unwrap()
}

fn kyber_json(k: &KyberPreKeyUpload) -> Value {
    json!({ "id": k.id, "public": b64(&k.public), "signature": b64(&k.signature) })
}

/// One-time Kyber keys as a co-signed batch: (entries with leaf index and path, `kyber_batch`).
fn batch(store: &mut SignalStore, pq: &PqSecret, n: usize) -> (Vec<Value>, Value) {
    let keys = store.generate_one_time_kyber(n).unwrap();
    let leaves: Vec<[u8; 32]> = keys.iter().map(|k| pq::kyber_leaf(k.id, &k.public)).collect();
    let root = pq::kyber_batch_root(&leaves).unwrap();
    let entries = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let mut e = kyber_json(k);
            e["pq_index"] = json!(i);
            e["pq_path"] = json!(pq::kyber_batch_path(&leaves, i).unwrap().iter().map(|h| b64(h)).collect::<Vec<_>>());
            e
        })
        .collect();
    let sig = pq.cosign(&pq::kyber_batch_message(&root, n as u32), &store.identity_key());
    (entries, json!({ "root": b64(&root), "count": n, "pq_signature": b64(&sig) }))
}

/// A registration body with a PQ identity, co-signed prekeys and a batch of `n` one-time Kyber keys.
fn pq_body(store: &mut SignalStore, pq: &PqSecret, user_id: &str, n: usize) -> Value {
    let (mut body, _) = keys(store);
    let ik = store.identity_key();
    crate::accounts_tests::remember_pq(&ik, pq);
    body["pq_public"] = json!(b64(pq.public().as_bytes()));
    body["pq_bind"] = json!(b64(&store.sign_pq_bind(pq, user_id).unwrap()));
    for field in ["signed_prekey", "last_resort_kyber_prekey"] {
        let public = unb64(&body[field]["public"]);
        body[field]["pq_signature"] = json!(b64(&pq.cosign(&public, &ik)));
    }
    if n > 0 {
        let (entries, b) = batch(store, pq, n);
        body["one_time_kyber_prekeys"] = json!(entries);
        body["kyber_batch"] = b;
    }
    body
}

/// Enroll a fresh PQ identity for an already registered device (`token` bound to it).
pub(crate) async fn enroll(app: &Router, token: &str, store: &SignalStore, user_id: &str, device: &str) -> PqSecret {
    let pq = PqSecret::generate();
    let (status, body) = enroll_with(app, token, store, &pq, user_id, device).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    pq
}

async fn enroll_with(app: &Router, token: &str, store: &SignalStore, pq: &PqSecret, user_id: &str, device: &str) -> (StatusCode, Value) {
    let public = pq.public().as_bytes().to_vec();
    let bind = store.sign_pq_bind(pq, user_id).unwrap();
    let payload = skwod_crypto::link::op_payload(&[&public, &bind]);
    let body = json!({ "device_id": device, "pq_public": b64(&public), "pq_bind": b64(&bind) });
    let res = send_proved(app, "POST", "/api/e2ee/devices/pq-identity", token, Some(body), &proof(store, "pq-enroll", user_id, device, &payload)).await;
    if res.0 == StatusCode::OK {
        crate::accounts_tests::remember_pq(&store.identity_key(), pq);
    }
    res
}

async fn bundle(app: &Router, token: &str, user: &str, device: &str, require_pq: bool) -> Value {
    let mut req = json!({ "protocol_version": 2, "user_id": user, "device_id": device });
    if require_pq {
        req["require_pq"] = json!(true);
    }
    let (status, body) = send(app, "POST", "/api/e2ee/prekey-bundle", Some(token), Some(req)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

const PQ_KEYS: [&str; 3] = ["pq_public", "pq_bind", "kyber_batch"];

#[tokio::test]
async fn an_old_style_device_is_served_exactly_as_before() {
    let (app, state) = app().await;
    let (alice, alice_t) = signup(&app, "alice").await;
    let (bob, bob_t) = signup(&app, "bob").await;
    share_server(&state.db, &[&alice, &bob]).await;
    let (_, dev) = first_device(&app, &alice_t).await;
    let listing = devices(&app, &alice_t).await;
    let entry = listing["devices"][0].as_object().unwrap();
    assert!(!entry.contains_key("pq_id") && !entry.contains_key("link_pq_sig"), "{listing}");
    let (_, theirs) = send(&app, "GET", &format!("/api/e2ee/users/{alice}/devices"), Some(&bob_t), None).await;
    assert!(!theirs["devices"][0].as_object().unwrap().contains_key("pq_id"));
    let b = bundle(&app, &bob_t, &alice, &dev, false).await;
    for k in PQ_KEYS {
        assert!(b.get(k).is_none(), "{k} in {b}");
    }
    assert!(b["signed_prekey"].get("pq_signature").is_none() && b["kyber_prekey"].get("pq_signature").is_none());
    let (status, _) = send(&app, "GET", &format!("/api/e2ee/pq-identity?user_id={alice}&device_id={dev}"), Some(&bob_t), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pq_required_is_off_by_default_and_refuses_old_requests_when_on() {
    let (app, state) = app().await;
    assert!(!state.pq_required);
    if std::env::var_os("SKWOD_PQ_REQUIRED").is_none() {
        let fresh = crate::state::AppState::new(state.db.clone(), std::env::temp_dir().join("skwod-pq-default"));
        assert!(!fresh.pq_required, "off unless the operator sets it");
    }
    // Off: an old-style registration goes through (the test above serves it).
    let (_, t) = signup(&app, "carol").await;
    first_device(&app, &t).await;

    let mut strict = crate::tests::test_state().await;
    strict.pq_required = true;
    let app = crate::api::router(strict);
    let (user, token) = signup(&app, "dave").await;
    let mut store = SignalStore::generate();
    let (old, _) = keys(&mut store);
    let (status, body) = send(&app, "POST", "/api/e2ee/devices/register", Some(&token), Some(old)).await;
    assert_eq!(status, StatusCode::UPGRADE_REQUIRED, "{body}");
    let pq = PqSecret::generate();
    let dev = register(&app, &token, pq_body(&mut store, &pq, &user, 2)).await;
    // A replenish of unbatched Kyber keys is refused; EC keys alone are not affected.
    let ky = store.generate_one_time_kyber(1).unwrap();
    let ky_payload = skwod_crypto::link::op_payload(&[&skwod_crypto::link::op_payload(&[]), &skwod_crypto::link::op_payload(&[&ky[0].public])]);
    let body = json!({ "device_id": dev, "one_time_kyber_prekeys": [kyber_json(&ky[0])] });
    let (status, _) = send_proved(&app, "POST", "/api/e2ee/prekeys/replenish", &token, Some(body), &proof(&store, "replenish", &user, &dev, &ky_payload)).await;
    assert_eq!(status, StatusCode::UPGRADE_REQUIRED);
    // A link approval without its PQ parts is refused.
    let newcomer = SignalStore::generate();
    let other = login(&app, "dave").await;
    let (_, created) = send(&app, "POST", "/api/e2ee/link-requests", Some(&other), Some(json!({ "identity_key": b64(&newcomer.identity_key()), "proof": b64(&[0u8; 32]) }))).await;
    let approve = json!({ "device_id": dev, "signature": b64(&store.sign_link(&user, &newcomer.identity_key()).unwrap()), "approval_mac": b64(&[0u8; 32]) });
    let (status, _) = send(&app, "POST", &format!("/api/e2ee/link-requests/{}/approve", created["request_id"].as_str().unwrap()), Some(&token), Some(approve)).await;
    assert_eq!(status, StatusCode::UPGRADE_REQUIRED);
}

#[tokio::test]
async fn a_registration_with_pq_fields_is_checked_stored_listed_and_served() {
    let (app, state) = app().await;
    let (alice, alice_t) = signup(&app, "alice").await;
    let (bob, bob_t) = signup(&app, "bob").await;
    share_server(&state.db, &[&alice, &bob]).await;
    let mut store = SignalStore::generate();
    let pq = PqSecret::generate();

    // Refused: a binding for another account, half an identity, a co-signature by another key,
    // a wrong batch path, a batch co-signed by another key.
    let mut bad = pq_body(&mut store, &pq, "someone-else", 0);
    let (status, _) = send(&app, "POST", "/api/e2ee/devices/register", Some(&alice_t), Some(bad.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    bad = pq_body(&mut store, &pq, &alice, 0);
    bad.as_object_mut().unwrap().remove("pq_bind");
    assert_eq!(send(&app, "POST", "/api/e2ee/devices/register", Some(&alice_t), Some(bad)).await.0, StatusCode::BAD_REQUEST);
    bad = pq_body(&mut store, &pq, &alice, 0);
    bad["signed_prekey"]["pq_signature"] = json!(b64(&PqSecret::generate().cosign(&unb64(&bad["signed_prekey"]["public"]), &store.identity_key())));
    assert_eq!(send(&app, "POST", "/api/e2ee/devices/register", Some(&alice_t), Some(bad)).await.0, StatusCode::BAD_REQUEST);
    bad = pq_body(&mut store, &pq, &alice, 3);
    bad["one_time_kyber_prekeys"][0]["pq_index"] = json!(1);
    assert_eq!(send(&app, "POST", "/api/e2ee/devices/register", Some(&alice_t), Some(bad)).await.0, StatusCode::BAD_REQUEST);
    bad = pq_body(&mut store, &pq, &alice, 3);
    let root = unb64(&bad["kyber_batch"]["root"]);
    bad["kyber_batch"]["pq_signature"] = json!(b64(&PqSecret::generate().cosign(&pq::kyber_batch_message(&root.try_into().unwrap(), 3), &store.identity_key())));
    assert_eq!(send(&app, "POST", "/api/e2ee/devices/register", Some(&alice_t), Some(bad)).await.0, StatusCode::BAD_REQUEST);
    bad = pq_body(&mut store, &pq, &alice, 0);
    bad["pq_public"] = json!(b64(&[1u8; 10]));
    assert_eq!(send(&app, "POST", "/api/e2ee/devices/register", Some(&alice_t), Some(bad)).await.0, StatusCode::BAD_REQUEST);

    let body = pq_body(&mut store, &pq, &alice, 3);
    let (status, res) = send(&app, "POST", "/api/e2ee/devices/register", Some(&alice_t), Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(res["pq_id"], pq.public().id_hex());
    let dev = res["device_id"].as_str().unwrap().to_string();

    // Listings carry the id, not the key.
    assert_eq!(devices(&app, &alice_t).await["devices"][0]["pq_id"], pq.public().id_hex());
    let (_, theirs) = send(&app, "GET", &format!("/api/e2ee/users/{alice}/devices"), Some(&bob_t), None).await;
    assert_eq!(theirs["devices"][0]["pq_id"], pq.public().id_hex());
    assert!(theirs["devices"][0].get("pq_public").is_none());
    // The key itself, for contacts only.
    let (status, full) = send(&app, "GET", &format!("/api/e2ee/pq-identity?user_id={alice}&device_id={dev}"), Some(&bob_t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unb64(&full["pq_public"]), pq.public().as_bytes());
    assert!(pq.public().verify_bind(&alice, &store.identity_key(), &unb64(&full["pq_bind"])));
    let (_, stranger_t) = signup(&app, "mallory").await;
    let (status, _) = send(&app, "GET", &format!("/api/e2ee/pq-identity?user_id={alice}&device_id={dev}"), Some(&stranger_t), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The bundle: identity, co-signed signed prekey, a batched one-time Kyber key with its path.
    let b = bundle(&app, &bob_t, &alice, &dev, false).await;
    let ik = store.identity_key();
    assert_eq!(unb64(&b["pq_public"]), pq.public().as_bytes());
    assert!(pq.public().verify_cosign(&unb64(&b["signed_prekey"]["public"]), &ik, &unb64(&b["signed_prekey"]["pq_signature"])));
    assert_eq!(b["kyber_last_resort"], false);
    let root: [u8; 32] = unb64(&b["kyber_batch"]["root"]).try_into().unwrap();
    let count = b["kyber_batch"]["count"].as_u64().unwrap() as u32;
    assert!(pq.public().verify_cosign(&pq::kyber_batch_message(&root, count), &ik, &unb64(&b["kyber_batch"]["pq_signature"])));
    let k = &b["kyber_prekey"];
    let path: Vec<[u8; 32]> = k["pq_path"].as_array().unwrap().iter().map(|h| unb64(h).try_into().unwrap()).collect();
    let leaf = pq::kyber_leaf(k["id"].as_u64().unwrap() as u32, &unb64(&k["public"]));
    assert!(pq::verify_kyber_batch_path(&root, count, k["pq_index"].as_u64().unwrap() as u32, &leaf, &path));
}

#[tokio::test]
async fn enrolling_a_pq_identity_is_checked_idempotent_set_once_and_reset_by_a_rekey() {
    let (app, _state) = app().await;
    let (alice, token) = signup(&app, "alice").await;
    let (mut store, dev) = first_device(&app, &token).await;
    let pq = PqSecret::generate();
    // A binding by another identity key.
    let public = pq.public().as_bytes().to_vec();
    let bind = SignalStore::generate().sign_pq_bind(&pq, &alice).unwrap();
    let payload = skwod_crypto::link::op_payload(&[&public, &bind]);
    let body = json!({ "device_id": dev, "pq_public": b64(&public), "pq_bind": b64(&bind) });
    let (status, _) = send_proved(&app, "POST", "/api/e2ee/devices/pq-identity", &token, Some(body.clone()), &proof(&store, "pq-enroll", &alice, &dev, &payload)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // No device proof.
    let good = json!({ "device_id": dev, "pq_public": b64(&public), "pq_bind": b64(&store.sign_pq_bind(&pq, &alice).unwrap()) });
    assert_eq!(send(&app, "POST", "/api/e2ee/devices/pq-identity", Some(&token), Some(good)).await.0, StatusCode::FORBIDDEN);

    let (status, res) = enroll_with(&app, &token, &store, &pq, &alice, &dev).await;
    assert_eq!((status, res["pq_id"].as_str()), (StatusCode::OK, Some(pq.public().id_hex().as_str())));
    // The same key again (a fresh binding): fine. Another key: 409.
    assert_eq!(enroll_with(&app, &token, &store, &pq, &alice, &dev).await.0, StatusCode::OK);
    let (status, res) = enroll_with(&app, &token, &store, &PqSecret::generate(), &alice, &dev).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(res["error"], "pq_identity_exists");
    assert_eq!(devices(&app, &token).await["devices"][0]["pq_id"], pq.public().id_hex());

    // A re-key never clears it: without a PQ identity it is refused (409), and the key stays.
    let install = secret(&store);
    let (status, res) = crate::accounts_tests::rekey(&app, &token, &mut store, &install, &alice, &dev, None).await;
    assert_eq!((status, res["error"].as_str()), (StatusCode::CONFLICT, Some("pq_identity_required")), "{res}");
    assert_eq!(devices(&app, &token).await["devices"][0]["pq_id"], pq.public().id_hex());
    // With the same key it goes ahead (co-signed device proof), and the key stays.
    let (status, res) = rekey_pq(&app, &token, &mut store, &install, &alice, &dev, &pq).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(devices(&app, &token).await["devices"][0]["pq_id"], pq.public().id_hex());
}

/// A device's PQ key is replaced or cleared only with the authority of the key on record: an
/// EC-only device proof (all a host, or a holder of the identity key alone, can make) is refused
/// for every device operation of a device that has one, re-keys included.
#[tokio::test]
async fn an_ec_only_device_proof_never_replaces_or_clears_a_pq_key() {
    let (app, _state) = app().await;
    let (alice, token) = signup(&app, "alice").await;
    let (mut store, dev) = first_device(&app, &token).await;
    let pq = enroll(&app, &token, &store, &alice, &dev).await;
    let install = secret(&store);
    let ik = store.identity_key();

    // EC-only (the co-signature left out): a re-key to another PQ key, or to none, is refused.
    let other = PqSecret::generate();
    crate::accounts_tests::forget_pq(&ik);
    let (status, _) = rekey_pq_with(&app, &token, &mut store, &install, &alice, &dev, &other, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = crate::accounts_tests::rekey(&app, &token, &mut store, &install, &alice, &dev, None).await;
    assert_ne!(status, StatusCode::OK);
    // Co-signed by another PQ key: refused too.
    let (status, _) = rekey_pq_with(&app, &token, &mut store, &install, &alice, &dev, &other, Some(&other)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Other device operations: the same.
    let (status, _) = enroll_with(&app, &token, &store, &pq, &alice, &dev).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "an EC-only proof of a device with a PQ key");
    assert_eq!(devices(&app, &token).await["devices"][0]["pq_id"], pq.public().id_hex());

    // Under the key on record: the device moves to a new PQ key.
    let (status, res) = rekey_pq_with(&app, &token, &mut store, &install, &alice, &dev, &other, Some(&pq)).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(devices(&app, &token).await["devices"][0]["pq_id"], other.public().id_hex());
}

/// A re-key carrying `pq` (bound, prekeys co-signed), with the device proof co-signed by the
/// key the test registered for the device.
async fn rekey_pq(app: &Router, token: &str, store: &mut SignalStore, install: &[u8; 32], user_id: &str, device: &str, pq: &PqSecret) -> (StatusCode, Value) {
    rekey_pq_with(app, token, store, install, user_id, device, pq, Some(pq)).await
}

/// The same, the device proof co-signed by `proof_pq` (none: EC only).
#[allow(clippy::too_many_arguments)]
async fn rekey_pq_with(app: &Router, token: &str, store: &mut SignalStore, install: &[u8; 32], user_id: &str, device: &str, pq: &PqSecret, proof_pq: Option<&PqSecret>) -> (StatusCode, Value) {
    use sha2::{Digest, Sha256};
    let mut body = pq_body(store, pq, user_id, 0);
    crate::accounts_tests::forget_pq(&store.identity_key());
    let hash = Sha256::digest(install);
    body["install_hash"] = json!(b64(&hash));
    body["install_secret"] = json!(b64(install));
    let empty = skwod_crypto::link::op_payload(&[]);
    let inner = skwod_crypto::link::op_payload(&[
        &store.registration_id().to_be_bytes(),
        &unb64(&body["signed_prekey"]["public"]),
        &unb64(&body["last_resort_kyber_prekey"]["public"]),
        &[9u8; 32],
        &empty,
        &empty,
    ]);
    let payload = skwod_crypto::link::op_payload(&[&inner, &hash]);
    if let Some(k) = proof_pq {
        crate::accounts_tests::remember_pq(&store.identity_key(), k);
    }
    let p = proof(store, "rekey", user_id, device, &payload);
    let res = send_proved(app, "POST", &format!("/api/e2ee/devices/{device}/rekey"), token, Some(body), &p).await;
    if res.0 == StatusCode::OK {
        crate::accounts_tests::remember_pq(&store.identity_key(), pq);
    }
    res
}

#[tokio::test]
async fn prekey_uploads_check_co_signatures_and_batch_paths_once_a_device_has_a_pq_key() {
    let (app, state) = app().await;
    let (alice, token) = signup(&app, "alice").await;
    let (bob, bob_t) = signup(&app, "bob").await;
    share_server(&state.db, &[&alice, &bob]).await;
    let (mut store, dev) = first_device(&app, &token).await;
    let ik = store.identity_key();

    // Without a PQ key: an old-style rotation, and one whose co-signature is stored as given.
    let rotate = |store: &mut SignalStore| {
        let spk = store.generate_signed_prekey().unwrap();
        let body = json!({ "device_id": dev, "signed_prekey": { "id": spk.id, "public": b64(&spk.public), "signature": b64(&spk.signature) } });
        let payload = skwod_crypto::link::op_payload(&[&spk.public, &[]]);
        (body, payload)
    };
    let (body, payload) = rotate(&mut store);
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/spk/rotate", &token, Some(body), &proof(&store, "spk-rotate", &alice, &dev, &payload)).await.0, StatusCode::OK);

    let pq = enroll(&app, &token, &store, &alice, &dev).await;
    // With one: a co-signature by another key is refused, the right one stored and served.
    let spk = store.generate_signed_prekey().unwrap();
    let payload = skwod_crypto::link::op_payload(&[&spk.public, &[]]);
    let wrong = json!({ "device_id": dev, "signed_prekey": { "id": spk.id, "public": b64(&spk.public), "signature": b64(&spk.signature), "pq_signature": b64(&PqSecret::generate().cosign(&spk.public, &ik)) } });
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/spk/rotate", &token, Some(wrong), &proof(&store, "spk-rotate", &alice, &dev, &payload)).await.0, StatusCode::BAD_REQUEST);
    let right = json!({ "device_id": dev, "signed_prekey": { "id": spk.id, "public": b64(&spk.public), "signature": b64(&spk.signature), "pq_signature": b64(&pq.cosign(&spk.public, &ik)) } });
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/spk/rotate", &token, Some(right), &proof(&store, "spk-rotate", &alice, &dev, &payload)).await.0, StatusCode::OK);
    let b = bundle(&app, &bob_t, &alice, &dev, false).await;
    assert_eq!(unb64(&b["signed_prekey"]["public"]), spk.public);
    assert!(pq.public().verify_cosign(&spk.public, &ik, &unb64(&b["signed_prekey"]["pq_signature"])));
    // An unsigned rotation afterwards serves no stale co-signature.
    let (body, payload) = rotate(&mut store);
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/spk/rotate", &token, Some(body), &proof(&store, "spk-rotate", &alice, &dev, &payload)).await.0, StatusCode::OK);
    assert!(bundle(&app, &bob_t, &alice, &dev, false).await["signed_prekey"].get("pq_signature").is_none());

    // Replenish: the device-proof payload is unchanged by the batch fields.
    let replenish = |entries: &Vec<Value>, batch: Option<&Value>| {
        let publics: Vec<Vec<u8>> = entries.iter().map(|e| unb64(&e["public"])).collect();
        let refs: Vec<&[u8]> = publics.iter().map(|p| p.as_slice()).collect();
        let payload = skwod_crypto::link::op_payload(&[&skwod_crypto::link::op_payload(&[]), &skwod_crypto::link::op_payload(&refs)]);
        let mut body = json!({ "device_id": dev, "one_time_kyber_prekeys": entries });
        if let Some(b) = batch {
            body["kyber_batch"] = b.clone();
        }
        (body, payload)
    };
    // A batch without its co-signature, or with a broken path: refused.
    let (entries, b) = batch(&mut store, &pq, 4);
    let mut unsigned = b.clone();
    unsigned.as_object_mut().unwrap().remove("pq_signature");
    let (body, payload) = replenish(&entries, Some(&unsigned));
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/prekeys/replenish", &token, Some(body), &proof(&store, "replenish", &alice, &dev, &payload)).await.0, StatusCode::BAD_REQUEST);
    let mut broken = entries.clone();
    broken[2]["pq_path"][0] = json!(b64(&[0u8; 32]));
    let (body, payload) = replenish(&broken, Some(&b));
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/prekeys/replenish", &token, Some(body), &proof(&store, "replenish", &alice, &dev, &payload)).await.0, StatusCode::BAD_REQUEST);
    // Leaf fields without a batch.
    let (body, payload) = replenish(&entries, None);
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/prekeys/replenish", &token, Some(body), &proof(&store, "replenish", &alice, &dev, &payload)).await.0, StatusCode::BAD_REQUEST);
    // The batch in two uploads: one stored batch row.
    let (body, payload) = replenish(&entries[..2].to_vec(), Some(&b));
    let (status, res) = send_proved(&app, "POST", "/api/e2ee/prekeys/replenish", &token, Some(body), &proof(&store, "replenish", &alice, &dev, &payload)).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let (body, payload) = replenish(&entries[2..].to_vec(), Some(&b));
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/prekeys/replenish", &token, Some(body), &proof(&store, "replenish", &alice, &dev, &payload)).await.0, StatusCode::OK);
    let batches: i64 = sqlx::query_scalar("SELECT count(*) FROM pq_kyber_batches WHERE user_id = $1").bind(&alice).fetch_one(&state.db).await.unwrap();
    assert_eq!(batches, 1);
    let served = bundle(&app, &bob_t, &alice, &dev, false).await;
    assert!(served["kyber_prekey"]["pq_index"].is_u64() && served["kyber_batch"]["count"] == 4, "{served}");
}

#[tokio::test]
async fn require_pq_serves_only_batched_one_time_keys_or_the_last_resort() {
    let (app, state) = app().await;
    let (alice, token) = signup(&app, "alice").await;
    let (bob, bob_t) = signup(&app, "bob").await;
    share_server(&state.db, &[&alice, &bob]).await;
    let mut store = SignalStore::generate();
    let pq = PqSecret::generate();
    // One unbatched one-time Kyber key at registration.
    let mut body = pq_body(&mut store, &pq, &alice, 0);
    let plain = store.generate_one_time_kyber(1).unwrap();
    body["one_time_kyber_prekeys"] = json!([kyber_json(&plain[0])]);
    let dev = register(&app, &token, body).await;

    // Only an unbatched key left: `require_pq` takes the last-resort key, with its co-signature.
    let b = bundle(&app, &bob_t, &alice, &dev, true).await;
    assert_eq!(b["kyber_last_resort"], true);
    assert!(pq.public().verify_cosign(&unb64(&b["kyber_prekey"]["public"]), &store.identity_key(), &unb64(&b["kyber_prekey"]["pq_signature"])));

    let (entries, batch) = batch(&mut store, &pq, 1);
    let public = unb64(&entries[0]["public"]);
    let payload = skwod_crypto::link::op_payload(&[&skwod_crypto::link::op_payload(&[]), &skwod_crypto::link::op_payload(&[&public])]);
    let req = json!({ "device_id": dev, "one_time_kyber_prekeys": entries, "kyber_batch": batch });
    assert_eq!(send_proved(&app, "POST", "/api/e2ee/prekeys/replenish", &token, Some(req), &proof(&store, "replenish", &alice, &dev, &payload)).await.0, StatusCode::OK);
    // `require_pq` takes the batched key, not the older unbatched one.
    let b = bundle(&app, &bob_t, &alice, &dev, true).await;
    assert_eq!((b["kyber_last_resort"].as_bool(), unb64(&b["kyber_prekey"]["public"])), (Some(false), public));
    assert_eq!(b["kyber_prekey"]["pq_index"], 0);
    // A device with a PQ key is served that way whether or not the sender asks: a sender that
    // has not anchored its key yet refuses an unbatched one-time key just the same. The
    // unbatched key (from before the device had its key) is never served.
    let b = bundle(&app, &bob_t, &alice, &dev, false).await;
    assert_eq!(b["kyber_last_resort"], true);
    assert_ne!(unb64(&b["kyber_prekey"]["public"]), plain[0].public);
    assert!(pq.public().verify_cosign(&unb64(&b["kyber_prekey"]["public"]), &store.identity_key(), &unb64(&b["kyber_prekey"]["pq_signature"])));
    // And it is told its prekeys are co-signed (a device without a PQ key is told nothing).
    let (_, counts) = send(&app, "GET", &format!("/api/e2ee/prekeys/count?device_id={dev}"), Some(&token), None).await;
    assert_eq!(counts["pq_signed"], true, "{counts}");
    // The unbatched key is still stored, and not counted: it will never be served, so the
    // device is told it has none left and uploads a co-signed batch.
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM one_time_prekeys WHERE device_id = $1 AND kind = 'kyber' AND used = 0").bind(&dev).fetch_one(&state.db).await.unwrap();
    assert_eq!((stored, counts["kyber_remaining"].as_i64()), (1, Some(0)), "{counts}");
    sqlx::query("UPDATE user_devices SET signed_prekey_pq_sig = NULL WHERE device_id = $1").bind(&dev).execute(&state.db).await.unwrap();
    let (_, counts) = send(&app, "GET", &format!("/api/e2ee/prekeys/count?device_id={dev}"), Some(&token), None).await;
    assert_eq!(counts["pq_signed"], false, "{counts}");
    sqlx::query("UPDATE user_devices SET pq_identity = NULL, pq_bind = NULL WHERE device_id = $1").bind(&dev).execute(&state.db).await.unwrap();
    let (_, counts) = send(&app, "GET", &format!("/api/e2ee/prekeys/count?device_id={dev}"), Some(&token), None).await;
    assert!(counts.get("pq_signed").is_none(), "{counts}");
    assert_eq!(counts["kyber_remaining"], 1, "without a PQ key it is served, and counted");
}

#[tokio::test]
async fn link_requests_relay_pq_parts_and_registration_checks_the_link_co_signature() {
    let (app, _state) = app().await;
    let (alice, phone_t) = signup(&app, "alice").await;
    let (phone, phone_dev) = first_device(&app, &phone_t).await;
    let phone_pq = enroll(&app, &phone_t, &phone, &alice, &phone_dev).await;

    let laptop_t = login(&app, "alice").await;
    let mut laptop = SignalStore::generate();
    let laptop_pq = PqSecret::generate();
    let ik = laptop.identity_key();
    let request = json!({ "identity_key": b64(&ik), "proof": b64(&[0u8; 32]), "pq_public": b64(laptop_pq.public().as_bytes()), "proof_v2": b64(&[5u8; 32]) });
    let (status, created) = send(&app, "POST", "/api/e2ee/link-requests", Some(&laptop_t), Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["request_id"].as_str().unwrap().to_string();
    let (_, list) = send(&app, "GET", "/api/e2ee/link-requests", Some(&phone_t), None).await;
    assert_eq!(unb64(&list["requests"][0]["pq_public"]), laptop_pq.public().as_bytes());
    assert_eq!(unb64(&list["requests"][0]["proof_v2"]), [5u8; 32]);
    // A PQ public key of the wrong length is refused.
    let wrong = json!({ "identity_key": b64(&SignalStore::generate().identity_key()), "proof": b64(&[0u8; 32]), "pq_public": b64(&[1u8; 64]) });
    assert_eq!(send(&app, "POST", "/api/e2ee/link-requests", Some(&laptop_t), Some(wrong)).await.0, StatusCode::BAD_REQUEST);

    let sig = phone.sign_link(&alice, &ik).unwrap();
    let link_pq = phone_pq.cosign(&skwod_crypto::link::link_message(&alice, &ik), &phone.identity_key());
    let approve = json!({
        "device_id": phone_dev, "signature": b64(&sig), "approval_mac": b64(&[0u8; 32]),
        "pq_signature": b64(&link_pq), "pq_public": b64(phone_pq.public().as_bytes()), "approval_mac_v2": b64(&[6u8; 32]),
    });
    let (status, res) = send(&app, "POST", &format!("/api/e2ee/link-requests/{id}/approve"), Some(&phone_t), Some(approve)).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let (_, polled) = send(&app, "GET", &format!("/api/e2ee/link-requests/{id}"), Some(&laptop_t), None).await;
    assert_eq!(unb64(&polled["pq_signature"]), link_pq);
    assert_eq!(unb64(&polled["pq_public"]), phone_pq.public().as_bytes());
    assert_eq!(unb64(&polled["approval_mac_v2"]), [6u8; 32]);

    // The linker has a PQ key: a link co-signature by another key is refused.
    let mut body = pq_body(&mut laptop, &laptop_pq, &alice, 0);
    body["link"] = json!({ "device_id": phone_dev, "signature": b64(&sig), "pq_signature": b64(&PqSecret::generate().cosign(&skwod_crypto::link::link_message(&alice, &ik), &phone.identity_key())) });
    assert_eq!(send(&app, "POST", "/api/e2ee/devices/register", Some(&laptop_t), Some(body.clone())).await.0, StatusCode::BAD_REQUEST);
    body["link"]["pq_signature"] = json!(b64(&link_pq));
    let dev = register(&app, &laptop_t, body).await;
    let listing = devices(&app, &phone_t).await;
    let entry = listing["devices"].as_array().unwrap().iter().find(|d| d["device_id"] == dev.as_str()).unwrap().clone();
    assert_eq!(unb64(&entry["link_pq_sig"]), link_pq);
    assert_eq!(entry["pq_id"], laptop_pq.public().id_hex());
}

#[tokio::test]
async fn member_approvals_carry_a_checked_co_signature() {
    let state = crate::tests::test_state().await;
    let (app, owner, owner_t, server, _) = crate::audit_tests::hosted(&state).await;
    let (member, _) = crate::audit_tests::member(&app, &owner_t, &server, "bob").await;
    let (store, dev) = first_device(&app, &owner_t).await;
    let path = format!("/api/servers/{server}/member-approvals");
    let ts = crate::state::now_ms();
    let message = skwod_crypto::link::member_approval_message(&server, &member, &owner, ts);
    let approval = |pq_sig: Option<Vec<u8>>| {
        let mut a = json!({ "user_id": member, "approver_device_id": dev, "ts": ts, "signature": b64(&store.sign_member_approval(&server, &member, &owner, ts).unwrap()) });
        if let Some(s) = pq_sig {
            a["pq_signature"] = json!(b64(&s));
        }
        a
    };
    // Old style: stored, listed without the field.
    assert_eq!(send(&app, "POST", &path, Some(&owner_t), Some(approval(None))).await.0, StatusCode::OK);
    let (_, list) = send(&app, "GET", &path, Some(&owner_t), None).await;
    assert!(list["approvals"][0].get("pq_signature").is_none());

    let pq = enroll(&app, &owner_t, &store, &owner, &dev).await;
    let other = PqSecret::generate().cosign(&message, &store.identity_key());
    assert_eq!(send(&app, "POST", &path, Some(&owner_t), Some(approval(Some(other)))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, "POST", &path, Some(&owner_t), Some(approval(Some(vec![0u8; 12])))).await.0, StatusCode::BAD_REQUEST);
    let good = pq.cosign(&message, &store.identity_key());
    assert_eq!(send(&app, "POST", &path, Some(&owner_t), Some(approval(Some(good.clone())))).await.0, StatusCode::OK);
    let (_, list) = send(&app, "GET", &path, Some(&owner_t), None).await;
    assert_eq!(unb64(&list["approvals"][0]["pq_signature"]), good);
    // A later approval without one replaces the co-signature too.
    assert_eq!(send(&app, "POST", &path, Some(&owner_t), Some(approval(None))).await.0, StatusCode::OK);
    let (_, list) = send(&app, "GET", &path, Some(&owner_t), None).await;
    assert!(list["approvals"][0].get("pq_signature").is_none());
}

#[tokio::test]
async fn owner_statements_carry_a_checked_co_signature() {
    use skwod_crypto::link::{self, OwnerStatement};
    let state = crate::tests::test_state().await;
    let (app, owner, owner_t, server, _) = crate::audit_tests::hosted(&state).await;
    let (store, dev) = first_device(&app, &owner_t).await;
    let pq = enroll(&app, &owner_t, &store, &owner, &dev).await;
    let put = |seq: u64, pq_sig: Option<Vec<u8>>| {
        let st = OwnerStatement {
            v: link::OWNER_STATEMENT_V1,
            kind: link::STATEMENT_RETENTION.into(),
            server_id: server.clone(),
            object: String::new(),
            body: link::retention_body(0),
            seq,
            at: crate::state::now_ms(),
            device_id: dev.clone(),
        };
        let mut wire = json!({ "statement": {
            "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
            "seq": st.seq, "at": st.at, "device_id": st.device_id, "signature": b64(&store.sign_owner_statement(&st).unwrap()),
        }});
        let sig = pq_sig.unwrap_or_else(|| pq.cosign(&st.message(), &store.identity_key()));
        if !sig.is_empty() {
            wire["statement"]["pq_signature"] = json!(b64(&sig));
        }
        let p = proof(&store, "retention-policy", &owner, &server, &st.message());
        (wire, p, sig)
    };
    let (wire, p, _) = put(1, Some(PqSecret::generate().cosign(b"other", &store.identity_key())));
    assert_eq!(send_proved(&app, "PUT", &format!("/api/servers/{server}/retention"), &owner_t, Some(wire), &p).await.0, StatusCode::BAD_REQUEST);
    let (wire, p, sig) = put(1, None);
    let (status, res) = send_proved(&app, "PUT", &format!("/api/servers/{server}/retention"), &owner_t, Some(wire), &p).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let (_, got) = send(&app, "GET", &format!("/api/servers/{server}/retention"), Some(&owner_t), None).await;
    assert_eq!(unb64(&got["statement"]["pq_signature"]), sig);
    let (_, all) = send(&app, "GET", &format!("/api/servers/{server}/statements"), Some(&owner_t), None).await;
    assert_eq!(unb64(&all["statements"][0]["pq_signature"]), sig);
    // A newer one without a co-signature: served without one.
    let (wire, p, _) = put(2, Some(Vec::new()));
    assert_eq!(send_proved(&app, "PUT", &format!("/api/servers/{server}/retention"), &owner_t, Some(wire), &p).await.0, StatusCode::OK);
    let (_, got) = send(&app, "GET", &format!("/api/servers/{server}/retention"), Some(&owner_t), None).await;
    assert!(got["statement"].get("pq_signature").is_none(), "{got}");
}

#[tokio::test]
async fn a_record_signed_before_enrollment_can_be_co_signed_by_its_device_only() {
    use skwod_crypto::link::{self, OwnerStatement};
    let state = crate::tests::test_state().await;
    let (app, owner, owner_t, server, _) = crate::audit_tests::hosted(&state).await;
    let (member, member_t) = crate::audit_tests::member(&app, &owner_t, &server, "bob").await;
    let (store, dev) = first_device(&app, &owner_t).await;
    // Signed and stored while the device had no PQ key.
    let ts = crate::state::now_ms();
    let message = link::member_approval_message(&server, &member, &owner, ts);
    let approval = json!({ "user_id": member, "approver_device_id": dev, "ts": ts, "signature": b64(&store.sign_member_approval(&server, &member, &owner, ts).unwrap()) });
    let path = format!("/api/servers/{server}/member-approvals");
    assert_eq!(send(&app, "POST", &path, Some(&owner_t), Some(approval)).await.0, StatusCode::OK);
    let st = OwnerStatement {
        v: link::OWNER_STATEMENT_V1,
        kind: link::STATEMENT_RETENTION.into(),
        server_id: server.clone(),
        object: String::new(),
        body: link::retention_body(0),
        seq: 1,
        at: crate::state::now_ms(),
        device_id: dev.clone(),
    };
    let wire = json!({ "statement": {
        "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
        "seq": st.seq, "at": st.at, "device_id": st.device_id, "signature": b64(&store.sign_owner_statement(&st).unwrap()),
    }});
    let p = proof(&store, "retention-policy", &owner, &server, &st.message());
    assert_eq!(send_proved(&app, "PUT", &format!("/api/servers/{server}/retention"), &owner_t, Some(wire), &p).await.0, StatusCode::OK);

    let cosign = |kind: &str, sig: &[u8]| {
        let mut b = json!({ "kind": kind, "server_id": server, "pq_signature": b64(sig) });
        if kind == "member_approval" {
            b["user_id"] = json!(member);
        } else {
            b["statement_kind"] = json!(link::STATEMENT_RETENTION);
            b["object"] = json!("");
        }
        b
    };
    // No PQ key yet: nothing to check it against.
    let early = PqSecret::generate().cosign(&message, &store.identity_key());
    assert_eq!(send(&app, "POST", "/api/pq/cosign-record", Some(&owner_t), Some(cosign("member_approval", &early))).await.0, StatusCode::CONFLICT);

    let pq = enroll(&app, &owner_t, &store, &owner, &dev).await;
    // Another key's co-signature, or one over another message: refused, nothing stored.
    let other = PqSecret::generate().cosign(&message, &store.identity_key());
    assert_eq!(send(&app, "POST", "/api/pq/cosign-record", Some(&owner_t), Some(cosign("member_approval", &other))).await.0, StatusCode::BAD_REQUEST);
    let wrong = pq.cosign(b"something else", &store.identity_key());
    assert_eq!(send(&app, "POST", "/api/pq/cosign-record", Some(&owner_t), Some(cosign("member_approval", &wrong))).await.0, StatusCode::BAD_REQUEST);
    // Another account cannot co-sign someone else's record (it is not theirs to find).
    let (status, res) = send(&app, "POST", "/api/pq/cosign-record", Some(&member_t), Some(cosign("member_approval", &other))).await;
    assert_eq!((status, res["updated"].as_bool()), (StatusCode::OK, Some(false)));
    let (status, _) = send(&app, "POST", "/api/pq/cosign-record", Some(&member_t), Some(cosign("owner_statement", &pq.cosign(&st.message(), &store.identity_key())))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The signing device's own co-signature: stored, record otherwise unchanged.
    let good = pq.cosign(&message, &store.identity_key());
    let (status, res) = send(&app, "POST", "/api/pq/cosign-record", Some(&owner_t), Some(cosign("member_approval", &good))).await;
    assert_eq!((status, res["updated"].as_bool()), (StatusCode::OK, Some(true)), "{res}");
    let (_, list) = send(&app, "GET", &path, Some(&owner_t), None).await;
    assert_eq!(unb64(&list["approvals"][0]["pq_signature"]), good);
    assert_eq!(list["approvals"][0]["ts"].as_i64(), Some(ts));
    // Once co-signed it is never replaced this way.
    let (_, res) = send(&app, "POST", "/api/pq/cosign-record", Some(&owner_t), Some(cosign("member_approval", &good))).await;
    assert_eq!(res["updated"].as_bool(), Some(false));

    let good = pq.cosign(&st.message(), &store.identity_key());
    let (status, res) = send(&app, "POST", "/api/pq/cosign-record", Some(&owner_t), Some(cosign("owner_statement", &good))).await;
    assert_eq!((status, res["updated"].as_bool()), (StatusCode::OK, Some(true)), "{res}");
    let (_, got) = send(&app, "GET", &format!("/api/servers/{server}/retention"), Some(&owner_t), None).await;
    assert_eq!(unb64(&got["statement"]["pq_signature"]), good);
    assert_eq!(send(&app, "POST", "/api/pq/cosign-record", Some(&owner_t), Some(json!({ "kind": "nope", "pq_signature": b64(&good) }))).await.0, StatusCode::BAD_REQUEST);
}
