//! Post-quantum mailbox keys (`mailbox_key.rs`): publishing, serving, and the deposit rules
//! (both forms accepted by default; `SKWOD_PQ_SEAL_REQUIRED` refuses unwrapped mail for devices
//! with a key). Run on SQLite, and on PostgreSQL under `SKWOD_TEST_POSTGRES`.

use axum::http::StatusCode;
use axum::Router;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use skwod_crypto::mailbox::{self, MailboxSecret};
use skwod_crypto::pq::PqSecret;
use skwod_crypto::SignalStore;

use crate::accounts_tests::{app, b64, first_device, proof};
use crate::pq_tests::enroll;
use crate::tests::{send, send_proved, share_server, signup};

/// The upload body and its device proof for `secret` as key `id` made at `at`.
fn upload(store: &SignalStore, pq: &PqSecret, user: &str, dev: &str, secret: &MailboxSecret, id: u32, at: u64) -> (Value, String, Vec<u8>) {
    let record = secret.record(id, at).encode();
    let sig = store.sign_mailbox_key(user, &record).unwrap();
    let cosig = pq.cosign(&mailbox::key_message(user, &store.identity_key(), &record), &store.identity_key());
    signed_upload(store, user, dev, &record, &sig, &cosig)
}

fn signed_upload(store: &SignalStore, user: &str, dev: &str, record: &[u8], sig: &[u8], cosig: &[u8]) -> (Value, String, Vec<u8>) {
    let payload = skwod_crypto::link::op_payload(&[record, sig, cosig]);
    let body = json!({ "device_id": dev, "record": b64(record), "signature": b64(sig), "pq_signature": b64(cosig) });
    (body, proof(store, "mailbox-key", user, dev, &payload), record.to_vec())
}

async fn publish(app: &Router, token: &str, up: &(Value, String, Vec<u8>)) -> (StatusCode, Value) {
    send_proved(app, "POST", "/api/e2ee/devices/mailbox-key", token, Some(up.0.clone()), &up.1).await
}

async fn served(app: &Router, token: &str, user: &str, dev: &str) -> (StatusCode, Value) {
    send(app, "GET", &format!("/api/e2ee/mailbox-key?user_id={user}&device_id={dev}"), Some(token), None).await
}

async fn deposit(app: &Router, user: &str, dev: &str, envelope: &[u8]) -> (StatusCode, Value) {
    let m = json!({ "user_id": user, "device_id": dev, "delivery_key": b64(&[9u8; 32]), "envelope": b64(envelope) });
    send(app, "POST", "/api/e2ee/sealed/send", None, Some(json!({ "messages": [m] }))).await
}

#[tokio::test]
async fn a_mailbox_key_needs_a_pq_identity_and_both_signatures() {
    let (app, state) = app().await;
    let (alice, alice_t) = signup(&app, "alice").await;
    let (bob, bob_t) = signup(&app, "bob").await;
    share_server(&state.db, &[&alice, &bob]).await;
    let (store, dev) = first_device(&app, &alice_t).await;
    let secret = MailboxSecret::generate();

    // No PQ identity on the server yet: nothing to check the co-signature against.
    let stand_in = PqSecret::generate();
    let (status, body) = publish(&app, &alice_t, &upload(&store, &stand_in, &alice, &dev, &secret, 1, 1000)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let pq = enroll(&app, &alice_t, &store, &alice, &dev).await;

    // A co-signature by any other PQ key, or a bad EC half, is refused.
    let (status, _) = publish(&app, &alice_t, &upload(&store, &stand_in, &alice, &dev, &secret, 1, 1000)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let record = secret.record(1, 1000).encode();
    let cosig = pq.cosign(&mailbox::key_message(&alice, &store.identity_key(), &record), &store.identity_key());
    let wrong_ec = SignalStore::generate().sign_mailbox_key(&alice, &record).unwrap();
    let (status, _) = publish(&app, &alice_t, &signed_upload(&store, &alice, &dev, &record, &wrong_ec, &cosig)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Without the device proof (a session token alone) it is refused.
    let up = upload(&store, &pq, &alice, &dev, &secret, 1, 1000);
    let (status, _) = send(&app, "POST", "/api/e2ee/devices/mailbox-key", Some(&alice_t), Some(up.0.clone())).await;
    assert!(status.is_client_error(), "{status}");

    // Valid: stored, served by the route and in the prekey bundle, with the hint.
    let (status, body) = publish(&app, &alice_t, &up).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mailbox_key_id"], json!(mailbox::record_hint(&up.2)));
    let (status, got) = served(&app, &bob_t, &alice, &dev).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    let rec = B64.decode(got["mailbox_key"]["record"].as_str().unwrap()).unwrap();
    assert_eq!(rec, up.2);
    let key = mailbox::verify_record(
        &alice,
        &store.identity_key(),
        &pq.public(),
        &rec,
        &B64.decode(got["mailbox_key"]["signature"].as_str().unwrap()).unwrap(),
        &B64.decode(got["mailbox_key"]["pq_signature"].as_str().unwrap()).unwrap(),
    );
    assert_eq!(key.map(|k| k.key_id), Some(1), "what is served verifies under the device's keys");
    let (status, bundle) = send(&app, "POST", "/api/e2ee/prekey-bundle", Some(&bob_t), Some(json!({ "protocol_version": 2, "user_id": alice, "device_id": dev }))).await;
    assert_eq!(status, StatusCode::OK, "{bundle}");
    assert_eq!(bundle["mailbox_key"]["record"], got["mailbox_key"]["record"], "next to the delivery key");
    // Listings carry the record's hint, so senders notice a new key without asking each time.
    let (_, listing) = send(&app, "GET", &format!("/api/e2ee/users/{alice}/devices"), Some(&bob_t), None).await;
    let hint = json!(mailbox::record_hint(&B64.decode(got["mailbox_key"]["record"].as_str().unwrap()).unwrap()));
    assert_eq!(listing["devices"][0]["mailbox_key_id"], hint, "{listing}");
    let (_, own) = send(&app, "GET", "/api/e2ee/devices", Some(&alice_t), None).await;
    assert_eq!(own["devices"][0]["mailbox_key_id"], hint, "{own}");

    // The same record again is a no-op; an older one is refused; a newer one replaces it.
    assert_eq!(publish(&app, &alice_t, &upload(&store, &pq, &alice, &dev, &secret, 1, 1000)).await.0, StatusCode::OK);
    let older = upload(&store, &pq, &alice, &dev, &MailboxSecret::generate(), 2, 999);
    assert_eq!(publish(&app, &alice_t, &older).await.0, StatusCode::CONFLICT);
    let newer = upload(&store, &pq, &alice, &dev, &MailboxSecret::generate(), 3, 2000);
    assert_eq!(publish(&app, &alice_t, &newer).await.0, StatusCode::OK);
    assert_eq!(B64.decode(served(&app, &bob_t, &alice, &dev).await.1["mailbox_key"]["record"].as_str().unwrap()).unwrap(), newer.2);

    // A stranger is told nothing; a device with no key is served null.
    let (_, carol_t) = signup(&app, "carol").await;
    assert_eq!(served(&app, &carol_t, &alice, &dev).await.0, StatusCode::FORBIDDEN, "as for the prekey bundle");
    let (_, bob_dev) = first_device(&app, &bob_t).await;
    let (status, none) = served(&app, &alice_t, &bob, &bob_dev).await;
    assert_eq!((status, none["mailbox_key"].clone()), (StatusCode::OK, Value::Null));
}

#[tokio::test]
async fn deposits_take_both_forms_and_the_cutover_switch_is_off_by_default() {
    let (app, state) = app().await;
    assert!(!state.pq_seal_required, "off unless the operator sets it");
    if std::env::var_os("SKWOD_PQ_SEAL_REQUIRED").is_none() {
        let fresh = crate::state::AppState::new(state.db.clone(), std::env::temp_dir().join("skwod-seal-default"));
        assert!(!fresh.pq_seal_required);
    }
    let (alice, alice_t) = signup(&app, "alice").await;
    let (store, dev) = first_device(&app, &alice_t).await;
    let (bob, bob_t) = signup(&app, "bob").await;
    let (_, plain_dev) = first_device(&app, &bob_t).await;
    let pq = enroll(&app, &alice_t, &store, &alice, &dev).await;
    let secret = MailboxSecret::generate();
    assert_eq!(publish(&app, &alice_t, &upload(&store, &pq, &alice, &dev, &secret, 5, 1000)).await.0, StatusCode::OK);

    let plain = vec![0x11u8; 400];
    let wrapped = mailbox::wrap(&format!("{alice}:{dev}"), &store.identity_key(), &secret.record(5, 1000), &plain);
    // Additive window: both forms are stored as given.
    for env in [&plain, &wrapped] {
        let (status, body) = deposit(&app, &alice, &dev, env).await;
        assert_eq!((status, body["results"][0]["status"].as_str()), (StatusCode::OK, Some("ok")), "{body}");
    }
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT envelope FROM sealed_envelopes WHERE user_id = $1 AND device_id = $2 ORDER BY seq").bind(&alice).bind(&dev).fetch_all(&state.db).await.unwrap();
    assert_eq!(stored, [plain.clone(), wrapped.clone()], "the wrapped blob is stored byte for byte");
    // Wrapped to a key that is not the device's current one: "gone" (the sender looks again).
    let other = mailbox::wrap(&format!("{alice}:{dev}"), &store.identity_key(), &MailboxSecret::generate().record(6, 1000), &plain);
    let (status, body) = deposit(&app, &alice, &dev, &other).await;
    assert_eq!((status, body["results"][0]["status"].as_str()), (StatusCode::OK, Some("gone")), "{body}");
    let (status, body) = deposit(&app, &bob, &plain_dev, &wrapped).await;
    assert_eq!((status, body["results"][0]["status"].as_str()), (StatusCode::OK, Some("gone")), "a device with no key: {body}");
    assert!(crate::mailbox_key::wrapped_to_current(&wrapped, Some(&secret.record(5, 1000).encode())));
    assert!(!crate::mailbox_key::wrapped_to_current(&wrapped, None));
    assert!(crate::mailbox_key::wrapped_to_current(&plain, None));
    // Something that starts like a wrapped envelope but is not one could never be opened.
    let mut malformed = wrapped[..100].to_vec();
    malformed[3] = 1;
    assert_eq!(deposit(&app, &alice, &dev, &malformed).await.0, StatusCode::BAD_REQUEST);

    // The cutover switch: unwrapped mail for a device with a key is refused (426); a device with
    // no key still takes it; wrapped mail is always taken.
    let mut strict = crate::tests::test_state().await;
    strict.pq_seal_required = true;
    strict.db = state.db.clone();
    let strict = crate::api::router(strict);
    assert_eq!(deposit(&strict, &alice, &dev, &plain).await.0, StatusCode::UPGRADE_REQUIRED);
    // A refused request queues nothing, not even its wrapped envelopes.
    let before: i64 = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM sealed_envelopes").fetch_one(&state.db).await.unwrap();
    let both = json!({ "messages": [
        { "user_id": alice, "device_id": dev, "delivery_key": b64(&[9u8; 32]), "envelope": b64(&wrapped) },
        { "user_id": alice, "device_id": dev, "delivery_key": b64(&[9u8; 32]), "envelope": b64(&plain) },
    ] });
    assert_eq!(send(&strict, "POST", "/api/e2ee/sealed/send", None, Some(both)).await.0, StatusCode::UPGRADE_REQUIRED);
    let after: i64 = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM sealed_envelopes").fetch_one(&state.db).await.unwrap();
    assert_eq!(before, after);
    assert_eq!(deposit(&strict, &alice, &dev, &wrapped).await.0, StatusCode::OK);
    let (status, body) = deposit(&strict, &bob, &plain_dev, &plain).await;
    assert_eq!((status, body["results"][0]["status"].as_str()), (StatusCode::OK, Some("ok")), "{body}");
}
