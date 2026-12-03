//! 0.53.1: the recovery-key change a call recorded is returned to the device that made it; a
//! restore of an identity the account already has takes over that device's row instead of
//! seating a second one beside it.

use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use skwod_crypto::SignalStore;

use crate::accounts_tests::{app, b64, devices, elapse, first_device, keys, linked_device, proof, recovery_auth, season};
use crate::tests::{login, send, send_proved, signup};

/// `PUT /api/e2ee/key-backup` under `backup_key` with `blob`: the response body.
async fn put_backup(app: &Router, token: &str, signer: &SignalStore, user_id: &str, backup_key: &[u8; 32], blob: &[u8]) -> Value {
    let verifier = skwod_crypto::backup::recovery_verifier(backup_key).unwrap();
    let body = json!({ "encrypted_blob": b64(blob), "salt": b64(&[0u8; 16]), "version": 3, "kdf_params": { "m_kib": 65536, "t": 3, "p": 1 }, "auth_verifier": b64(&verifier) });
    let payload = skwod_crypto::link::op_payload(&[&crate::keydir::backup_payload(blob, &[0u8; 16], 3, &body["kdf_params"]), &verifier]);
    let (status, body) = send_proved(app, "PUT", "/api/e2ee/key-backup", token, Some(body), &proof(signer, "backup-put", user_id, "backup", &payload)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

/// Proofs are single use and carry a millisecond timestamp: two of the same words in one
/// millisecond would be the same proof.
async fn tick() {
    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
}

/// Every call that changes the recovery key on behalf of the calling device returns the
/// change time it recorded — exactly what the device listing then reports — so that device
/// can tell its own change from someone else's. A call that recorded no change returns none.
#[tokio::test]
async fn a_recovery_key_change_returns_the_time_the_listing_reports() {
    let (app, state) = app().await;
    let (user_id, token) = signup(&app, "alice").await;
    let (phone, phone_dev) = first_device(&app, &token).await;
    let changed = |v: &Value| v["recovery_key_changed_at"].as_i64();

    // A first key is not a change.
    let first = put_backup(&app, &token, &phone, &user_id, &[0x11u8; 32], b"one").await;
    assert_eq!(changed(&first), None, "{first}");
    season(&state, &user_id).await;

    // Another key: a change, at the time the listing then reports.
    tick().await;
    let second = put_backup(&app, &token, &phone, &user_id, &[0x22u8; 32], b"two").await;
    let listed = changed(&devices(&app, &token).await);
    assert!(listed.is_some());
    assert_eq!(changed(&second), listed, "{second}");

    // New contents under the same key: no change, nothing returned (a device that adopted a
    // value here would silence a change another device made).
    tick().await;
    let same = put_backup(&app, &token, &phone, &user_id, &[0x22u8; 32], b"two, later").await;
    assert_eq!(changed(&same), None, "{same}");

    // Another change right after, while the first is still within the hold: the listing can
    // report only the latest, so this one is not handed back as "yours" (that would hide the
    // first from this device; it is told once instead).
    tick().await;
    let third = put_backup(&app, &token, &phone, &user_id, &[0x33u8; 32], b"three").await;
    assert_eq!(changed(&third), None, "{third}");
    assert!(changed(&devices(&app, &token).await) > changed(&second));

    // Reported compromised, once the earlier changes are past the hold.
    elapse(&state, &user_id, 8 * DAY).await;
    tick().await;
    let (status, body) = send_proved(&app, "POST", "/api/e2ee/key-backup/compromised", &token, None, &proof(&phone, "backup-compromised", &user_id, "backup", b"")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed = changed(&devices(&app, &token).await);
    assert!(listed.is_some());
    assert_eq!(changed(&body), listed, "{body}");

    // A key saved after that is a change (one was in force recently) — but this call records
    // no new change time: the listing still reports the compromise, which was not this call's.
    tick().await;
    let after = put_backup(&app, &token, &phone, &user_id, &[0x44u8; 32], b"four").await;
    assert_eq!(changed(&after), None, "{after}");
    assert_eq!(changed(&devices(&app, &token).await), listed);

    // Deleting the backup.
    elapse(&state, &user_id, 8 * DAY).await;
    tick().await;
    let (status, body) = send_proved(&app, "DELETE", "/api/e2ee/key-backup", &token, None, &proof(&phone, "backup-delete", &user_id, "backup", b"")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed = changed(&devices(&app, &token).await);
    assert!(listed.is_some());
    assert_eq!(changed(&body), listed, "{body}");

    // Removing a sibling retires the key as compromised.
    put_backup(&app, &token, &phone, &user_id, &[0x55u8; 32], b"five").await;
    let (_, mac_dev, _) = linked_device(&app, "alice", &user_id, &phone, &phone_dev, &token).await;
    elapse(&state, &user_id, 8 * DAY).await;
    tick().await;
    let (status, body) = send_proved(&app, "DELETE", &format!("/api/e2ee/devices/{mac_dev}"), &token, None, &proof(&phone, "delete", &user_id, &mac_dev, b"")).await;
    assert_eq!((status, body["recovery_key_retired"].as_bool()), (StatusCode::OK, Some(true)), "{body}");
    assert!(changed(&body).is_some());
    assert_eq!(changed(&body), changed(&devices(&app, &token).await), "{body}");
}

const DAY: i64 = 24 * 3_600_000;

/// The 409 a registration of an identity already on the account gets: its row's device id.
fn already(status: StatusCode, body: &Value) -> Option<String> {
    (status == StatusCode::CONFLICT && body["error"] == "this device is already on the account").then(|| body["device_id"].as_str().unwrap_or_default().to_string())
}

/// The duplicate-row bug: a restore with the recovery key of an identity whose device row is
/// still there (the backup named an older row id, so the re-key answered 404 and the app fell
/// back to registering) seated a SECOND row with the same identity key. Now the registration
/// is refused with a 409 that names the row — before the recovery-key proof is spent, and also
/// on a full account — and the install re-keys that row, which proves the identity key and the
/// install: same device id, generation up, the old install superseded. Never a second row.
#[tokio::test]
async fn a_restore_of_an_identity_already_on_the_account_is_sent_to_its_row() {
    let (app, state) = app().await;
    let (user_id, phone_token) = signup(&app, "alice").await;
    let (phone, phone_dev) = first_device(&app, &phone_token).await;
    let backup_key = [0x5au8; 32];
    put_backup(&app, &phone_token, &phone, &user_id, &backup_key, b"backup").await;
    season(&state, &user_id).await;
    for _ in 0..4 {
        linked_device(&app, "alice", &user_id, &phone, &phone_dev, &phone_token).await;
    }
    let identity = phone.identity_key();
    let session = login(&app, "alice").await;
    let secret = [42u8; 32];
    let mut restored = SignalStore::from_bytes(&phone.export_identity()).unwrap();
    for _ in 0..2 {
        let (mut body, _) = keys(&mut restored);
        body["install_hash"] = json!(b64(&Sha256::digest(secret)));
        body["recovery_auth"] = json!(recovery_auth(&app, &session, &backup_key, &user_id, "register", &identity, &secret).await);
        let (status, refused) = send(&app, "POST", "/api/e2ee/devices/register", Some(&session), Some(body)).await;
        assert_eq!(already(status, &refused).as_deref(), Some(phone_dev.as_str()), "{refused}");
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM user_devices WHERE user_id = $1 AND identity_key = $2").bind(&user_id).bind(&identity).fetch_one(&state.db).await.unwrap();
    assert_eq!(rows, 1);
    // The re-key of the named row, with the recovery key: the restore completes there.
    let auth = recovery_auth(&app, &session, &backup_key, &user_id, "rekey", phone_dev.as_bytes(), &secret).await;
    let (status, body) = crate::accounts_tests::rekey_with_recovery_key(&app, &session, &mut restored, &secret, &user_id, &phone_dev, &auth).await;
    assert_eq!((status, body["generation"].as_i64()), (StatusCode::OK, Some(1)), "{body}");
    assert_eq!(send(&app, "GET", &format!("/api/e2ee/sealed/inbox?device_id={phone_dev}"), Some(&session), None).await.0, StatusCode::OK);
    let (status, body) = send(&app, "GET", &format!("/api/e2ee/sealed/inbox?device_id={phone_dev}"), Some(&phone_token), None).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::CONFLICT, Some("device superseded")));
    assert_eq!(devices(&app, &session).await["devices"].as_array().unwrap().len(), 5);
}

/// The review finding: the recovery key is the ACCOUNT's, not a device's. Whoever holds it and
/// the password — but not sibling B's identity private key — sends a registration with B's
/// public identity key and B's own (public, replayable) signed prekeys, their own delivery key
/// and install hash. Nothing of B's moves: no supersede, no mailbox wipe. 409, and B's install
/// keeps working.
#[tokio::test]
async fn a_registration_with_a_siblings_public_keys_moves_nothing() {
    let (app, state) = app().await;
    let (user_id, phone_token) = signup(&app, "alice").await;
    let (phone, phone_dev) = first_device(&app, &phone_token).await;
    // Sibling B, linked; its registration body is what its bundle serves (public keys + sigs).
    let b_token = login(&app, "alice").await;
    let mut b = SignalStore::generate();
    let sig = b64(&phone.sign_link(&user_id, &b.identity_key()).unwrap());
    let request = json!({ "identity_key": b64(&b.identity_key()), "proof": b64(&[0u8; 32]) });
    let (_, created) = send(&app, "POST", "/api/e2ee/link-requests", Some(&b_token), Some(request)).await;
    let approve = json!({ "device_id": phone_dev, "signature": sig, "approval_mac": b64(&[0u8; 32]) });
    send(&app, "POST", &format!("/api/e2ee/link-requests/{}/approve", created["request_id"].as_str().unwrap()), Some(&phone_token), Some(approve)).await;
    let (mut b_body, _) = keys(&mut b);
    let bundle = b_body.clone();
    b_body["link"] = json!({ "device_id": phone_dev, "signature": sig });
    let b_dev = crate::accounts_tests::register(&app, &b_token, b_body).await;
    let backup_key = [0x5au8; 32];
    put_backup(&app, &phone_token, &phone, &user_id, &backup_key, b"backup").await;
    season(&state, &user_id).await;

    // The attacker: password + recovery key, B's PUBLIC identity and replayed prekeys only.
    let attacker = login(&app, "alice").await;
    let secret = [66u8; 32];
    let mut forged = bundle.clone();
    forged["delivery_key"] = json!(b64(&[1u8; 32]));
    forged["install_hash"] = json!(b64(&Sha256::digest(secret)));
    forged["recovery_auth"] = json!(recovery_auth(&app, &attacker, &backup_key, &user_id, "register", &b.identity_key(), &secret).await);
    let (status, body) = send(&app, "POST", "/api/e2ee/devices/register", Some(&attacker), Some(forged)).await;
    assert_eq!(already(status, &body).as_deref(), Some(b_dev.as_str()), "{body}");
    let (generation, delivery): (i64, Vec<u8>) = sqlx::query_as("SELECT generation, delivery_key FROM user_devices WHERE user_id = $1 AND device_id = $2").bind(&user_id).bind(&b_dev).fetch_one(&state.db).await.unwrap();
    assert_eq!((generation, delivery), (0, vec![9u8; 32]), "B's row is untouched");
    assert_eq!(send(&app, "GET", &format!("/api/e2ee/sealed/inbox?device_id={b_dev}"), Some(&b_token), None).await.0, StatusCode::OK, "B's install keeps working");
    // And the re-key it would need asks for B's identity-key proof, which it cannot make.
    let mut not_b = SignalStore::generate();
    let auth = recovery_auth(&app, &attacker, &backup_key, &user_id, "rekey", b_dev.as_bytes(), &secret).await;
    let (status, _) = crate::accounts_tests::rekey_with_recovery_key(&app, &attacker, &mut not_b, &secret, &user_id, &b_dev, &auth).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(send(&app, "GET", &format!("/api/e2ee/sealed/inbox?device_id={b_dev}"), Some(&b_token), None).await.0, StatusCode::OK);
}

/// A link approval for an identity that is already a device of the account seats no second
/// row either (removing one of two such rows would tombstone the identity the other still uses).
#[tokio::test]
async fn a_link_for_an_identity_already_on_the_account_is_refused() {
    let (app, state) = app().await;
    let (user_id, phone_token) = signup(&app, "alice").await;
    let (phone, phone_dev) = first_device(&app, &phone_token).await;
    let (mut mac, mac_dev, _) = linked_device(&app, "alice", &user_id, &phone, &phone_dev, &phone_token).await;
    let token = login(&app, "alice").await;
    let sig = b64(&phone.sign_link(&user_id, &mac.identity_key()).unwrap());
    let request = json!({ "identity_key": b64(&mac.identity_key()), "proof": b64(&[0u8; 32]) });
    let (_, created) = send(&app, "POST", "/api/e2ee/link-requests", Some(&token), Some(request)).await;
    let approve = json!({ "device_id": phone_dev, "signature": sig, "approval_mac": b64(&[0u8; 32]) });
    send(&app, "POST", &format!("/api/e2ee/link-requests/{}/approve", created["request_id"].as_str().unwrap()), Some(&phone_token), Some(approve)).await;
    let (mut body, _) = keys(&mut mac);
    body["link"] = json!({ "device_id": phone_dev, "signature": sig });
    let (status, body) = send(&app, "POST", "/api/e2ee/devices/register", Some(&token), Some(body)).await;
    assert_eq!(already(status, &body).as_deref(), Some(mac_dev.as_str()), "{body}");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM user_devices WHERE user_id = $1").bind(&user_id).fetch_one(&state.db).await.unwrap();
    assert_eq!(count, 2);
}

/// A server before 0.53.1 could seat a second row for an identity the account already had
/// (DUPLICATE-DEVICE-ROWS.md). On such an account the 409 names the NEWEST row, and the re-key
/// of that row must go through: the device proof verifies under the identity key of BOTH rows,
/// and the signer is the row the operation is about — not whichever row a scan meets first.
/// Found by the build-54 upgrade gate (0.53 duplicate, then a restore on the candidate).
#[tokio::test]
async fn a_restore_on_an_account_with_a_duplicate_row_rekeys_the_named_second_row() {
    use sqlx::{Column, Row};
    let (app, state) = app().await;
    let (user_id, phone_token) = signup(&app, "alice").await;
    let (phone, phone_dev) = first_device(&app, &phone_token).await;
    let backup_key = [0x5au8; 32];
    put_backup(&app, &phone_token, &phone, &user_id, &backup_key, b"backup").await;
    season(&state, &user_id).await;
    // The duplicate, as a 0.53 restore seated it: the same identity, a later row.
    let row = sqlx::query("SELECT * FROM user_devices WHERE device_id = $1").bind(&phone_dev).fetch_one(&state.db).await.unwrap();
    let cols: Vec<String> = row.columns().iter().map(|c| c.name().to_string()).collect();
    let dup = "0b742000-0000-4000-8000-0000000000d2";
    let select: Vec<String> = cols
        .iter()
        .map(|c| match c.as_str() {
            "device_id" | "id" => format!("'{dup}'"),
            "created_at" | "last_active_at" => format!("{c} + 60000"),
            _ => c.clone(),
        })
        .collect();
    sqlx::query(&format!("INSERT INTO user_devices ({}) SELECT {} FROM user_devices WHERE device_id = $1", cols.join(", "), select.join(", "))).bind(&phone_dev).execute(&state.db).await.unwrap();
    let identity = phone.identity_key();
    let rows = || async {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM user_devices WHERE user_id = $1 AND identity_key = $2").bind(&user_id).bind(&identity).fetch_one(&state.db).await.unwrap();
        n
    };
    assert_eq!(rows().await, 2);

    // A fresh install with the identity (a restore): the registration is sent to the newest row.
    let session = login(&app, "alice").await;
    let secret = [43u8; 32];
    let mut restored = SignalStore::from_bytes(&phone.export_identity()).unwrap();
    let (mut body, _) = keys(&mut restored);
    body["install_hash"] = json!(b64(&Sha256::digest(secret)));
    body["recovery_auth"] = json!(recovery_auth(&app, &session, &backup_key, &user_id, "register", &identity, &secret).await);
    let (status, refused) = send(&app, "POST", "/api/e2ee/devices/register", Some(&session), Some(body)).await;
    assert_eq!(already(status, &refused).as_deref(), Some(dup), "{refused}");
    // Its re-key, with the recovery key: the restore completes on that row.
    let auth = recovery_auth(&app, &session, &backup_key, &user_id, "rekey", dup.as_bytes(), &secret).await;
    let (status, body) = crate::accounts_tests::rekey_with_recovery_key(&app, &session, &mut restored, &secret, &user_id, dup, &auth).await;
    assert_eq!((status, body["generation"].as_i64()), (StatusCode::OK, Some(1)), "{body}");
    assert_eq!(send(&app, "GET", &format!("/api/e2ee/sealed/inbox?device_id={dup}"), Some(&session), None).await.0, StatusCode::OK);
    assert_eq!(rows().await, 2, "never a third row");
    let first: i64 = sqlx::query_scalar("SELECT generation FROM user_devices WHERE device_id = $1").bind(&phone_dev).fetch_one(&state.db).await.unwrap();
    assert_eq!(first, 0, "the other row is not touched");
}
