//! Build 53: channel permissions in one pass; the account lock for bindings and pairing.

use axum::http::StatusCode;
use axum::Router;
use serde_json::json;

use crate::perms::{ADMINISTRATOR, ALL_PERMISSIONS, READ_MESSAGES, SEND_MESSAGES};
use crate::state::{new_id, now_ms, AppState};
use crate::tests::{send, signup, test_state};

async fn create_server(app: &Router, token: &str) -> String {
    use base64::Engine;
    let name = base64::engine::general_purpose::STANDARD.encode(b"enc-name");
    let (status, body) = send(app, "POST", "/api/servers", Some(token), Some(json!({ "name_ciphertext": name }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["server_id"].as_str().unwrap().to_string()
}

async fn add_member(state: &AppState, server_id: &str, user_id: &str) -> String {
    let id = new_id();
    sqlx::query("INSERT INTO server_members (id, server_id, user_id, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)")
        .bind(&id)
        .bind(server_id)
        .bind(user_id)
        .bind(now_ms())
        .execute(&state.db)
        .await
        .unwrap();
    id
}

async fn add_role(state: &AppState, server_id: &str, permissions: i64, position: i64) -> String {
    let id = new_id();
    sqlx::query("INSERT INTO roles (id, server_id, name_ciphertext, permissions, position, is_default, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, 0, $6, $6)")
        .bind(&id)
        .bind(server_id)
        .bind(b"role".to_vec())
        .bind(permissions)
        .bind(position)
        .bind(now_ms())
        .execute(&state.db)
        .await
        .unwrap();
    id
}

async fn give_role(state: &AppState, member: &str, role: &str) {
    sqlx::query("INSERT INTO member_roles (id, server_member_id, role_id, created_at) VALUES ($1, $2, $3, $4)")
        .bind(new_id())
        .bind(member)
        .bind(role)
        .bind(now_ms())
        .execute(&state.db)
        .await
        .unwrap();
}

async fn add_channel(state: &AppState, server_id: &str, position: i64) -> String {
    let id = new_id();
    sqlx::query("INSERT INTO channels (id, server_id, name_ciphertext, position, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $5)")
        .bind(&id)
        .bind(server_id)
        .bind(b"channel".to_vec())
        .bind(position)
        .bind(now_ms())
        .execute(&state.db)
        .await
        .unwrap();
    id
}

async fn set_override(state: &AppState, channel: &str, role: Option<&str>, user: Option<&str>, allow: i64, deny: i64) {
    sqlx::query("INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $7)")
        .bind(new_id())
        .bind(channel)
        .bind(role)
        .bind(user)
        .bind(allow)
        .bind(deny)
        .bind(now_ms())
        .execute(&state.db)
        .await
        .unwrap();
}

/// `list_channels` works out every channel's permissions from one load
/// (`structure::channel_permissions`). For a mix of roles and overrides — the owner, an
/// administrator, a member with two roles, overrides on the default role, on a role the member
/// lacks, on the member, on a role AND the member in one row, and a channel with none — it gives
/// exactly what the per-channel `effective_permissions` gives, and `can_read` in the list says the same.
#[tokio::test]
async fn channel_permissions_in_one_pass_match_the_per_channel_lookup() {
    use crate::structure::{channel_permissions, effective_permissions};
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (owner_id, owner) = signup(&app, "perm_owner").await;
    let (two_id, two) = signup(&app, "perm_two").await;
    let (admin_id, admin) = signup(&app, "perm_admin").await;
    let (lacks_id, lacks) = signup(&app, "perm_lacks").await;
    let (plain_id, plain) = signup(&app, "perm_plain").await;
    let (outsider_id, outsider) = signup(&app, "perm_outsider").await;
    let server_id = create_server(&app, &owner).await;
    let default_role: String = sqlx::query_scalar("SELECT id FROM roles WHERE server_id = $1 AND is_default = 1").bind(&server_id).fetch_one(&state.db).await.unwrap();

    let m_two = add_member(&state, &server_id, &two_id).await;
    let m_admin = add_member(&state, &server_id, &admin_id).await;
    let m_lacks = add_member(&state, &server_id, &lacks_id).await;
    add_member(&state, &server_id, &plain_id).await;
    let low = add_role(&state, &server_id, SEND_MESSAGES, 1).await;
    let high = add_role(&state, &server_id, 0, 2).await;
    let administrator = add_role(&state, &server_id, ADMINISTRATOR, 3).await;
    let other = add_role(&state, &server_id, 0, 4).await;
    give_role(&state, &m_two, &low).await;
    give_role(&state, &m_two, &high).await;
    give_role(&state, &m_admin, &administrator).await;
    give_role(&state, &m_lacks, &other).await;

    let mut channels = Vec::new();
    for position in 0..6 {
        channels.push(add_channel(&state, &server_id, position).await);
    }
    // 0: the default role cannot read; the low role can again (order: default first).
    set_override(&state, &channels[0], Some(&default_role), None, 0, READ_MESSAGES).await;
    set_override(&state, &channels[0], Some(&low), None, READ_MESSAGES, 0).await;
    // 1: the low role allows, the HIGHER position denies after it; the member's own override last.
    set_override(&state, &channels[1], Some(&high), None, 0, READ_MESSAGES | SEND_MESSAGES).await;
    set_override(&state, &channels[1], Some(&low), None, READ_MESSAGES, 0).await;
    set_override(&state, &channels[1], None, Some(&two_id), SEND_MESSAGES, 0).await;
    // 2: an override on a role only `lacks` has.
    set_override(&state, &channels[2], Some(&other), None, 0, READ_MESSAGES).await;
    // 3: none.
    // 4: the member is denied everything; the administrator is not affected.
    set_override(&state, &channels[4], None, Some(&lacks_id), 0, ALL_PERMISSIONS).await;
    set_override(&state, &channels[4], None, Some(&admin_id), 0, ALL_PERMISSIONS).await;
    // 5: one row naming a role AND a member (applied as both), and the default role allowing.
    set_override(&state, &channels[5], Some(&low), Some(&two_id), 0, READ_MESSAGES).await;
    set_override(&state, &channels[5], Some(&default_role), None, ADMINISTRATOR >> 1, 0).await;

    let mut differs = 0;
    for (user, token) in [(&owner_id, &owner), (&two_id, &two), (&admin_id, &admin), (&lacks_id, &lacks), (&plain_id, &plain)] {
        let all = channel_permissions(&state, &server_id, user).await.unwrap();
        let (status, list) = send(&app, "GET", &format!("/api/servers/{server_id}/channels"), Some(token), None).await;
        assert_eq!(status, StatusCode::OK);
        for ch in &channels {
            let one = effective_permissions(&state, &server_id, user, Some(ch)).await.unwrap();
            assert_eq!(all.in_channel(ch), one, "user {user} channel {ch}");
            let listed = list["channels"].as_array().unwrap().iter().find(|c| c["channel_id"] == ch.as_str()).unwrap();
            assert_eq!(listed["can_read"], crate::perms::has_permission(one, READ_MESSAGES));
            differs += usize::from(one != effective_permissions(&state, &server_id, user, None).await.unwrap());
        }
    }
    assert!(differs >= 5, "the overrides change something: {differs}");
    // What the mix is meant to exercise, spelled out.
    let two_all = channel_permissions(&state, &server_id, &two_id).await.unwrap();
    assert!(crate::perms::has_permission(two_all.in_channel(&channels[0]), READ_MESSAGES));
    assert!(!crate::perms::has_permission(two_all.in_channel(&channels[1]), READ_MESSAGES));
    assert!(crate::perms::has_permission(two_all.in_channel(&channels[1]), SEND_MESSAGES));
    let plain_all = channel_permissions(&state, &server_id, &plain_id).await.unwrap();
    assert!(!crate::perms::has_permission(plain_all.in_channel(&channels[0]), READ_MESSAGES));
    let lacks_all = channel_permissions(&state, &server_id, &lacks_id).await.unwrap();
    assert_eq!(lacks_all.in_channel(&channels[4]), 0);
    assert!(!crate::perms::has_permission(lacks_all.in_channel(&channels[2]), READ_MESSAGES));
    assert!(crate::perms::has_permission(plain_all.in_channel(&channels[2]), READ_MESSAGES));
    assert_eq!(channel_permissions(&state, &server_id, &admin_id).await.unwrap().in_channel(&channels[4]), ALL_PERMISSIONS);

    // Not a member: refused the same way.
    assert!(matches!(channel_permissions(&state, &server_id, &outsider_id).await, Err(crate::error::ApiError::Forbidden)));
    assert!(matches!(effective_permissions(&state, &server_id, &outsider_id, None).await, Err(crate::error::ApiError::Forbidden)));
    assert_eq!(send(&app, "GET", &format!("/api/servers/{server_id}/channels"), Some(&outsider), None).await.0, StatusCode::FORBIDDEN);
}

/// A bind that checked the device, and then a removal of that device that commits before the
/// bind writes (forced on Postgres: the bind's single-use proof record waits on a row this test
/// holds). The bind used to read the device outside any lock and bind the session anyway: a
/// session of a removed device was left. Now the bind takes the account lock and reads the
/// device again under it: refused, and no session of the removed device is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bind_racing_a_device_removal_leaves_no_session_of_the_removed_device() {
    use sha2::{Digest, Sha256};
    if std::env::var_os("SKWOD_TEST_POSTGRES").is_none() {
        eprintln!("SKIPPED on SQLite: the order is forced with Postgres row locks");
        return;
    }
    let state = crate::tests::test_state_concurrent().await;
    let app = crate::api::router(state.clone());
    let (user, token) = signup(&app, "binder").await;
    let (phone, device) = crate::accounts_tests::first_device(&app, &token).await;
    let again = crate::tests::login(&app, "binder").await;
    let install = crate::accounts_tests::secret(&phone);
    let payload = skwod_crypto::link::op_payload(&[&Sha256::digest(again.as_bytes()), &Sha256::digest(install)]);
    let ts = now_ms();
    let proof = format!("{ts}.{}", crate::accounts_tests::b64(&phone.sign_device_op("bind-session", &user, &device, ts as u64, &payload).unwrap()));
    let proof_hash = hex::encode(skwod_crypto::link::device_op_id("bind-session", &user, &device, ts as u64, &payload));
    // The proof's record, held (uncommitted): the bind waits on it after it read the device.
    let mut hold = state.db.begin().await.unwrap();
    sqlx::query("INSERT INTO device_op_proofs (proof_hash, user_id, expires_at) VALUES ($1, $2, $3)").bind(&proof_hash).bind(&user).bind(ts + 600_000).execute(&mut *hold).await.unwrap();
    let binding = {
        let (app, again, device) = (app.clone(), again.clone(), device.clone());
        let body = json!({ "install_secret": crate::accounts_tests::b64(&install) });
        tokio::spawn(async move { crate::tests::send_proved(&app, "POST", &format!("/api/e2ee/devices/{device}/bind"), &again, Some(body), &proof).await })
    };
    crate::build52_tests::lock_waiters(&state.db, 1).await;
    // The device is removed meanwhile.
    let mut tx = crate::state::begin_write(&state.db).await.unwrap();
    assert_eq!(crate::keydir::purge_device_for_tests(&mut tx, &user, &device).await.unwrap(), 1);
    tx.commit().await.unwrap();
    hold.rollback().await.unwrap();
    let (status, body) = binding.await.unwrap();
    assert_ne!(status, StatusCode::OK, "bound to a removed device: {body}");
    let bound: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE device_id = $1").bind(&device).fetch_one(&state.db).await.unwrap();
    assert_eq!(bound, 0, "no session of the removed device is left");
}

/// Build 53 (review L4), Postgres: a registration and a re-key that wait for the account lock
/// while the account is deleted. `lock_account` then says the account is gone; that used to be
/// ignored (the registration went on to fail some other way, the re-key on a missing row). Both
/// are now refused as unauthorized, like a bind or a claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_register_or_rekey_for_an_account_deleted_meanwhile_is_unauthorized() {
    if std::env::var_os("SKWOD_TEST_POSTGRES").is_none() {
        eprintln!("SKIPPED on SQLite: the order is forced with Postgres row locks");
        return;
    }
    for rekey in [false, true] {
        let state = crate::tests::test_state_concurrent().await;
        let app = crate::api::router(state.clone());
        let (user, token) = signup(&app, "leaver").await;
        let mut held = state.db.begin().await.unwrap();
        let request = if rekey {
            let (mut phone, device) = crate::accounts_tests::first_device(&app, &token).await;
            let install = crate::accounts_tests::secret(&phone);
            sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1").bind(&user).execute(&mut *held).await.unwrap();
            let (app, token, user) = (app.clone(), token.clone(), user.clone());
            tokio::spawn(async move { crate::accounts_tests::rekey(&app, &token, &mut phone, &install, &user, &device, None).await })
        } else {
            let mut phone = skwod_crypto::SignalStore::generate();
            let (body, _) = crate::accounts_tests::keys(&mut phone);
            sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1").bind(&user).execute(&mut *held).await.unwrap();
            let (app, token) = (app.clone(), token.clone());
            tokio::spawn(async move { send(&app, "POST", "/api/e2ee/devices/register", Some(&token), Some(body)).await })
        };
        crate::build52_tests::lock_waiters(&state.db, 1).await;
        sqlx::query("DELETE FROM users WHERE id = $1").bind(&user).execute(&mut *held).await.unwrap();
        held.commit().await.unwrap();
        let (status, body) = request.await.unwrap();
        assert_eq!(status, StatusCode::UNAUTHORIZED, "rekey={rekey}: {body}");
    }
}
