//! 0.58: channel rename (bound names), channel delete (owner statement + device proof) and pins.
//! Run on SQLite, and on PostgreSQL under `SKWOD_TEST_POSTGRES` (see `tests.rs`).

use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};
use skwod_crypto::link::{self, OwnerStatement};
use skwod_crypto::SignalStore;

use crate::accounts_tests::{b64, first_device, post_as, proof};
use crate::audit_tests::{hosted, member};
use crate::perms;
use crate::state::{now_ms, AppState};
use crate::tests::{pg, send, send_proved, test_state};

async fn channel(app: &Router, token: &str, server: &str, body: Value) -> String {
    let (status, c) = send(app, "POST", &format!("/api/servers/{server}/channels"), Some(token), Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{c}");
    c["channel_id"].as_str().unwrap().to_string()
}

async fn text_channel(app: &Router, token: &str, server: &str) -> String {
    channel(app, token, server, json!({ "name_ciphertext": b64(b"n"), "type": "text" })).await
}

/// A role with `permissions` given to `assignee`.
async fn give_role(app: &Router, owner: &str, server: &str, permissions: i64, assignee: &str) -> String {
    let (status, res) =
        send(app, "POST", &format!("/api/servers/{server}/roles"), Some(owner), Some(json!({ "name_ciphertext": b64(b"r"), "permissions": permissions, "position": 1 }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let id = res["role_id"].as_str().unwrap().to_string();
    let (status, res) = send(app, "PUT", &format!("/api/servers/{server}/members/{assignee}/roles/{id}"), Some(owner), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    id
}

/// Deny `deny` to `user` in `channel` (an override set by the owner).
async fn deny_user(app: &Router, owner: &str, channel: &str, user: &str, deny: i64) {
    let (status, res) = send(app, "PUT", &format!("/api/channels/{channel}/overrides"), Some(owner), Some(json!({ "user_id": user, "allow": 0, "deny": deny }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

fn statement(server: &str, channel: &str, device: &str) -> OwnerStatement {
    let at = now_ms();
    OwnerStatement {
        v: link::OWNER_STATEMENT_V1,
        kind: link::STATEMENT_CHANNEL_DELETE.into(),
        server_id: server.into(),
        object: channel.into(),
        body: link::channel_delete_body(at),
        seq: at as u64,
        at,
        device_id: device.into(),
    }
}

fn wire(st: &OwnerStatement, signer: &SignalStore) -> Value {
    json!({ "statement": {
        "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
        "seq": st.seq, "at": st.at, "device_id": st.device_id,
        "signature": b64(&signer.sign_owner_statement(st).unwrap()),
    }})
}

/// `DELETE /api/channels/:id` with `st` signed by `st_signer` and the op proved by `prover`.
async fn delete_with(app: &Router, token: &str, user: &str, channel: &str, st: &OwnerStatement, st_signer: &SignalStore, prover: &SignalStore) -> (StatusCode, Value) {
    let p = proof(prover, "delete-channel", user, channel, &st.message());
    send_proved(app, "DELETE", &format!("/api/channels/{channel}"), token, Some(wire(st, st_signer)), &p).await
}

struct World {
    app: Router,
    state: AppState,
    owner: String,
    owner_t: String,
    owner_store: SignalStore,
    owner_dev: String,
    server: String,
    /// The channel `hosted` made (the skwod's first text channel).
    first: String,
}

async fn world() -> World {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let state = test_state().await;
    let (app, owner, owner_t, server, first) = hosted(&state).await;
    let (owner_store, owner_dev) = first_device(&app, &owner_t).await;
    World { app, state, owner, owner_t, owner_store, owner_dev, server, first }
}

/// A member of ANOTHER skwod on the same host (the instance is owned: no open sign-up).
async fn outsider(w: &World) -> String {
    let (_, s) = send(&w.app, "POST", "/api/servers", Some(&w.owner_t), Some(json!({ "name_ciphertext": b64(b"other") }))).await;
    member(&w.app, &w.owner_t, s["server_id"].as_str().unwrap(), "mallory").await.1
}

// ---- rename ----

#[tokio::test]
async fn rename_stores_the_bound_name_beside_the_legacy_one_for_managers_only() {
    let w = world().await;
    let (bob, bob_t) = member(&w.app, &w.owner_t, &w.server, "bob").await;
    let (carol, carol_t) = member(&w.app, &w.owner_t, &w.server, "carol").await;
    give_role(&w.app, &w.owner_t, &w.server, perms::MANAGE_CHANNELS, &bob).await;
    let path = format!("/api/channels/{}", w.first);

    // A member without Manage Channels: refused, both forms.
    let (status, _) = send(&w.app, "PATCH", &path, Some(&carol_t), Some(json!({ "name_v2_ciphertext": b64(b"v2") }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(&w.app, "PATCH", &path, Some(&carol_t), Some(json!({ "name_ciphertext": b64(b"v1") }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A manager renames: both columns.
    let (status, res) = send(&w.app, "PATCH", &path, Some(&bob_t), Some(json!({ "name_ciphertext": b64(b"legacy"), "name_v2_ciphertext": b64(b"bound") }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let (_, list) = send(&w.app, "GET", &format!("/api/servers/{}/channels", w.server), Some(&carol_t), None).await;
    let c = list["channels"].as_array().unwrap().iter().find(|c| c["channel_id"] == w.first.as_str()).unwrap().clone();
    assert_eq!(c["name_ciphertext"], b64(b"legacy"));
    assert_eq!(c["name_v2_ciphertext"], b64(b"bound"));
    // A channel never renamed this way lists null (older apps ignore the field).
    let other = text_channel(&w.app, &w.owner_t, &w.server).await;
    let (_, list) = send(&w.app, "GET", &format!("/api/servers/{}/channels", w.server), Some(&carol_t), None).await;
    assert!(list["channels"].as_array().unwrap().iter().find(|c| c["channel_id"] == other.as_str()).unwrap()["name_v2_ciphertext"].is_null());

    // Bounds: empty and oversize names are refused (the legacy column too, now).
    for bad in [String::new(), b64(&[0u8; 2049])] {
        let (status, _) = send(&w.app, "PATCH", &path, Some(&bob_t), Some(json!({ "name_v2_ciphertext": bad }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = send(&w.app, "PATCH", &path, Some(&bob_t), Some(json!({ "name_ciphertext": bad }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let _ = carol;
}

// ---- delete ----

#[tokio::test]
async fn the_owner_deletes_a_channel_with_a_signed_statement_and_everything_in_it_goes() {
    let w = world().await;
    let (bob, bob_t) = member(&w.app, &w.owner_t, &w.server, "bob").await;
    let (_, bob_dev) = first_device(&w.app, &bob_t).await;
    let doomed = text_channel(&w.app, &w.owner_t, &w.server).await;

    // A message with an attachment only it refers to, one kept because another channel's message
    // links the same blob, a reaction, a pin and an override.
    let (status, m) = post_as(&w.app, &bob_t, &doomed, &bob_dev).await;
    assert_eq!(status, StatusCode::OK, "{m}");
    let mid = m["message_id"].as_str().unwrap().to_string();
    let (_, kept_msg) = post_as(&w.app, &bob_t, &w.first, &bob_dev).await;
    let (own_blob, shared_blob) = (uuid::Uuid::new_v4().to_string(), uuid::Uuid::new_v4().to_string());
    for blob in [&own_blob, &shared_blob] {
        sqlx::query("INSERT INTO blobs (id, owner_id, total_size, received_bytes, complete, created_at, updated_at) VALUES ($1, $2, 4, 4, 1, 0, 0)")
            .bind(blob)
            .bind(&bob)
            .execute(&w.state.db)
            .await
            .unwrap();
        std::fs::write(w.state.blob_dir.join(blob), b"blob").unwrap();
        sqlx::query(&pg("INSERT INTO message_attachments (id, message_id, storage_path, file_size, metadata_ciphertext) VALUES ($1, $2, $3, 4, x'00')"))
            .bind(crate::state::new_id())
            .bind(&mid)
            .bind(blob)
            .execute(&w.state.db)
            .await
            .unwrap();
    }
    sqlx::query(&pg("INSERT INTO message_attachments (id, message_id, storage_path, file_size, metadata_ciphertext) VALUES ($1, $2, $3, 4, x'00')"))
        .bind(crate::state::new_id())
        .bind(kept_msg["message_id"].as_str().unwrap())
        .bind(&shared_blob)
        .execute(&w.state.db)
        .await
        .unwrap();
    let (status, _) = send(&w.app, "PUT", &format!("/api/channels/{doomed}/pins/{mid}"), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::OK);
    deny_user(&w.app, &w.owner_t, &doomed, &bob, perms::ATTACH_FILES).await;

    let st = statement(&w.server, &doomed, &w.owner_dev);
    let (status, res) = delete_with(&w.app, &w.owner_t, &w.owner, &doomed, &st, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::OK, "{res}");

    let count = |sql: &'static str| {
        let db = w.state.db.clone();
        let doomed = doomed.clone();
        async move { sqlx::query_scalar::<_, i64>(sql).bind(doomed).fetch_one(&db).await.unwrap() }
    };
    assert_eq!(count("SELECT count(*) FROM channels WHERE id = $1").await, 0);
    assert_eq!(count("SELECT count(*) FROM messages WHERE channel_id = $1").await, 0);
    assert_eq!(count("SELECT count(*) FROM channel_pins WHERE channel_id = $1").await, 0);
    assert_eq!(count("SELECT count(*) FROM channel_permission_overrides WHERE channel_id = $1").await, 0);
    let blob_rows = |id: String| {
        let db = w.state.db.clone();
        async move { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM blobs WHERE id = $1").bind(id).fetch_one(&db).await.unwrap() }
    };
    assert_eq!(blob_rows(own_blob.clone()).await, 0, "the blob only the channel referred to");
    assert!(!w.state.blob_dir.join(&own_blob).exists());
    assert_eq!(blob_rows(shared_blob.clone()).await, 1, "a blob another channel links is kept");
    assert!(w.state.blob_dir.join(&shared_blob).exists());

    // The statement is served to members, exactly as signed; not to outsiders.
    let (status, list) = send(&w.app, "GET", &format!("/api/servers/{}/statements?kind=channel-delete", w.server), Some(&bob_t), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let served = &list["statements"][0];
    assert_eq!((served["object"].as_str(), served["body"].as_str(), served["device_id"].as_str()), (Some(doomed.as_str()), Some(st.body.as_str()), Some(w.owner_dev.as_str())));
    assert_eq!(served["seq"].as_u64(), Some(st.seq));
    let outsider = outsider(&w).await;
    let (status, _) = send(&w.app, "GET", &format!("/api/servers/{}/statements", w.server), Some(&outsider), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The channel is gone: a second delete is a 404.
    let st2 = statement(&w.server, &doomed, &w.owner_dev);
    let (status, _) = delete_with(&w.app, &w.owner_t, &w.owner, &doomed, &st2, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn nobody_but_the_owner_deletes_a_channel_not_even_an_administrator() {
    let w = world().await;
    let (admin, admin_t) = member(&w.app, &w.owner_t, &w.server, "admin").await;
    let (admin_store, admin_dev) = first_device(&w.app, &admin_t).await;
    give_role(&w.app, &w.owner_t, &w.server, perms::ADMINISTRATOR, &admin).await;
    let (mgr, mgr_t) = member(&w.app, &w.owner_t, &w.server, "mgr").await;
    let (mgr_store, mgr_dev) = first_device(&w.app, &mgr_t).await;
    give_role(&w.app, &w.owner_t, &w.server, perms::MANAGE_CHANNELS, &mgr).await;
    let doomed = text_channel(&w.app, &w.owner_t, &w.server).await;

    // Each signs with their own device, correctly: still not the owner.
    for (who, token, store, dev) in [(&admin, &admin_t, &admin_store, &admin_dev), (&mgr, &mgr_t, &mgr_store, &mgr_dev)] {
        let st = statement(&w.server, &doomed, dev);
        let (status, _) = delete_with(&w.app, token, who, &doomed, &st, store, store).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}");
        // Nor by passing on a statement the owner signed.
        let st = statement(&w.server, &doomed, &w.owner_dev);
        let (status, _) = delete_with(&w.app, token, who, &doomed, &st, &w.owner_store, store).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}");
        // The old unsigned route is closed to them too.
        let (status, _) = send(&w.app, "DELETE", &format!("/api/channels/{doomed}"), Some(token), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}");
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM channels WHERE id = $1").bind(&doomed).fetch_one(&w.state.db).await.unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn the_owner_needs_the_statement_the_proof_and_the_same_device_for_both() {
    let w = world().await;
    let doomed = text_channel(&w.app, &w.owner_t, &w.server).await;
    let path = format!("/api/channels/{doomed}");
    // An older app's bare DELETE: told to update.
    let (status, _) = send(&w.app, "DELETE", &path, Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::UPGRADE_REQUIRED);
    // A statement but no proof (a session token alone).
    let st = statement(&w.server, &doomed, &w.owner_dev);
    let (status, _) = send(&w.app, "DELETE", &path, Some(&w.owner_t), Some(wire(&st, &w.owner_store))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A proof over a different payload.
    let p = proof(&w.owner_store, "delete-channel", &w.owner, &doomed, b"something else");
    let (status, _) = send_proved(&w.app, "DELETE", &path, &w.owner_t, Some(wire(&st, &w.owner_store)), &p).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A statement for another channel, or another skwod, or of another kind.
    for bad in [
        OwnerStatement { object: w.first.clone(), ..st.clone() },
        OwnerStatement { server_id: "elsewhere".into(), ..st.clone() },
        OwnerStatement { kind: "retention".into(), ..st.clone() },
        OwnerStatement { body: "{\"deleted_at\": 5}".into(), ..st.clone() },
        OwnerStatement { at: now_ms() + 3_600_000, ..st.clone() },
    ] {
        let (status, _) = delete_with(&w.app, &w.owner_t, &w.owner, &doomed, &bad, &w.owner_store, &w.owner_store).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    // Signed by a key that is not the device it names.
    let stranger = SignalStore::generate();
    let (status, _) = delete_with(&w.app, &w.owner_t, &w.owner, &doomed, &st, &stranger, &w.owner_store).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Naming a device other than the one that proved.
    let other = OwnerStatement { device_id: "not-my-device".into(), ..st.clone() };
    let (status, _) = delete_with(&w.app, &w.owner_t, &w.owner, &doomed, &other, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM channels WHERE id = $1").bind(&doomed).fetch_one(&w.state.db).await.unwrap();
    assert_eq!(n, 1, "nothing above deleted it");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM owner_statements").fetch_one(&w.state.db).await.unwrap();
    assert_eq!(n, 0, "nothing above stored a statement");
    // And the real thing works.
    let (status, res) = delete_with(&w.app, &w.owner_t, &w.owner, &doomed, &st, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

#[tokio::test]
async fn the_feed_channel_and_the_last_text_channel_stay() {
    let w = world().await;
    let feed = channel(&w.app, &w.owner_t, &w.server, json!({ "name_ciphertext": b64(b"feed"), "type": "text", "purpose": "feed" })).await;
    let voice = channel(&w.app, &w.owner_t, &w.server, json!({ "name_ciphertext": b64(b"v"), "type": "voice" })).await;
    let st = statement(&w.server, &feed, &w.owner_dev);
    let (status, _) = delete_with(&w.app, &w.owner_t, &w.owner, &feed, &st, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // The skwod's only text channel (the feed does not count).
    let st = statement(&w.server, &w.first, &w.owner_dev);
    let (status, _) = delete_with(&w.app, &w.owner_t, &w.owner, &w.first, &st, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // A voice channel may go.
    let st = statement(&w.server, &voice, &w.owner_dev);
    let (status, res) = delete_with(&w.app, &w.owner_t, &w.owner, &voice, &st, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

// ---- pins ----

#[tokio::test]
async fn pins_need_read_and_manage_messages_in_the_channel() {
    let w = world().await;
    let (bob, bob_t) = member(&w.app, &w.owner_t, &w.server, "bob").await;
    let (_, bob_dev) = first_device(&w.app, &bob_t).await;
    let (modr, mod_t) = member(&w.app, &w.owner_t, &w.server, "mod").await;
    give_role(&w.app, &w.owner_t, &w.server, perms::MANAGE_MESSAGES, &modr).await;
    let (_, m) = post_as(&w.app, &bob_t, &w.first, &bob_dev).await;
    let mid = m["message_id"].as_str().unwrap().to_string();
    let pin = format!("/api/channels/{}/pins/{mid}", w.first);
    let list = format!("/api/channels/{}/pins", w.first);

    // A reader without Manage Messages can see the pins, not change them.
    let (status, _) = send(&w.app, "PUT", &pin, Some(&bob_t), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, res) = send(&w.app, "PUT", &pin, Some(&mod_t), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let (status, res) = send(&w.app, "GET", &list, Some(&bob_t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res["pins"][0]["message_id"], mid.as_str());
    assert_eq!(res["pins"][0]["pinned_by"], modr.as_str());
    assert_eq!(res["pins"][0]["author_id"], bob.as_str());
    assert!(res["pins"][0].get("ciphertext").is_none(), "no content on the pin list");
    let (status, _) = send(&w.app, "DELETE", &pin, Some(&bob_t), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The moderator is then kept out of the channel (Read denied): no pin, unpin or list,
    // although they still hold Manage Messages (the escalation the review found elsewhere).
    deny_user(&w.app, &w.owner_t, &w.first, &modr, perms::READ_MESSAGES).await;
    for (method, path) in [("PUT", &pin), ("DELETE", &pin), ("GET", &list)] {
        let (status, _) = send(&w.app, method, path, Some(&mod_t), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }
    // Outsiders and unknown channels.
    let outsider = outsider(&w).await;
    let (status, _) = send(&w.app, "GET", &list, Some(&outsider), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(&w.app, "GET", "/api/channels/nope/pins", Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pins_of_a_private_channel_never_reach_a_member_it_keeps_out() {
    let w = world().await;
    let (bob, bob_t) = member(&w.app, &w.owner_t, &w.server, "bob").await;
    let (_, owner_msg) = post_as(&w.app, &w.owner_t, &w.first, &w.owner_dev).await;
    let private = text_channel(&w.app, &w.owner_t, &w.server).await;
    deny_user(&w.app, &w.owner_t, &private, &bob, perms::READ_MESSAGES).await;
    let (_, m) = post_as(&w.app, &w.owner_t, &private, &w.owner_dev).await;
    let mid = m["message_id"].as_str().unwrap();
    let (status, _) = send(&w.app, "PUT", &format!("/api/channels/{private}/pins/{mid}"), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&w.app, "GET", &format!("/api/channels/{private}/pins"), Some(&bob_t), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Bob cannot learn of the private channel's pin through a channel he reads either: a
    // message is pinned only in its own channel.
    let (status, _) = send(&w.app, "PUT", &format!("/api/channels/{}/pins/{mid}", w.first), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, res) = send(&w.app, "GET", &format!("/api/channels/{}/pins", w.first), Some(&bob_t), None).await;
    assert_eq!(res["pins"].as_array().unwrap().len(), 0);
    // And a row planted across channels (not through the route) is not served.
    sqlx::query("INSERT INTO channel_pins (channel_id, message_id, pinned_by, pinned_at) VALUES ($1, $2, NULL, 1)")
        .bind(&w.first)
        .bind(mid)
        .execute(&w.state.db)
        .await
        .unwrap();
    let (_, res) = send(&w.app, "GET", &format!("/api/channels/{}/pins", w.first), Some(&bob_t), None).await;
    assert_eq!(res["pins"].as_array().unwrap().len(), 0);
    let _ = (bob, owner_msg);
}

#[tokio::test]
async fn at_most_fifty_pins_and_a_deleted_message_is_unpinned() {
    let w = world().await;
    let mut ids = Vec::new();
    for _ in 0..51 {
        let (status, m) = post_as(&w.app, &w.owner_t, &w.first, &w.owner_dev).await;
        assert_eq!(status, StatusCode::OK, "{m}");
        ids.push(m["message_id"].as_str().unwrap().to_string());
    }
    for id in &ids[..50] {
        let (status, res) = send(&w.app, "PUT", &format!("/api/channels/{}/pins/{id}", w.first), Some(&w.owner_t), None).await;
        assert_eq!(status, StatusCode::OK, "{res}");
    }
    // Pinning one that is pinned changes nothing; the 51st is refused.
    let (status, res) = send(&w.app, "PUT", &format!("/api/channels/{}/pins/{}", w.first, ids[0]), Some(&w.owner_t), None).await;
    assert_eq!((status, res["changed"].as_bool()), (StatusCode::OK, Some(false)));
    let (status, _) = send(&w.app, "PUT", &format!("/api/channels/{}/pins/{}", w.first, ids[50]), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Deleting a pinned message unpins it, which makes room.
    let (status, _) = send(&w.app, "DELETE", &format!("/api/messages/{}", ids[0]), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::OK);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM channel_pins WHERE message_id = $1").bind(&ids[0]).fetch_one(&w.state.db).await.unwrap();
    assert_eq!(n, 0);
    let (status, _) = send(&w.app, "PUT", &format!("/api/channels/{}/pins/{}", w.first, ids[50]), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::OK);
    // A deleted message cannot be pinned again.
    let (status, _) = send(&w.app, "PUT", &format!("/api/channels/{}/pins/{}", w.first, ids[0]), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Unpin.
    let (status, res) = send(&w.app, "DELETE", &format!("/api/channels/{}/pins/{}", w.first, ids[1]), Some(&w.owner_t), None).await;
    assert_eq!((status, res["changed"].as_bool()), (StatusCode::OK, Some(true)));
    let (_, res) = send(&w.app, "GET", &format!("/api/channels/{}/pins", w.first), Some(&w.owner_t), None).await;
    assert_eq!(res["pins"].as_array().unwrap().len(), 49);
    // A clear (rows deleted) takes the pins with the messages.
    let p = proof(&w.owner_store, "clear-channel", &w.owner, &w.first, b"");
    let (status, _) = send_proved(&w.app, "DELETE", &format!("/api/channels/{}/messages", w.first), &w.owner_t, None, &p).await;
    assert_eq!(status, StatusCode::OK);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM channel_pins").fetch_one(&w.state.db).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn a_pinners_account_going_away_keeps_the_pin_unattributed() {
    let w = world().await;
    let (modr, mod_t) = member(&w.app, &w.owner_t, &w.server, "mod").await;
    give_role(&w.app, &w.owner_t, &w.server, perms::MANAGE_MESSAGES, &modr).await;
    let (_, m) = post_as(&w.app, &w.owner_t, &w.first, &w.owner_dev).await;
    let mid = m["message_id"].as_str().unwrap();
    let (status, _) = send(&w.app, "PUT", &format!("/api/channels/{}/pins/{mid}", w.first), Some(&mod_t), None).await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query("DELETE FROM users WHERE id = $1").bind(&modr).execute(&w.state.db).await.unwrap();
    let (_, res) = send(&w.app, "GET", &format!("/api/channels/{}/pins", w.first), Some(&w.owner_t), None).await;
    assert_eq!(res["pins"][0]["message_id"], mid);
    assert!(res["pins"][0]["pinned_by"].is_null());
}
