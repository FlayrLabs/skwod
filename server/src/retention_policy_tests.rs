//! 0.58: message retention set by the skwod's owner (owner statement + device proof) and the
//! sweep that enforces it on the host. Run on SQLite, and on PostgreSQL under
//! `SKWOD_TEST_POSTGRES` (see `tests.rs`).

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

const DAY: i64 = 24 * 60 * 60 * 1000;

fn statement(server: &str, max_age_ms: i64, device: &str, seq: u64) -> OwnerStatement {
    OwnerStatement {
        v: link::OWNER_STATEMENT_V1,
        kind: link::STATEMENT_RETENTION.into(),
        server_id: server.into(),
        object: String::new(),
        body: link::retention_body(max_age_ms),
        seq,
        at: now_ms(),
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

async fn put_with(app: &Router, token: &str, user: &str, server: &str, st: &OwnerStatement, st_signer: &SignalStore, prover: &SignalStore) -> (StatusCode, Value) {
    let p = proof(prover, "retention-policy", user, server, &st.message());
    send_proved(app, "PUT", &format!("/api/servers/{server}/retention"), token, Some(wire(st, st_signer)), &p).await
}

struct World {
    app: Router,
    state: AppState,
    owner: String,
    owner_t: String,
    owner_store: SignalStore,
    owner_dev: String,
    server: String,
    first: String,
}

async fn world() -> World {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let state = test_state().await;
    let (app, owner, owner_t, server, first) = hosted(&state).await;
    let (owner_store, owner_dev) = first_device(&app, &owner_t).await;
    World { app, state, owner, owner_t, owner_store, owner_dev, server, first }
}

async fn give_role(app: &Router, owner: &str, server: &str, permissions: i64, assignee: &str) {
    let (status, res) =
        send(app, "POST", &format!("/api/servers/{server}/roles"), Some(owner), Some(json!({ "name_ciphertext": b64(b"r"), "permissions": permissions, "position": 1 }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let id = res["role_id"].as_str().unwrap().to_string();
    let (status, res) = send(app, "PUT", &format!("/api/servers/{server}/members/{assignee}/roles/{id}"), Some(owner), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

async fn count(state: &AppState, sql: &str, bind: &str) -> i64 {
    sqlx::query_scalar(sql).bind(bind).fetch_one(&state.db).await.unwrap()
}

/// A message in `channel`, dated `age_ms` ago.
async fn message_aged(w: &World, token: &str, dev: &str, channel: &str, age_ms: i64) -> String {
    let (status, m) = post_as(&w.app, token, channel, dev).await;
    assert_eq!(status, StatusCode::OK, "{m}");
    let id = m["message_id"].as_str().unwrap().to_string();
    sqlx::query("UPDATE messages SET created_at = $1 WHERE id = $2").bind(now_ms() - age_ms).bind(&id).execute(&w.state.db).await.unwrap();
    id
}

async fn blob(w: &World, owner: &str, message: &str) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO blobs (id, owner_id, total_size, received_bytes, complete, created_at, updated_at) VALUES ($1, $2, 4, 4, 1, 0, 0)")
        .bind(&id)
        .bind(owner)
        .execute(&w.state.db)
        .await
        .unwrap();
    std::fs::write(w.state.blob_dir.join(&id), b"blob").unwrap();
    link_blob(w, &id, message).await;
    id
}

async fn link_blob(w: &World, blob: &str, message: &str) {
    sqlx::query(&pg("INSERT INTO message_attachments (id, message_id, storage_path, file_size, metadata_ciphertext) VALUES ($1, $2, $3, 4, x'00')"))
        .bind(crate::state::new_id())
        .bind(message)
        .bind(blob)
        .execute(&w.state.db)
        .await
        .unwrap();
}

#[tokio::test]
async fn only_the_owner_sets_retention_with_a_signed_statement_from_the_proving_device() {
    let w = world().await;
    let (admin, admin_t) = member(&w.app, &w.owner_t, &w.server, "admin").await;
    let (admin_store, admin_dev) = first_device(&w.app, &admin_t).await;
    give_role(&w.app, &w.owner_t, &w.server, perms::ADMINISTRATOR | perms::MANAGE_SERVER, &admin).await;
    let (_, bob_t) = member(&w.app, &w.owner_t, &w.server, "bob").await;
    let path = format!("/api/servers/{}/retention", w.server);

    // Nothing set: members read null.
    let (status, res) = send(&w.app, "GET", &path, Some(&bob_t), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert!(res["statement"].is_null());

    // An administrator, with their own correctly signed statement, or passing on the owner's.
    let seq = now_ms() as u64;
    let st = statement(&w.server, 30 * DAY, &admin_dev, seq);
    assert_eq!(put_with(&w.app, &admin_t, &admin, &w.server, &st, &admin_store, &admin_store).await.0, StatusCode::FORBIDDEN);
    let st = statement(&w.server, 30 * DAY, &w.owner_dev, seq);
    assert_eq!(put_with(&w.app, &admin_t, &admin, &w.server, &st, &w.owner_store, &admin_store).await.0, StatusCode::FORBIDDEN);

    // The owner without a proof, with a proof over other bytes, or by another device.
    let (status, _) = send(&w.app, "PUT", &path, Some(&w.owner_t), Some(wire(&st, &w.owner_store))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let p = proof(&w.owner_store, "retention-policy", &w.owner, &w.server, b"other");
    assert_eq!(send_proved(&w.app, "PUT", &path, &w.owner_t, Some(wire(&st, &w.owner_store)), &p).await.0, StatusCode::FORBIDDEN);
    let p = proof(&w.owner_store, "delete-channel", &w.owner, &w.server, &st.message());
    assert_eq!(send_proved(&w.app, "PUT", &path, &w.owner_t, Some(wire(&st, &w.owner_store)), &p).await.0, StatusCode::FORBIDDEN);
    // A statement signed by a key that is not the named device's.
    let stranger = SignalStore::generate();
    assert_eq!(put_with(&w.app, &w.owner_t, &w.owner, &w.server, &st, &stranger, &w.owner_store).await.0, StatusCode::BAD_REQUEST);

    // Malformed: another kind, another skwod, an object, a period not on the list, post-dated.
    let bad = vec![
        OwnerStatement { kind: link::STATEMENT_CHANNEL_DELETE.into(), ..st.clone() },
        OwnerStatement { server_id: "elsewhere".into(), ..st.clone() },
        OwnerStatement { object: w.first.clone(), ..st.clone() },
        OwnerStatement { body: link::retention_body(2 * DAY), ..st.clone() },
        OwnerStatement { body: "{\"max_age_ms\": 86400000}".into(), ..st.clone() },
        OwnerStatement { at: now_ms() + 3_600_000, ..st.clone() },
    ];
    for b in &bad {
        let (status, res) = put_with(&w.app, &w.owner_t, &w.owner, &w.server, b, &w.owner_store, &w.owner_store).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{b:?} {res}");
    }
    assert!(send(&w.app, "GET", &path, Some(&bob_t), None).await.1["statement"].is_null(), "nothing was stored");

    // The owner, properly: stored, served exactly as signed to members.
    let (status, res) = put_with(&w.app, &w.owner_t, &w.owner, &w.server, &st, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(res["max_age_ms"].as_i64(), Some(30 * DAY));
    let (_, res) = send(&w.app, "GET", &path, Some(&bob_t), None).await;
    let served = &res["statement"];
    assert_eq!((served["body"].as_str(), served["device_id"].as_str(), served["seq"].as_u64()), (Some(st.body.as_str()), Some(w.owner_dev.as_str()), Some(seq)));
    assert_eq!(served["object"].as_str(), Some(""));
    let sig = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, served["signature"].as_str().unwrap()).unwrap();
    assert!(st.verify(&w.owner_store.identity_key(), &sig));

    // A replay (same seq) and an older statement are refused; the stored one stays.
    let (status, _) = put_with(&w.app, &w.owner_t, &w.owner, &w.server, &st, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let older = statement(&w.server, 0, &w.owner_dev, seq - 1);
    assert_eq!(put_with(&w.app, &w.owner_t, &w.owner, &w.server, &older, &w.owner_store, &w.owner_store).await.0, StatusCode::CONFLICT);
    // A newer one (Off) replaces it.
    let off = statement(&w.server, 0, &w.owner_dev, seq + 1);
    assert_eq!(put_with(&w.app, &w.owner_t, &w.owner, &w.server, &off, &w.owner_store, &w.owner_store).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "GET", &path, Some(&bob_t), None).await.1["statement"]["body"].as_str(), Some(link::retention_body(0).as_str()));

    // Outsiders read nothing.
    let (_, s) = send(&w.app, "POST", "/api/servers", Some(&w.owner_t), Some(json!({ "name_ciphertext": b64(b"other") }))).await;
    let (_, mallory_t) = member(&w.app, &w.owner_t, s["server_id"].as_str().unwrap(), "mallory").await;
    assert_eq!(send(&w.app, "GET", &path, Some(&mallory_t), None).await.0, StatusCode::FORBIDDEN);

    // One row per skwod and kind: the newest.
    let n = count(&w.state, "SELECT count(*) FROM owner_statements WHERE server_id = $1", &w.server).await;
    assert_eq!(n, 1);
}

#[tokio::test]
async fn the_sweep_deletes_old_channel_messages_and_only_unreferenced_blobs() {
    let w = world().await;
    let (bob, bob_t) = member(&w.app, &w.owner_t, &w.server, "bob").await;
    let (_, bob_dev) = first_device(&w.app, &bob_t).await;

    let old = message_aged(&w, &bob_t, &bob_dev, &w.first, 10 * DAY).await;
    let fresh = message_aged(&w, &bob_t, &bob_dev, &w.first, DAY / 2).await;
    // A reply to the old message survives it (its link is cleared).
    let (status, r) = send(
        &w.app,
        "POST",
        &format!("/api/channels/{}/messages", w.first),
        Some(&bob_t),
        Some(json!({ "ciphertext": b64(b"r"), "author_device_id": bob_dev, "reply_to_id": old })),
    )
    .await;
    let reply = (status == StatusCode::OK).then(|| r["message_id"].as_str().unwrap().to_string());
    let own_blob = blob(&w, &bob, &old).await;
    let shared_blob = blob(&w, &bob, &old).await;
    link_blob(&w, &shared_blob, &fresh).await;
    let (status, _) = send(&w.app, "PUT", &format!("/api/channels/{}/pins/{old}", w.first), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::OK);

    // Another skwod's old message is not this policy's.
    let (_, s) = send(&w.app, "POST", "/api/servers", Some(&w.owner_t), Some(json!({ "name_ciphertext": b64(b"other") }))).await;
    let other_server = s["server_id"].as_str().unwrap().to_string();
    let (status, c) = send(&w.app, "POST", &format!("/api/servers/{other_server}/channels"), Some(&w.owner_t), Some(json!({ "name_ciphertext": b64(b"n"), "type": "text" }))).await;
    assert_eq!(status, StatusCode::OK, "{c}");
    let other_channel = c["channel_id"].as_str().unwrap().to_string();
    let elsewhere = message_aged(&w, &w.owner_t, &w.owner_dev, &other_channel, 10 * DAY).await;

    // Off deletes nothing.
    let seq = now_ms() as u64;
    let off = statement(&w.server, 0, &w.owner_dev, seq);
    assert_eq!(put_with(&w.app, &w.owner_t, &w.owner, &w.server, &off, &w.owner_store, &w.owner_store).await.0, StatusCode::OK);
    crate::retention::sweep(&w.state).await;
    assert_eq!(count(&w.state, "SELECT count(*) FROM messages WHERE id = $1", &old).await, 1);

    // 7 days: applied at once.
    let week = statement(&w.server, 7 * DAY, &w.owner_dev, seq + 1);
    let (status, res) = put_with(&w.app, &w.owner_t, &w.owner, &w.server, &week, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(res["removed_messages"].as_u64(), Some(1));
    assert_eq!(count(&w.state, "SELECT count(*) FROM messages WHERE id = $1", &old).await, 0);
    assert_eq!(count(&w.state, "SELECT count(*) FROM messages WHERE id = $1", &fresh).await, 1);
    assert_eq!(count(&w.state, "SELECT count(*) FROM messages WHERE id = $1", &elsewhere).await, 1);
    assert_eq!(count(&w.state, "SELECT count(*) FROM channel_pins WHERE message_id = $1", &old).await, 0);
    assert_eq!(count(&w.state, "SELECT count(*) FROM message_attachments WHERE message_id = $1", &old).await, 0);
    assert_eq!(count(&w.state, "SELECT count(*) FROM blobs WHERE id = $1", &own_blob).await, 0);
    assert!(!w.state.blob_dir.join(&own_blob).exists());
    assert_eq!(count(&w.state, "SELECT count(*) FROM blobs WHERE id = $1", &shared_blob).await, 1, "still linked by a kept message");
    assert!(w.state.blob_dir.join(&shared_blob).exists());
    if let Some(reply) = reply {
        assert_eq!(count(&w.state, "SELECT count(*) FROM messages WHERE id = $1 AND reply_to_id IS NULL", &reply).await, 1);
    }

    // Later, the fresh one ages past the period: the regular sweep takes it.
    sqlx::query("UPDATE messages SET created_at = $1 WHERE id = $2").bind(now_ms() - 8 * DAY).bind(&fresh).execute(&w.state.db).await.unwrap();
    let swept = crate::retention::sweep(&w.state).await;
    assert!(swept.policy_messages >= 1);
    assert_eq!(count(&w.state, "SELECT count(*) FROM messages WHERE id = $1", &fresh).await, 0);
    assert_eq!(count(&w.state, "SELECT count(*) FROM blobs WHERE id = $1", &shared_blob).await, 0, "now nothing links it");
    assert_eq!(count(&w.state, "SELECT count(*) FROM messages WHERE id = $1", &elsewhere).await, 1);
}

#[tokio::test]
async fn a_large_backlog_goes_in_batches() {
    let w = world().await;
    let old = now_ms() - 3 * DAY;
    let n = crate::retention_policy::SWEEP_BATCH * 5;
    for i in 0..n {
        sqlx::query(&pg(
            "INSERT INTO messages (id, channel_id, author_id, ciphertext, created_at, updated_at) VALUES ($1, $2, $3, x'00', $4, $4)",
        ))
        .bind(format!("m{i}"))
        .bind(&w.first)
        .bind(&w.owner)
        .bind(old + i)
        .execute(&w.state.db)
        .await
        .unwrap();
    }
    let st = statement(&w.server, DAY, &w.owner_dev, now_ms() as u64);
    let (status, res) = put_with(&w.app, &w.owner_t, &w.owner, &w.server, &st, &w.owner_store, &w.owner_store).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    // One pass takes at most four batches; the next pass takes the rest.
    assert_eq!(res["removed_messages"].as_i64(), Some(crate::retention_policy::SWEEP_BATCH * 4));
    assert_eq!(crate::retention::sweep(&w.state).await.policy_messages as i64, crate::retention_policy::SWEEP_BATCH);
    assert_eq!(count(&w.state, "SELECT count(*) FROM messages WHERE channel_id = $1", &w.first).await, 0);
}
