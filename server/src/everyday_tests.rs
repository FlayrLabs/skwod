//! Everyday failures found in the December 2026 read-through: files lost to a database that was
//! away for a moment, messages a reader could skip for good, a clear that took the next message
//! along, a decline nobody was told about.

use axum::http::StatusCode;
use serde_json::json;

use crate::basics_tests::{post, space, upload};
use crate::state::{now_ms, AppState};
use crate::tests::{send, signup, test_state};

async fn stamps(state: &AppState, id: &str) -> (i64, i64) {
    sqlx::query_as("SELECT created_at, updated_at FROM messages WHERE id = $1").bind(id).fetch_one(&state.db).await.unwrap()
}

/// The event names published on `topic` since `rx` was made.
fn events(rx: &mut tokio::sync::broadcast::Receiver<crate::rt::RtEvent>, topic: &str) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if ev.topic == topic {
            let v: serde_json::Value = serde_json::from_str(&ev.frame).unwrap();
            out.push(v["event"].as_str().unwrap().to_string());
        }
    }
    out
}

#[tokio::test]
async fn the_sweep_deletes_no_file_while_the_database_cannot_be_asked() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, alice) = signup(&app, "alice").await;
    let (_, channel) = space(&app, &alice, &[]).await;
    let photo = upload(&app, &alice, b"photo", None).await;
    post(&app, &alice, &channel, json!({ "blob_ids": [photo] })).await;
    let stray = uuid::Uuid::new_v4().to_string();
    std::fs::write(state.blob_dir.join(&stray), b"no row").unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_millis(crate::blobs::ORPHAN_TTL_MS as u64 + 60_000);
    for name in [&photo, &stray] {
        std::fs::File::options().write(true).open(state.blob_dir.join(name)).unwrap().set_modified(old).unwrap();
    }

    sqlx::query("ALTER TABLE blobs RENAME TO blobs_away").execute(&state.db).await.unwrap();
    assert_eq!(crate::blobs::sweep(&state).await, 0);
    assert!(state.blob_dir.join(&photo).exists() && state.blob_dir.join(&stray).exists(), "nothing is deleted on a failed lookup");

    sqlx::query("ALTER TABLE blobs_away RENAME TO blobs").execute(&state.db).await.unwrap();
    assert_eq!(crate::blobs::sweep(&state).await, 1);
    assert!(state.blob_dir.join(&photo).exists() && !state.blob_dir.join(&stray).exists(), "only the file without a row goes");
}

#[tokio::test]
async fn every_change_is_stamped_after_the_one_before_it_even_if_the_clock_went_back() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, alice) = signup(&app, "alice").await;
    let (_, channel) = space(&app, &alice, &[]).await;
    let first = post(&app, &alice, &channel, json!({})).await;
    // As if it had been written before the host's clock was set back by an hour.
    let ahead = now_ms() + 3_600_000;
    sqlx::query("UPDATE messages SET updated_at = $1 WHERE id = $2").bind(ahead).bind(&first).execute(&state.db).await.unwrap();

    let second = post(&app, &alice, &channel, json!({})).await;
    let (created, changed) = stamps(&state, &second).await;
    assert!(changed > ahead, "a reader whose cursor is at {ahead} is served it ({changed})");
    assert!(created < ahead, "it still shows the time it was written");
    // The same for an edit and a delete of an older message.
    let (st, body) = send(&app, "PATCH", &format!("/api/messages/{first}"), Some(&alice), Some(json!({ "ciphertext": "ZWRpdA==" }))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let edited = stamps(&state, &first).await.1;
    assert!(edited > changed);
    let (st, body) = send(&app, "DELETE", &format!("/api/messages/{second}"), Some(&alice), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(stamps(&state, &second).await.1 > edited);
}

#[tokio::test]
async fn a_clear_takes_only_what_was_there_and_keeps_files_that_are_used_elsewhere() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, alice) = signup(&app, "alice").await;
    let (server_id, channel) = space(&app, &alice, &[]).await;
    let (_, body) = send(&app, "POST", &format!("/api/servers/{server_id}/channels"), Some(&alice), Some(json!({ "name_ciphertext": "Yw==" }))).await;
    let other = body["channel_id"].as_str().unwrap().to_string();
    let (shared, only_here) = (upload(&app, &alice, b"shared", None).await, upload(&app, &alice, b"here", None).await);
    post(&app, &alice, &channel, json!({ "blob_ids": [shared, only_here] })).await;
    post(&app, &alice, &other, json!({ "blob_ids": [shared] })).await;

    let (st, body) = send(&app, "DELETE", &format!("/api/channels/{channel}/messages"), Some(&alice), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!((body["cleared_messages"].as_i64(), body["cleared_blobs"].as_i64()), (Some(1), Some(1)));
    assert!(state.blob_dir.join(&shared).exists() && !state.blob_dir.join(&only_here).exists());

    let after = post(&app, &alice, &channel, json!({})).await;
    let cleared: i64 = sqlx::query_scalar("SELECT cleared_at FROM channels WHERE id = $1").bind(&channel).fetch_one(&state.db).await.unwrap();
    assert!(stamps(&state, &after).await.0 > cleared, "members drop what is dated up to the clear");
}

#[tokio::test]
async fn nobody_deletes_a_shared_server_by_deleting_their_own_account_and_the_others_hear_of_it() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice_id, alice) = signup(&app, "alice").await;
    let (bob_id, bob) = signup(&app, "bobby").await;
    let (server_id, _) = space(&app, &alice, &[&bob]).await;
    let (st, body) = send(&app, "DELETE", &format!("/api/auth/users/{alice_id}"), Some(&alice), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"].as_str().unwrap().contains("delete that server first"), "{body}");

    let mut rx = state.rt.subscribe();
    let (st, body) = send(&app, "DELETE", &format!("/api/auth/users/{bob_id}"), Some(&bob), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(events(&mut rx, &crate::rt::server_topic(&server_id)), ["member_removed"]);
}

#[tokio::test]
async fn whoever_is_declined_is_told_and_whoever_is_unbanned_is_not() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, alice) = signup(&app, "alice").await;
    let (bob_id, bob) = signup(&app, "bobby").await;
    let (server_id, _) = space(&app, &alice, &[]).await;
    let waiting = || async {
        sqlx::query("INSERT INTO join_requests (id, server_id, user_id, status, created_at, updated_at) VALUES ($1, $2, $3, 'pending', 1, 1) ON CONFLICT(server_id, user_id) DO UPDATE SET status = 'pending'")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&server_id)
            .bind(&bob_id)
            .execute(&state.db)
            .await
            .unwrap();
    };
    let topic = crate::rt::user_topic(&bob_id);
    waiting().await;
    let mut rx = state.rt.subscribe();
    let (st, body) = send(&app, "POST", &format!("/api/servers/{server_id}/join-requests/{bob_id}/deny"), Some(&alice), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(events(&mut rx, &topic), ["join_denied"]);

    waiting().await;
    let (st, body) = send(&app, "POST", &format!("/api/servers/{server_id}/bans/{bob_id}"), Some(&alice), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(events(&mut rx, &topic).contains(&"join_denied".to_string()), "a ban answers a waiting request too");
    let (st, body) = send(&app, "DELETE", &format!("/api/servers/{server_id}/bans/{bob_id}"), Some(&alice), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(events(&mut rx, &topic).is_empty(), "an unban is not a decline");

    // Waiting on one invite, let in by another: nobody is left waiting.
    waiting().await;
    let (_, body) = send(&app, "POST", &format!("/api/servers/{server_id}/invites"), Some(&alice), Some(json!({ "kind": "token" }))).await;
    let code = body["code"].as_str().unwrap().to_string();
    let (st, body) = send(&app, "POST", &format!("/api/invites/{code}/accept"), Some(&bob), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM join_requests WHERE status = 'pending'").fetch_one(&state.db).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn an_install_that_waits_for_its_approval_does_not_use_up_the_approval() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice_id, alice) = signup(&app, "alice").await;
    // Ten minutes of asking every 15 seconds.
    for _ in 0..40 {
        let (st, body) = send(&app, "POST", "/api/e2ee/key-backup/request", Some(&alice), Some(json!({ "install_hash": "00".repeat(32) }))).await;
        assert_ne!(st, StatusCode::TOO_MANY_REQUESTS, "{body}");
    }
    assert!(state.limiter.has_room(&format!("e2ee_recovery:{alice_id}"), 30).is_ok(), "the decision keeps its own budget");
    // One that tries PINs is held to the tight one.
    let mut refused = false;
    for _ in 0..31 {
        let (st, _) = send(&app, "POST", "/api/e2ee/key-backup/request", Some(&alice), Some(json!({ "install_hash": "00".repeat(32), "pin": "1234" }))).await;
        refused |= st == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(refused);
}
