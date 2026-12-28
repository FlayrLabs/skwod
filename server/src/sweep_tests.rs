//! What a malicious member, a stalled connection or an unlucky moment must not be able to do.

use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};

use crate::accounts_tests::{b64, first_device};
use crate::audit_tests::{hosted, invite, join_as, member, waiting};
use crate::basics_tests::{raw, serve, space, upload};
use crate::state::AppState;
use crate::tests::{send, signup, test_state, test_state_concurrent};

/// What every shipped client accepts in one answer (`MAX_RESPONSE`, skwod-sync `client.rs`).
const CLIENT_CAP: usize = 8 * 1024 * 1024;

async fn drain(rx: &mut tokio::sync::broadcast::Receiver<crate::rt::RtEvent>) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        out.push((e.topic, serde_json::from_str(&e.frame).unwrap()));
    }
    out
}

// ---- a mailbox page always fits in what the clients accept ----

#[tokio::test]
async fn large_envelopes_never_jam_a_mailbox() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, dev) = first_device(&app, &token).await;
    for i in 0..30u8 {
        let m = json!({ "user_id": alice, "device_id": dev, "delivery_key": b64(&[9u8; 32]), "envelope": b64(&vec![i; 256 * 1024]) });
        let (status, body) = send(&app, "POST", "/api/e2ee/sealed/send", None, Some(json!({ "messages": [m] }))).await;
        assert_eq!((status, body["results"][0]["error"].is_null()), (StatusCode::OK, true), "{body}");
    }
    // As the shipped clients do: fetch, acknowledge, and again while the answer says `more`.
    let mut seen = Vec::new();
    for _ in 0..30 {
        let (status, bytes) = raw(&app, "GET", &format!("/api/e2ee/sealed/inbox?device_id={dev}"), Some(&token), &[], vec![]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(bytes.len() <= CLIENT_CAP, "a page of {} bytes is refused whole by every client", bytes.len());
        let page: Value = serde_json::from_slice(&bytes).unwrap();
        let envelopes = page["envelopes"].as_array().unwrap();
        assert!(!envelopes.is_empty(), "every page makes progress");
        let ids: Vec<Value> = envelopes.iter().map(|e| e["id"].clone()).collect();
        seen.extend(envelopes.iter().map(|e| e["envelope"].as_str().unwrap()[..4].to_string()));
        let (status, _) = send(&app, "POST", "/api/e2ee/sealed/ack", Some(&token), Some(json!({ "device_id": dev, "ids": ids }))).await;
        assert_eq!(status, StatusCode::OK);
        if page["more"] == false {
            break;
        }
    }
    let expected: Vec<String> = (0..30u8).map(|i| b64(&[i; 3])).collect();
    assert_eq!(seen, expected, "all of it arrives, in order");
}

// ---- reading the mailbox while the database cannot be written ----

/// Put `envelope` into the device's mailbox as sent `age_ms` ago, `seq`-th.
async fn queued(state: &AppState, user: &str, device: &str, id: &str, seq: i64, age_ms: i64) {
    sqlx::query("INSERT INTO sealed_envelopes (id, user_id, device_id, envelope, seq, created_at) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(id).bind(user).bind(device).bind(vec![7u8; 32]).bind(seq).bind(crate::state::now_ms() - age_ms)
        .execute(&state.db).await.unwrap();
}

async fn active_since(state: &AppState, device: &str, ago_ms: i64) -> i64 {
    let at = crate::state::now_ms() - ago_ms;
    sqlx::query("UPDATE user_devices SET last_active_at = $1 WHERE device_id = $2").bind(at).bind(device).execute(&state.db).await.unwrap();
    at
}

async fn last_active(state: &AppState, device: &str) -> i64 {
    sqlx::query_scalar("SELECT last_active_at FROM user_devices WHERE device_id = $1").bind(device).fetch_one(&state.db).await.unwrap()
}

/// The ids in a mailbox page, which must be served.
async fn page_of(app: &Router, token: &str, device: &str) -> Vec<String> {
    let (status, body) = send(app, "GET", &format!("/api/e2ee/sealed/inbox?device_id={device}"), Some(token), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["envelopes"].as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap().to_string()).collect()
}

#[tokio::test]
async fn mail_is_served_while_another_connection_holds_the_write_lock() {
    let state = test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, dev) = first_device(&app, &token).await;
    // Expired mail before AND after the fresh one, and a device not seen for an hour: both
    // housekeeping writes are due.
    queued(&state, &alice, &dev, "expired-first", 1, 31 * DAY).await;
    queued(&state, &alice, &dev, "fresh", 2, 29 * DAY).await;
    queued(&state, &alice, &dev, "expired-last", 3, 31 * DAY).await;
    let before = active_since(&state, &dev, 3_600_000).await;

    // Somebody else's write that takes longer than the busy timeout.
    let lock = crate::state::begin_write(&state.db).await.unwrap();
    assert_eq!(page_of(&app, &token, &dev).await, ["fresh"], "read without a write, and nothing expired");
    assert_eq!(last_active(&state, &dev).await, before, "(it could not be written)");
    lock.rollback().await.unwrap();

    // What could not be done then is done by the next read.
    assert_eq!(page_of(&app, &token, &dev).await, ["fresh"]);
    assert!(last_active(&state, &dev).await > before);
    let left: Vec<String> = sqlx::query_scalar("SELECT id FROM sealed_envelopes ORDER BY seq").fetch_all(&state.db).await.unwrap();
    assert_eq!(left, ["fresh"]);
}

/// The apps give up on a request after 15 seconds: loaded mail does not wait long for the
/// housekeeping. And the reads that stopped waiting leave nothing broken behind.
#[tokio::test]
async fn loaded_mail_does_not_wait_out_the_lock_and_every_connection_stays_good() {
    let state = test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, dev) = first_device(&app, &token).await;
    queued(&state, &alice, &dev, "expired", 1, 31 * DAY).await;
    queued(&state, &alice, &dev, "fresh", 2, 0).await;
    let before = active_since(&state, &dev, 3_600_000).await;

    let lock = crate::state::begin_write(&state.db).await.unwrap();
    // (More reads than the pool has connections: those still waiting for the lock must leave
    // enough of them for everybody else.)
    let started = std::time::Instant::now();
    for page in futures_util::future::join_all((0..12).map(|_| page_of(&app, &token, &dev))).await {
        assert_eq!(page, ["fresh"]);
    }
    // One write waits 5 seconds for the lock.
    assert!(started.elapsed() < std::time::Duration::from_secs(4), "the mail waited for the housekeeping: {:?}", started.elapsed());
    assert_eq!(last_active(&state, &dev).await, before, "(nothing could be written)");
    lock.rollback().await.unwrap();

    // All eight connections at once: none was lost, none is inside a transaction, all can write.
    let mut all = Vec::new();
    for _ in 0..8 {
        all.push(tokio::time::timeout(std::time::Duration::from_secs(20), state.db.acquire()).await.expect("a connection").unwrap());
    }
    for db in &mut all {
        sqlx::query("BEGIN IMMEDIATE").execute(&mut **db).await.unwrap();
        sqlx::query("ROLLBACK").execute(&mut **db).await.unwrap();
    }
    drop(all);
    // The reads' own housekeeping may still be at it, and would keep the next read from doing any.
    let places = state.inbox_housekeeping.acquire_many(crate::keydir::HOUSEKEEPING_PLACES as u32);
    drop(tokio::time::timeout(std::time::Duration::from_secs(20), places).await.expect("the housekeeping ends").unwrap());
    // What was due is done, by then or by the next read.
    assert_eq!(page_of(&app, &token, &dev).await, ["fresh"]);
    assert!(last_active(&state, &dev).await > before);
    let left: Vec<String> = sqlx::query_scalar("SELECT id FROM sealed_envelopes ORDER BY seq").fetch_all(&state.db).await.unwrap();
    assert_eq!(left, ["fresh"]);
}

#[tokio::test]
async fn a_read_writes_only_what_is_due() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, dev) = first_device(&app, &token).await;
    queued(&state, &alice, &dev, "fresh", 1, 0).await;
    let recent = active_since(&state, &dev, 20_000).await;
    assert_eq!(page_of(&app, &token, &dev).await, ["fresh"]);
    assert_eq!(last_active(&state, &dev).await, recent, "noted seconds ago: not written again");
    // A minute later it is; so is a time that lies ahead (the host's clock was set back).
    for ago in [61_000, -3_600_000] {
        let was = active_since(&state, &dev, ago).await;
        assert_eq!(page_of(&app, &token, &dev).await, ["fresh"]);
        let now = last_active(&state, &dev).await;
        assert!(now != was && (crate::state::now_ms() - now).abs() < 30_000, "{ago}");
    }
}

/// A device that never reads: the timer removes its expired mail.
#[tokio::test]
async fn expired_mail_of_a_device_that_never_reads_is_swept() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, dev) = first_device(&app, &token).await;
    queued(&state, &alice, &dev, "fresh", 1, 29 * DAY).await;
    queued(&state, &alice, &dev, "expired", 2, 31 * DAY).await;
    assert_eq!(crate::retention::sweep(&state).await.envelopes, 1);
    assert_eq!(page_of(&app, &token, &dev).await, ["fresh"]);
}

// ---- chunk uploads that never finish ----

/// A request body that sends `first` and then nothing, for ever.
fn stalled_body(first: Vec<u8>) -> axum::body::Body {
    use futures_util::StreamExt;
    let head = futures_util::stream::once(async move { Ok::<_, std::io::Error>(axum::body::Bytes::from(first)) });
    axum::body::Body::from_stream(head.chain(futures_util::stream::pending()))
}

fn chunk(app: &Router, token: &str, blob: &str, body: axum::body::Body) -> tokio::task::JoinHandle<StatusCode> {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("PATCH")
        .uri(format!("/api/blobs/{blob}"))
        .header("authorization", format!("Bearer {token}"))
        .header("upload-offset", "0")
        .body(body)
        .unwrap();
    let app = app.clone();
    tokio::spawn(async move { app.oneshot(req).await.unwrap().status() })
}

async fn new_blob(app: &Router, token: &str, size: usize) -> String {
    let (status, body) = send(app, "POST", "/api/blobs", Some(token), Some(json!({ "total_size": size }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["blob_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_chunk_sent_again_replaces_the_one_that_stalled() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, alice) = signup(&app, "alice").await;
    space(&app, &alice, &[]).await;
    let bytes = vec![5u8; 300 * 1024];
    let blob = new_blob(&app, &alice, bytes.len()).await;
    let stalled = chunk(&app, &alice, &blob, stalled_body(bytes[..1000].to_vec()));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // The app gave up on it and sends the chunk again: taken at once…
    let (status, _) = raw(&app, "PATCH", &format!("/api/blobs/{blob}"), Some(&alice), &[("upload-offset", "0")], bytes.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // …and the stalled one is over, not held for as long as its sender likes.
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), stalled).await.expect("the stalled request ends").unwrap();
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, got) = raw(&app, "GET", &format!("/api/blobs/{blob}"), Some(&alice), &[], vec![]).await;
    assert_eq!((status, got), (StatusCode::OK, bytes));
}

#[tokio::test]
async fn one_account_cannot_hold_many_chunks_open() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, alice) = signup(&app, "alice").await;
    let (_, bob) = signup(&app, "bobby").await;
    space(&app, &alice, &[&bob]).await;
    let mut held = Vec::new();
    for _ in 0..24 {
        let blob = new_blob(&app, &alice, 1000).await;
        held.push(chunk(&app, &alice, &blob, stalled_body(vec![1; 10])));
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let refused = held.iter().filter(|h| h.is_finished()).count();
    assert!(refused >= 8, "at most 16 bodies of one account are read at a time; {refused} of 24 were refused");
    // Nobody else is affected, and an upload in parts still works.
    let bytes = vec![7u8; 100_000];
    let id = upload(&app, &bob, &bytes, None).await;
    assert_eq!(raw(&app, "GET", &format!("/api/blobs/{id}"), Some(&bob), &[], vec![]).await.1, bytes);
    for h in held {
        h.abort();
    }
}

// ---- pages of channel history ----

/// Put `n` messages of `size` bytes in `channel`, `created` giving each one's time.
async fn fill(state: &AppState, channel: &str, author: &str, n: usize, size: usize, created: impl Fn(usize) -> i64) {
    for i in 0..n {
        sqlx::query("INSERT INTO messages (id, channel_id, author_id, ciphertext, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)")
            .bind(format!("m{i:04}"))
            .bind(channel)
            .bind(author)
            .bind(vec![b'x'; size])
            .bind(created(i))
            .bind(1_000 + i as i64)
            .execute(&state.db)
            .await
            .unwrap();
    }
}

async fn page(app: &Router, token: &str, channel: &str, query: &str) -> (usize, Value) {
    let (status, bytes) = raw(app, "GET", &format!("/api/channels/{channel}/messages?limit=100{query}"), Some(token), &[], vec![]).await;
    assert_eq!(status, StatusCode::OK);
    (bytes.len(), serde_json::from_slice(&bytes).unwrap())
}

fn ids(page: &Value) -> Vec<String> {
    page["messages"].as_array().unwrap().iter().map(|m| m["message_id"].as_str().unwrap().to_string()).collect()
}

#[tokio::test]
async fn a_page_of_large_messages_fits_in_what_clients_accept() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, channel) = space(&app, &token, &[]).await;
    fill(&state, &channel, &alice, 60, 256 * 1024, |i| 1_000 + i as i64).await;

    // Catching up, as the core does: from the newest change it has, until nothing is new.
    let (mut after, mut seen) = (0, std::collections::BTreeSet::new());
    for _ in 0..20 {
        let (size, got) = page(&app, &token, &channel, &format!("&after={after}")).await;
        assert!(size <= CLIENT_CAP, "a page of {size} bytes is refused whole by every client");
        let newest = got["messages"].as_array().unwrap().iter().map(|m| m["updated_at"].as_i64().unwrap()).max().unwrap();
        seen.extend(ids(&got));
        if newest == after {
            break;
        }
        assert_eq!(got["more"], json!(newest < 1_059), "says whether there is more");
        after = newest;
    }
    assert_eq!(seen.len(), 60, "every message is reached");

    // Backwards too.
    let (size, got) = page(&app, &token, &channel, "").await;
    assert!(size <= CLIENT_CAP, "{size}");
    assert_eq!((ids(&got)[0].as_str(), got["more"].as_bool()), ("m0059", Some(true)));
}

#[tokio::test]
async fn reactions_count_and_an_ordinary_page_is_unchanged() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, channel) = space(&app, &token, &[]).await;
    // Just under the budget: all 100 rows, as before.
    fill(&state, &channel, &alice, 100, 45 * 1024, |i| 1_000 + i as i64).await;
    let (_, got) = page(&app, &token, &channel, "&after=0").await;
    assert_eq!((ids(&got).len(), got["more"].as_bool()), (100, Some(false)));
    // The same messages with a pile of reactions on them: they are part of the page.
    let mut tx = crate::state::begin_write(&state.db).await.unwrap();
    for i in 0..4_000 {
        sqlx::query("INSERT INTO reactions (id, message_id, user_id, emoji_hash, emoji_ciphertext, created_at) VALUES ($1, $2, $3, $4, $5, 1)")
            .bind(format!("r{i}"))
            .bind(format!("m{:04}", i % 100))
            .bind(&alice)
            .bind(format!("{i:0128}"))
            .bind(vec![1u8; 512])
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let (size, got) = page(&app, &token, &channel, "&after=0").await;
    assert!(size <= CLIENT_CAP, "{size}");
    assert!(ids(&got).len() >= 2 && got["more"] == true);
}

/// Read all of `channel` as the shipped apps do, `limit` rows at a time: going back until a page
/// has fewer rows than asked for, or catching up until nothing is new.
async fn walk(app: &Router, token: &str, path: &str, limit: usize, back: bool) -> std::collections::BTreeSet<String> {
    let (mut cursor, mut seen) = (if back { i64::MAX } else { 0 }, std::collections::BTreeSet::new());
    for _ in 0..50 {
        let query = if back { "before" } else { "after" };
        let (status, bytes) = raw(app, "GET", &format!("{path}?limit={limit}&{query}={cursor}"), Some(token), &[], vec![]).await;
        assert_eq!(status, StatusCode::OK);
        let got: Value = serde_json::from_slice(&bytes).unwrap();
        let rows = got["messages"].as_array().unwrap();
        seen.extend(ids(&got));
        let times = |name: &str| rows.iter().map(|m| m[name].as_i64().unwrap()).collect::<Vec<_>>();
        if back {
            if rows.len() < limit {
                return seen;
            }
            cursor = times("created_at").into_iter().min().unwrap();
        } else {
            let newest = times("updated_at").into_iter().max().unwrap_or(cursor);
            if newest == cursor {
                return seen;
            }
            cursor = newest;
        }
    }
    panic!("never reached the end");
}

/// Somebody reacts to, edits, pins, deletes or sends a message at the very moment another
/// member's app reads a page: whatever it is, that app still gets every message.
#[tokio::test]
async fn a_change_while_a_page_is_read_never_makes_an_app_skip_messages() {
    let state = crate::tests::test_state_concurrent().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (bob_id, bob) = signup(&app, "bobby").await;
    let (_, channel) = space(&app, &token, &[&bob]).await;
    let (status, dm) = send(&app, "POST", "/api/dms", Some(&token), Some(json!({ "participant_ids": [bob_id] }))).await;
    assert_eq!(status, StatusCode::OK, "{dm}");
    let dm = dm["conversation_id"].as_str().unwrap().to_string();
    let changed = "UPDATE messages SET updated_at = 9000 WHERE id = 'm0003'".to_string();
    let sent = |table: &str, scope: &str, of: &str| {
        format!("INSERT INTO {table} (id, {scope}, author_id, ciphertext, created_at, updated_at) SELECT 'new', {scope}, author_id, ciphertext, 9001, 9001 FROM {table} WHERE {scope} = '{of}' AND id = 'm0000'")
    };
    let mut lost = Vec::new();
    for (table, scope, of, path) in [
        ("messages", "channel_id", &channel, format!("/api/channels/{channel}/messages")),
        ("dm_messages", "conversation_id", &dm, format!("/api/dms/{dm}/messages")),
    ] {
        let removed = |ids: &str| format!("DELETE FROM {table} WHERE id IN ({ids})");
        let new = sent(table, scope, of);
        for (what, during, limit, back) in [
            ("changed, catching up", changed.clone(), 5, false),
            ("removed, catching up", removed("'m0003'"), 5, false),
            ("removed, going back", removed("'m0009', 'm0010'"), 5, true),
            ("sent, going back", new.clone(), 5, true),
            // One page takes everything, and the app will not ask for another.
            ("sent, one page", new.clone(), 100, true),
        ] {
            if table == "dm_messages" && !back {
                continue; // a conversation has no catching up
            }
            sqlx::query(&format!("DELETE FROM {table}")).execute(&state.db).await.unwrap();
            // (The fifth and sixth newest are of the same millisecond: the edge of a page.)
            for i in 0..12i64 {
                sqlx::query(&format!("INSERT INTO {table} (id, {scope}, author_id, ciphertext, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)"))
                    .bind(format!("m{i:04}")).bind(of).bind(&alice).bind(vec![b'x'; 10])
                    .bind(if i == 6 { 1_007 } else { 1_000 + i }).bind(1_000 + i)
                    .execute(&state.db).await.unwrap();
            }
            *state.mid_page.lock().unwrap() = vec![during];
            let seen = walk(&app, &bob, &path, limit, back).await;
            let missing: Vec<String> = (0..12).map(|i| format!("m{i:04}")).filter(|id| !(seen.contains(id) || what.starts_with("removed") && ["m0003", "m0009", "m0010"].contains(&id.as_str()))).collect();
            assert!(state.mid_page.lock().unwrap().is_empty(), "the change was made");
            if !missing.is_empty() {
                lost.push(format!("{table}, {what}: {missing:?}"));
            }
        }
    }
    assert!(lost.is_empty(), "never shown again: {lost:#?}");
}

/// A bot asks for each of its channels every two seconds, 6,000 pages a minute with 200 of them.
/// A person's five devices ask for 200 channels each when the server is back.
#[tokio::test]
async fn asking_often_is_no_reason_to_refuse_a_page() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, channel) = space(&app, &token, &[]).await;
    fill(&state, &channel, &alice, 1, 10, |_| 1_000).await;
    for i in 0..1_300 {
        // Nothing new: the newest message it has comes again.
        let (status, _) = raw(&app, "GET", &format!("/api/channels/{channel}/messages?after=1000&limit=1"), Some(&token), &[], vec![]).await;
        assert_eq!(status, StatusCode::OK, "request {i}");
    }
}

#[tokio::test]
async fn how_much_history_an_account_reads_in_a_minute_is_limited() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, bob) = signup(&app, "bobby").await;
    let (_, channel) = space(&app, &token, &[&bob]).await;
    fill(&state, &channel, &alice, 10, 100 * 1024, |i| 1_000 + i as i64).await;
    let path = format!("/api/channels/{channel}/messages?limit=100");
    let get = |token: &str, query: &str| {
        let (app, path, token) = (app.clone(), format!("{path}{query}"), token.to_string());
        async move { raw(&app, "GET", &path, Some(&token), &[], vec![]).await.0 }
    };
    // Room for two of these pages (1.4 MB) and a little: before it is known how large a page will
    // be, there must be room for the largest.
    let read = format!("msg_page_bytes:{alice}");
    state.limiter.add(&read, crate::messages::PAGE_BYTES_PER_MINUTE as usize - 9_000_000, crate::limiter::MINUTE);
    // The newest message it already has does not use that up, however often it comes again.
    for _ in 0..30 {
        assert_eq!(get(&token, "&after=1009").await, StatusCode::OK);
    }
    assert_eq!(get(&token, "").await, StatusCode::OK);
    assert_eq!(get(&token, "").await, StatusCode::OK);
    assert_eq!(get(&token, "").await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(get(&bob, "").await, StatusCode::OK, "nobody else is affected");
    // Asked for all at once, no more of them get through.
    state.limiter.forget(&read);
    state.limiter.add(&read, crate::messages::PAGE_BYTES_PER_MINUTE as usize - 9_000_000, crate::limiter::MINUTE);
    let at_once = futures_util::future::join_all((0..12).map(|_| get(&token, ""))).await;
    let served = at_once.iter().filter(|s| **s == StatusCode::OK).count();
    assert!((1..=2).contains(&served), "{served} of 12 were served: {at_once:?}");
    // The next minute.
    state.limiter.forget(&read);
    assert_eq!(get(&token, "").await, StatusCode::OK);
    // Asking for one and the same message again and again is no way around the limit.
    let known = format!("msg_known_bytes:{alice}");
    state.limiter.forget(&known);
    state.limiter.add(&known, crate::messages::KNOWN_BYTES_PER_MINUTE as usize - 100_000, crate::limiter::MINUTE);
    assert_eq!(get(&token, "&after=1009").await, StatusCode::OK);
    assert_eq!(get(&token, "&after=1009").await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(get(&token, "").await, StatusCode::OK, "history is counted by itself");
}

// ---- a client that goes away while a transaction begins ----

/// Poll `work` `polls` times at most, then drop it: a request whose client went away.
async fn cut_off_after<T>(polls: usize, work: impl std::future::Future<Output = T>) -> Option<T> {
    let mut work = Box::pin(work);
    let mut left = polls;
    std::future::poll_fn(|cx| {
        if left == 0 {
            return std::task::Poll::Ready(None);
        }
        left -= 1;
        // (The poll that is the last one does not wait to be woken: gone while it waits.)
        let polled = work.as_mut().poll(cx).map(Some);
        if polled.is_pending() && left == 0 {
            return std::task::Poll::Ready(None);
        }
        polled
    })
    .await
}

/// The connection it was beginning on is used again by others: never inside that transaction,
/// where they would read old data (of sessions, of bans) and could store nothing.
#[tokio::test]
async fn a_client_gone_while_a_transaction_begins_leaves_none_open() {
    let state = crate::tests::test_state_concurrent().await;
    // One connection, so whoever comes next gets that one.
    let one: crate::state::Db = sqlx::any::AnyPoolOptions::new().max_connections(1).connect_with((*state.db.connect_options()).clone()).await.unwrap();
    let mut wrong = Vec::new();
    for snapshot in [true, false] {
        for polls in 1..=12 {
            if snapshot {
                drop(cut_off_after(polls, crate::state::begin_snapshot(&one)).await);
            } else {
                drop(cut_off_after(polls, crate::state::begin_write(&one)).await);
            }
            let name = format!("{snapshot}-{polls}");
            let read: Result<i64, _> = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM instance_secrets").fetch_one(&one).await;
            let stored = sqlx::query("INSERT INTO instance_secrets (name, value, created_at) VALUES ($1, $2, 0)").bind(&name).bind(vec![1u8]).execute(&one).await;
            // Seen by everybody else, so not inside a transaction that is still open.
            let seen: i64 = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM instance_secrets WHERE name = $1").bind(&name).fetch_one(&state.db).await.unwrap();
            if read.is_err() || stored.is_err() || seen != 1 {
                wrong.push(format!("snapshot: {snapshot}, dropped after {polls} polls: read {read:?}, stored {:?}, seen {seen}", stored.map(|_| ())));
            }
            let _ = sqlx::query("ROLLBACK").execute(&one).await;
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// ---- conversation names ----

#[tokio::test]
async fn conversation_names_are_small_and_a_large_stored_one_cannot_break_the_list() {
    let mut state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, alice) = signup(&app, "alice").await;
    let (bob_id, bob) = signup(&app, "bobby").await;
    let (carol_id, carol) = signup(&app, "carol").await;
    space(&app, &alice, &[&bob, &carol]).await;
    let create = |app: Router, token: String, name: Value| {
        let people = json!([bob_id, carol_id]);
        async move { send(&app, "POST", "/api/dms", Some(&token), Some(json!({ "participant_ids": people, "name_ciphertext": name }))).await }
    };
    let (status, body) = create(app.clone(), alice.clone(), json!(b64(&[1u8; 2049]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, small) = create(app.clone(), alice.clone(), json!(b64(&[1u8; 2048]))).await;
    assert_eq!(status, StatusCode::OK, "{small}");
    let (status, nameless) = create(app.clone(), alice.clone(), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{nameless}");
    // One stored before there was a limit: the conversation is listed, its name is not.
    sqlx::query("UPDATE dm_conversations SET name_ciphertext = $1 WHERE id = $2")
        .bind(vec![1u8; 500_000])
        .bind(nameless["conversation_id"].as_str().unwrap())
        .execute(&state.db)
        .await
        .unwrap();
    let (status, bytes) = raw(&app, "GET", "/api/dms", Some(&bob), &[], vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(bytes.len() < 10_000, "{} bytes", bytes.len());
    let list: Value = serde_json::from_slice(&bytes).unwrap();
    let of = |id: &Value| list["conversations"].as_array().unwrap().iter().find(|c| c["conversation_id"] == *id).unwrap()["name_ciphertext"].clone();
    assert_eq!(of(&nameless["conversation_id"]), Value::Null);
    assert_eq!(of(&small["conversation_id"]), json!(b64(&[1u8; 2048])));
    // Names count towards what an account may store.
    state.message_quota_bytes = 100;
    state.usage.forget_all();
    let app = crate::api::router(state.clone());
    let (status, _) = create(app, alice, json!(b64(&[1u8; 2048]))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

// ---- invites of a member who was removed or demoted ----

/// A member who may manage invites (and nothing else): (user id, token, role id).
async fn inviter(app: &Router, host: &str, server: &str, username: &str) -> (String, String, String) {
    let (id, token) = member(app, host, server, username).await;
    let (status, role) = send(app, "POST", &format!("/api/servers/{server}/roles"), Some(host), Some(json!({ "name_ciphertext": b64(b"r"), "permissions": crate::perms::MANAGE_INVITES }))).await;
    assert_eq!(status, StatusCode::OK, "{role}");
    let role = role["role_id"].as_str().unwrap().to_string();
    let (status, body) = send(app, "PUT", &format!("/api/servers/{server}/members/{id}/roles/{role}"), Some(host), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (id, token, role)
}

#[tokio::test]
async fn a_kick_or_ban_ends_the_invites_that_admit_by_themselves() {
    for ban in [false, true] {
        let state = test_state().await;
        let (app, _, host, server, _) = hosted(&state).await;
        let (id, token, _) = inviter(&app, &host, &server, "modder").await;
        let own = invite(&app, &token, &server, json!({ "kind": "username", "reserved_username": "modder" })).await;
        let link = invite(&app, &token, &server, json!({ "kind": "token" })).await;
        let code = invite(&app, &token, &server, json!({ "kind": "code" })).await;
        let hosts = invite(&app, &host, &server, json!({ "kind": "token" })).await;
        let (status, body) = if ban {
            send(&app, "POST", &format!("/api/servers/{server}/bans/{id}"), Some(&host), None).await
        } else {
            send(&app, "DELETE", &format!("/api/servers/{server}/members/{id}"), Some(&host), None).await
        };
        assert_eq!(status, StatusCode::OK, "{body}");
        // Not back in on an invite they made for themselves…
        let (status, body) = send(&app, "POST", &format!("/api/invites/{own}/accept"), Some(&token), None).await;
        assert!(status.is_client_error(), "ban={ban}: {status} {body}");
        // …nor as somebody new on a link they kept.
        assert_eq!(join_as(&app, "sockpuppet", &link).await.0, StatusCode::FORBIDDEN, "ban={ban}");
        // A code still asks a person first, and other people's invites are not touched.
        waiting(&app, &code, "friend").await;
        let (status, guest) = join_as(&app, "guest", &hosts).await;
        assert_eq!(status, StatusCode::OK, "{guest}");
        let (status, body) = send(&app, "POST", &format!("/api/invites/{hosts}/accept"), guest["token"].as_str(), None).await;
        assert_eq!((status, body["pending"].is_null()), (StatusCode::OK, true), "{body}");
    }
}

#[tokio::test]
async fn an_invite_whose_maker_may_no_longer_invite_needs_approval() {
    let state = test_state().await;
    let (app, _, host, server, _) = hosted(&state).await;
    let (id, token, role) = inviter(&app, &host, &server, "modder").await;
    let before = invite(&app, &token, &server, json!({ "kind": "token" })).await;
    let demoted = invite(&app, &token, &server, json!({ "kind": "token" })).await;
    // While they may invite, their link admits at once, as today.
    let (_, first) = join_as(&app, "first", &before).await;
    let (status, body) = send(&app, "POST", &format!("/api/invites/{before}/accept"), first["token"].as_str(), None).await;
    assert_eq!((status, body["pending"].is_null()), (StatusCode::OK, true), "{body}");
    let (status, _) = send(&app, "DELETE", &format!("/api/servers/{server}/members/{id}/roles/{role}"), Some(&host), None).await;
    assert_eq!(status, StatusCode::OK);
    // Asked before signing up, the link says that somebody will have to decide.
    let (status, body) = send(&app, "GET", &format!("/api/invites/{demoted}/check"), None, None).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({ "valid": true, "requires_approval": true })));
    let (new_id, new_token) = waiting(&app, &demoted, "second").await;
    // A person decides, and then they are in.
    let (status, body) = send(&app, "POST", &format!("/api/servers/{server}/join-requests/{new_id}/approve"), Some(&host), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = send(&app, "GET", "/api/servers", Some(&new_token), None).await;
    assert_eq!(body["servers"].as_array().map(Vec::len), Some(1), "{body}");
}

#[tokio::test]
async fn leaving_by_yourself_revokes_nothing() {
    let state = test_state().await;
    let (app, _, host, server, _) = hosted(&state).await;
    let (id, token, _) = inviter(&app, &host, &server, "modder").await;
    let link = invite(&app, &token, &server, json!({ "kind": "token" })).await;
    let (status, _) = send(&app, "DELETE", &format!("/api/servers/{server}/members/{id}"), Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    // The friend who has the link gets in, once a person says so.
    waiting(&app, &link, "friend").await;
}

// ---- a socket whose client stops reading ----

#[tokio::test]
async fn a_client_that_does_not_read_is_dropped() {
    use futures_util::SinkExt;
    let mut state = test_state().await;
    state.ws_ping = std::time::Duration::from_secs(1);
    state.ws_ack = std::time::Duration::from_secs(1);
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let addr = serve(&state).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(crate::ws::authed(&format!("ws://{addr}/api/ws"), &token)).await.unwrap();
    // It sends topics that are refused, and reads none of the answers.
    let frame = json!({ "type": "subscribe", "topic": "x".repeat(60_000) }).to_string();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        for _ in 0..500 {
            if ws.send(tokio_tungstenite::tungstenite::Message::Text(frame.clone())).await.is_err() {
                break;
            }
        }
    })
    .await;
    let gone = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while state.ws_conns.lock().await.contains_key(&alice) {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(gone.is_ok(), "the socket's task is still stuck writing to a client that does not read");
    drop(ws);
}

#[tokio::test]
async fn a_refused_topic_is_not_sent_back_when_it_is_no_real_one() {
    use futures_util::{SinkExt, StreamExt};
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, token) = signup(&app, "alice").await;
    let addr = serve(&state).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(crate::ws::authed(&format!("ws://{addr}/api/ws"), &token)).await.unwrap();
    for (topic, echoed) in [("server:nope".to_string(), true), ("x".repeat(60_000), false)] {
        ws.send(tokio_tungstenite::tungstenite::Message::Text(json!({ "type": "subscribe", "topic": topic }).to_string())).await.unwrap();
        loop {
            let text = ws.next().await.unwrap().unwrap();
            let Ok(v) = serde_json::from_str::<Value>(text.to_text().unwrap_or("")) else { continue };
            assert_eq!(v["message"], "subscription refused", "{echoed}");
            assert_eq!(v["topic"] == topic.as_str(), echoed);
            break;
        }
    }
}

#[tokio::test]
async fn sockets_opened_at_once_do_not_pass_the_limit() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let addr = serve(&state).await;
    // The upgrades all pass the first look while the count is held up.
    let held = state.ws_conns.clone().lock_owned().await;
    let mut opening = Vec::new();
    for _ in 0..40 {
        let req = crate::ws::authed(&format!("ws://{addr}/api/ws"), &token);
        opening.push(tokio::spawn(tokio_tungstenite::connect_async(req)));
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    drop(held);
    let mut open = Vec::new();
    for o in opening {
        if let Ok((ws, _)) = o.await.unwrap() {
            open.push(ws);
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let n = state.ws_conns.lock().await.get(&alice).copied().unwrap_or(0);
    assert!(n <= crate::ws::MAX_SOCKETS_PER_USER, "{n} sockets");
}

// ---- files behind messages of a removed author ----

#[tokio::test]
async fn a_removed_author_cannot_delete_the_files_of_their_messages() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, host) = signup(&app, "alice").await;
    let (bob_id, bob) = signup(&app, "bobby").await;
    let (server, channel) = space(&app, &host, &[&bob]).await;
    let (_, _other) = space(&app, &host, &[&bob]).await;
    let (evidence, own, loose) = (upload(&app, &bob, b"evidence", None).await, upload(&app, &bob, b"mine", None).await, upload(&app, &bob, b"loose", None).await);
    crate::basics_tests::post(&app, &bob, &channel, json!({ "blob_ids": [evidence] })).await;
    crate::basics_tests::post(&app, &bob, &channel, json!({ "blob_ids": [own] })).await;
    // While a member, their files are theirs to delete.
    assert_eq!(send(&app, "DELETE", &format!("/api/blobs/{own}"), Some(&bob), None).await.0, StatusCode::OK);
    let (status, body) = send(&app, "POST", &format!("/api/servers/{server}/bans/{bob_id}"), Some(&host), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(send(&app, "DELETE", &format!("/api/blobs/{evidence}"), Some(&bob), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(raw(&app, "GET", &format!("/api/blobs/{evidence}"), Some(&host), &[], vec![]).await, (StatusCode::OK, b"evidence".to_vec()));
    // One attached to nothing stays theirs.
    assert_eq!(send(&app, "DELETE", &format!("/api/blobs/{loose}"), Some(&bob), None).await.0, StatusCode::OK);
}

// ---- a server that goes with its owner's account ----

#[tokio::test]
async fn members_hear_that_the_server_went_with_its_owner() {
    let state = test_state().await;
    let (app, _, host, first, _) = hosted(&state).await;
    let (dave_id, dave) = member(&app, &host, &first, "dave").await;
    let (_, mate) = member(&app, &host, &first, "mate").await;
    let mate_id = send(&app, "GET", "/api/auth/me", Some(&mate), None).await.1["user_id"].as_str().unwrap().to_string();
    sqlx::query("INSERT INTO server_creators (user_id, granted_at) VALUES ($1, 0)").bind(&dave_id).execute(&state.db).await.unwrap();
    let (server, _) = space(&app, &dave, &[&mate]).await;
    let mut rx = state.rt.subscribe();
    let (status, body) = send(&app, "DELETE", &format!("/api/auth/users/{dave_id}"), Some(&host), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let told: Vec<String> = drain(&mut rx)
        .await
        .into_iter()
        .filter(|(topic, f)| *topic == format!("user:{mate_id}") && f["payload"]["server_id"] == server.as_str())
        .map(|(_, f)| f["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(told, ["server_deleted", "revoke"], "on their own topic: the server's is dead by now");
}

// ---- a one-time prekey is served once (PostgreSQL) ----

#[tokio::test]
async fn two_callers_never_get_the_same_one_time_prekey() {
    let state = crate::tests::test_state_concurrent().await;
    if crate::state::is_sqlite(&state.db) {
        // One writer at a time: the race does not exist there. (Straight to stderr: the harness
        // hides what a passing test prints, and this one has checked nothing.)
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "SKIPPED on SQLite: two_callers_never_get_the_same_one_time_prekey (needs SKWOD_TEST_POSTGRES)");
        return;
    }
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, bob) = signup(&app, "bobby").await;
    space(&app, &token, &[&bob]).await;
    let (_, dev) = first_device(&app, &token).await;
    for i in 1..=2i64 {
        sqlx::query("INSERT INTO one_time_prekeys (id, user_id, device_id, kind, key_id, public_key, created_at) VALUES ($1, $2, $3, 'ec', $4, $5, $6)")
            .bind(format!("k{i}")).bind(&alice).bind(&dev).bind(i).bind(vec![5u8; 33]).bind(i)
            .execute(&state.db).await.unwrap();
    }
    // Another request has claimed the oldest key and has not committed yet…
    let mut other = state.db.begin().await.unwrap();
    sqlx::query("UPDATE one_time_prekeys SET used = 1 WHERE id = 'k1'").execute(&mut *other).await.unwrap();
    let asking = tokio::spawn(async move { send(&app, "POST", "/api/e2ee/prekey-bundle", Some(&bob), Some(json!({ "protocol_version": 2, "user_id": alice, "device_id": dev }))).await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!asking.is_finished(), "waits for the row");
    other.commit().await.unwrap();
    let (status, bundle) = asking.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{bundle}");
    let got: Vec<i64> = sqlx::query_scalar("SELECT key_id FROM one_time_prekeys WHERE used = 1 ORDER BY key_id").fetch_all(&state.db).await.unwrap();
    assert_eq!(bundle["one_time_prekey"]["id"], 2, "never the one that was already handed out: {bundle}");
    assert_eq!(got, [1, 2]);
}

// ---- backups under recovery keys that are over ----

const DAY: i64 = 24 * 60 * 60 * 1000;

/// A recovery key of `user` that left force at `retired_at`, with `blobs` backups of `size` bytes.
async fn old_key(state: &AppState, user: &str, id: &str, retired_at: Option<i64>, reason: Option<&str>, blobs: usize, size: usize) {
    sqlx::query("INSERT INTO backup_keys (id, user_id, verifier, set_at, replaced_at, retired_at, retire_reason) VALUES ($1, $2, $3, 1, $4, $5, $6)")
        .bind(id).bind(user).bind(id.as_bytes().to_vec()).bind(retired_at).bind(retired_at).bind(reason)
        .execute(&state.db).await.unwrap();
    for i in 0..blobs {
        sqlx::query("INSERT INTO backup_blobs (id, key_id, user_id, encrypted_blob, salt, version, kdf_params, created_at) VALUES ($1, $2, $3, $4, $5, 3, '{}', $6)")
            .bind(format!("{id}-{i}")).bind(id).bind(user).bind(vec![1u8; size]).bind(vec![0u8; 16]).bind(i as i64)
            .execute(&state.db).await.unwrap();
    }
}

async fn blobs_of(state: &AppState, key: &str) -> i64 {
    sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM backup_blobs WHERE key_id = $1").bind(key).fetch_one(&state.db).await.unwrap()
}

#[tokio::test]
async fn a_full_history_of_expired_keys_does_not_refuse_a_new_backup() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (store, _) = first_device(&app, &token).await;
    let now = crate::state::now_ms();
    for k in ["a", "b", "c"] {
        old_key(&state, &alice, k, Some(now - 8 * DAY), Some("replaced"), 8, 1024 * 1024).await;
    }
    // (Refused before: "this account's backup history is full".)
    crate::accounts_tests::put_backup_with_verifier(&app, &token, &store, &alice, &[0x11; 32]).await;
    assert_eq!(blobs_of(&state, "a").await + blobs_of(&state, "b").await + blobs_of(&state, "c").await, 0);
}

#[tokio::test]
async fn the_sweep_removes_backups_nobody_can_restore() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, _) = signup(&app, "alice").await;
    let now = crate::state::now_ms();
    old_key(&state, &alice, "in-force", None, None, 1, 10).await;
    old_key(&state, &alice, "overlap", Some(now + DAY), Some("replaced"), 1, 10).await;
    old_key(&state, &alice, "held", Some(now - 6 * DAY), Some("replaced"), 1, 10).await;
    old_key(&state, &alice, "over", Some(now - 8 * DAY), Some("replaced"), 2, 10).await;
    old_key(&state, &alice, "compromised", Some(now - 1000), Some("compromised"), 2, 10).await;
    crate::retention::sweep(&state).await;
    for (key, left) in [("in-force", 1), ("overlap", 1), ("held", 1), ("over", 0), ("compromised", 0)] {
        assert_eq!(blobs_of(&state, key).await, left, "{key}");
    }
}

/// Whoever closes an idle connection first must be the proxy: a request it sends into one that we
/// are just closing fails. nginx keeps them for 60 s, Caddy (`transport http { keepalive }`) 2 min.
#[test]
fn idle_connections_outlive_those_of_the_usual_proxies() {
    assert!(crate::API_HEADER_TIMEOUT.as_secs() >= 120 + 30, "{:?}", crate::API_HEADER_TIMEOUT);
}

// ---- the API's own listener ----

#[tokio::test]
async fn the_api_listener_cuts_off_unfinished_requests_and_bounds_connections() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let state = test_state().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = crate::api::router(state.clone());
    let (_, token) = signup(&app, "alice").await;
    tokio::spawn(crate::serve_api(listener, app, Duration::from_secs(1), 2));
    // A request whose head never ends is dropped.
    let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /health HTTP/1.1\r\nhost: x\r\n").await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), slow.read_to_end(&mut rest)).await.expect("closed after the header timeout").ok();
    // A WebSocket stays open past it (and the peer address is still known to the app).
    let (_ws, _) = tokio_tungstenite::connect_async(crate::ws::authed(&format!("ws://{addr}/api/ws"), &token)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(state.ws_conns.lock().await.values().sum::<u32>(), 1);
    // Two requests are under way and two is the limit: the next one waits for a place, and gets it.
    let mut two = Vec::new();
    for _ in 0..2 {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        two.push(c);
    }
    let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
    third.write_all(b"GET /health HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await.unwrap();
    let mut answer = Vec::new();
    assert!(tokio::time::timeout(Duration::from_millis(500), third.read_to_end(&mut answer)).await.is_err(), "no third connection is served");
    tokio::time::timeout(Duration::from_secs(5), third.read_to_end(&mut answer)).await.expect("served once there is room").unwrap();
    assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
}

#[tokio::test]
async fn messages_of_the_same_millisecond_are_not_skipped_going_back() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice, token) = signup(&app, "alice").await;
    let (_, channel) = space(&app, &token, &[]).await;
    // 150 messages; the 100th and 101st newest (and one more) share a millisecond.
    fill(&state, &channel, &alice, 150, 10, |i| if (49..=51).contains(&i) { 5_050 } else { 5_000 + i as i64 + if i > 51 { 100 } else { 0 } }).await;
    let (mut before, mut seen) = (i64::MAX, std::collections::BTreeSet::new());
    loop {
        let (_, got) = page(&app, &token, &channel, &format!("&before={before}")).await;
        let rows = got["messages"].as_array().unwrap();
        seen.extend(ids(&got));
        // The core's rule: a page under 100 rows is the last one.
        if rows.len() < 100 {
            break;
        }
        before = rows.iter().map(|m| m["created_at"].as_i64().unwrap()).min().unwrap();
    }
    assert_eq!(seen.len(), 150, "no message is skipped at the edge of a page");
}

// ---- the standing invite outlives whoever opened it first ----

#[tokio::test]
async fn the_standing_invite_survives_its_makers_account() {
    let state = test_state().await;
    let (app, _, host, server, _) = hosted(&state).await;
    let (id, token, _) = inviter(&app, &host, &server, "modder").await;
    let path = format!("/api/servers/{server}/standing-invite");
    let (status, made) = send(&app, "GET", &path, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let code = made["code"].as_str().unwrap().to_string();
    waiting(&app, &code, "early").await;
    let (status, body) = send(&app, "DELETE", &format!("/api/auth/users/{id}"), Some(&host), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, now) = send(&app, "GET", &path, Some(&host), None).await;
    assert_eq!((now["code"].as_str(), now["waiting"].as_i64()), (Some(code.as_str()), Some(1)), "the link people were given still works, and still counts who is waiting");
    waiting(&app, &code, "later").await;
}

// ---- what became of my own join request ----

#[tokio::test]
async fn a_waiting_account_can_read_the_answer_to_its_own_request() {
    let state = test_state().await;
    let (app, _, host, server, _) = hosted(&state).await;
    let code = invite(&app, &host, &server, json!({ "kind": "code" })).await;
    let (id, token) = waiting(&app, &code, "newcomer").await;
    let (_, other) = waiting(&app, &code, "another").await;
    let path = format!("/api/servers/{server}/join-request");
    assert_eq!(send(&app, "GET", &path, Some(&token), None).await, (StatusCode::OK, json!({ "server_id": server, "status": "pending" })));
    // Declined while the app was closed: it can still find out.
    let (status, _) = send(&app, "POST", &format!("/api/servers/{server}/join-requests/{id}/deny"), Some(&host), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(send(&app, "GET", &path, Some(&token), None).await.1["status"], "denied");
    // Each sees their own only, and nothing about a server they never asked to join.
    assert_eq!(send(&app, "GET", &path, Some(&other), None).await.1["status"], "pending");
    assert_eq!(send(&app, "GET", "/api/servers/unknown/join-request", Some(&token), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, "GET", &path, None, None).await.0, StatusCode::UNAUTHORIZED);
    // The list of everyone's requests stays closed to them.
    assert_eq!(send(&app, "GET", &format!("/api/servers/{server}/join-requests"), Some(&token), None).await.0, StatusCode::FORBIDDEN);
}

// ---- a second ring in the same room ----

#[tokio::test]
async fn whoever_a_new_ring_leaves_out_is_told_theirs_is_over() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let mut people = Vec::new();
    for name in ["alice", "bobby", "carol", "david"] {
        people.push(signup(&app, name).await);
    }
    let (server, _) = space(&app, &people[0].1, &[&people[1].1, &people[2].1, &people[3].1]).await;
    let (_, c) = send(&app, "POST", &format!("/api/servers/{server}/channels"), Some(&people[0].1), Some(json!({ "name_ciphertext": b64(b"v"), "type": "voice" }))).await;
    let channel = c["channel_id"].as_str().unwrap().to_string();
    let path = format!("/api/channels/{channel}/ring");
    let (status, first) = send(&app, "POST", &path, Some(&people[0].1), Some(json!({}))).await;
    assert_eq!((status, first["rang"].as_i64()), (StatusCode::OK, Some(3)), "{first}");
    // Somebody else rings one person in the same room while it is still ringing.
    let mut rx = state.rt.subscribe();
    let (status, _) = send(&app, "POST", &path, Some(&people[3].1), Some(json!({ "user_ids": [people[1].0] }))).await;
    assert_eq!(status, StatusCode::OK);
    let mut cancelled: Vec<String> = Vec::new();
    for (topic, f) in drain(&mut rx).await {
        if f["event"] == "ring_cancel" {
            assert_eq!((f["payload"]["reason"].as_str(), &f["payload"]["ring_id"], &f["payload"]["channel_id"]), (Some("replaced"), &first["ring_id"], &c["channel_id"]));
            cancelled.push(topic);
        }
    }
    cancelled.sort();
    let mut expected = vec![format!("user:{}", people[2].0), format!("user:{}", people[3].0)];
    expected.sort();
    assert_eq!(cancelled, expected, "bobby is rung again; the others stop ringing");
}

// ---- `skwod init` again on an instance that has an owner ----

#[tokio::test]
async fn init_on_an_owned_instance_leaves_its_setup_code_alone() {
    let dir = tempfile::tempdir().unwrap();
    let init = || {
        crate::init::run_init(crate::init::InitOptions {
            data: dir.path().to_path_buf(),
            domain: "chat.example".into(),
            no_livekit: true,
            yes: true,
            livekit_key: None,
            livekit_secret: None,
            database_url: None,
        })
    };
    init().await.unwrap();
    let db = crate::open_db(dir.path(), None).await.unwrap();
    let code = || async { sqlx::query_scalar::<_, Vec<u8>>("SELECT value FROM instance_secrets WHERE name = 'admin_setup_code'").fetch_one(&db).await.unwrap() };
    let first = code().await;
    // Nobody signed up yet: the code may be lost, so a new one is made.
    init().await.unwrap();
    let second = code().await;
    assert_ne!(first, second);
    sqlx::query("INSERT INTO instance_secrets (name, value, created_at) VALUES ('owner_user_id', $1, 1)").bind(b"someone".to_vec()).execute(&db).await.unwrap();
    init().await.unwrap();
    assert_eq!(code().await, second, "no new code is made, or printed: it would be refused");
}
