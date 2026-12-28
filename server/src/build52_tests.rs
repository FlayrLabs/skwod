//! Build 52: session rotation, revocation and transaction hardening.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;

use crate::state::{now_ms, AppState};
use crate::tests::{send, signup, test_state, test_state_concurrent};

/// Host log: "(code 517) database is locked" during a sign-up under load. SQLite in WAL mode
/// answers SQLITE_BUSY_SNAPSHOT — and does NOT wait for it — when a transaction that has READ
/// tries to write after another connection committed: its snapshot is stale and cannot be
/// upgraded. Every write transaction therefore takes the write lock when it begins
/// (`state::begin_write`: `BEGIN IMMEDIATE` on SQLite), so the other writer waits instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_that_reads_first_and_then_writes_is_not_refused_under_load() {
    let state = test_state_concurrent().await;
    let app = crate::api::router(state.clone());
    let (user, _) = signup(&app, "reader").await;
    let started = std::time::Instant::now();
    let mut tx = crate::state::begin_write(&state.db).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1").bind(&user).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(n, 1);
    // Another connection writes meanwhile (a sign-up, here a session row).
    let other = {
        let db = state.db.clone();
        let user = user.clone();
        tokio::spawn(async move {
            sqlx::query("UPDATE sessions SET last_used_at = $1 WHERE user_id = $2").bind(now_ms()).bind(&user).execute(&db).await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let wrote = sqlx::query("UPDATE users SET updated_at = $1 WHERE id = $2").bind(now_ms()).bind(&user).execute(&mut *tx).await;
    assert!(wrote.is_ok(), "the write after a read: {wrote:?}");
    tx.commit().await.unwrap();
    // (The other writer waits 5 s. On a machine that stood still for that long it gives up.)
    let other = other.await.unwrap();
    assert!(other.is_ok() || started.elapsed() > std::time::Duration::from_secs(4), "{other:?}");
}

/// The same through the API: many sign-ups, each registering its device (which counts the
/// account's devices before it writes), at once. Nothing is refused with a 5xx.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_sign_ups_with_device_registration_all_succeed() {
    let state = test_state_concurrent().await;
    let app = crate::api::router(state.clone());
    let mut users = Vec::new();
    for i in 0..12 {
        users.push(signup(&app, &format!("load{i}")).await);
    }
    let gate = std::sync::Arc::new(tokio::sync::Barrier::new(users.len() * 2));
    let mut tasks = Vec::new();
    for (i, (_, token)) in users.into_iter().enumerate() {
        let t2 = token.clone();
        let (app1, gate1) = (app.clone(), gate.clone());
        tasks.push(tokio::spawn(async move {
            let (app, gate) = (app1, gate1);
            gate.wait().await;
            let _ = i;
            let (body, _) = crate::accounts_tests::keys(&mut skwod_crypto::SignalStore::generate());
            send(&app, "POST", "/api/e2ee/devices/register", Some(&token), Some(body)).await.0
        }));
        let (app, gate) = (app.clone(), gate.clone());
        // …while other requests of the same accounts write too.
        tasks.push(tokio::spawn(async move {
            gate.wait().await;
            send(&app, "POST", "/api/auth/rotate", Some(&t2), None).await.0
        }));
    }
    for t in tasks {
        let status = t.await.unwrap();
        assert!(!status.is_server_error(), "{status}");
    }
}

// ---- sessions while the database cannot be written ----

/// (expires_at, last_used_at, used, superseded) of the session with `token`.
async fn session_row(state: &AppState, token: &str) -> (i64, i64, i64, i64) {
    sqlx::query_as("SELECT expires_at, last_used_at, used, CAST(superseded AS BIGINT) FROM sessions WHERE token_hash = $1")
        .bind(crate::auth::token_hash(token)).fetch_one(&state.db).await.unwrap()
}

/// A session is written once a minute. When that write fails, a valid session is let in as read,
/// and nothing else is: each session that is refused without a lock is refused under one with the
/// same answer, and nothing about any of them changes.
#[tokio::test]
async fn only_a_valid_session_is_let_in_while_another_connection_holds_the_write_lock() {
    let state = test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let app = crate::api::router(state.clone());
    let mut tokens = Vec::new();
    for name in ["live", "fresh", "expired", "expiring", "rotated", "graceover", "revoked", "removed", "restored"] {
        tokens.push(signup(&app, name).await.1);
    }
    let [live, fresh, expired, expiring, rotated, grace_over, revoked, removed, restored] = <[String; 9]>::try_from(tokens).unwrap();
    for t in [&removed, &restored] {
        crate::accounts_tests::first_device(&app, t).await;
    }
    for t in [&rotated, &grace_over] {
        assert_eq!(rotate(&app, t, None).await.0, StatusCode::OK);
    }
    let set = |what: &'static str, token: &str| {
        let sql = format!("UPDATE sessions SET {what} WHERE token_hash = $1");
        let (db, hash) = (state.db.clone(), crate::auth::token_hash(token));
        async move { assert_eq!(sqlx::query(&sql).bind(hash).execute(&db).await.unwrap().rows_affected(), 1) }
    };
    // Each is due to be written: last used over a minute ago.
    for t in [&live, &expired, &expiring, &rotated, &grace_over, &removed, &restored] {
        set("last_used_at = last_used_at - 61000, used = 1", t).await;
    }
    // Ten days on: a use now would move the expiry.
    set("expires_at = expires_at - 864000000", &live).await;
    set("expires_at = 1000", &expired).await;
    set("expires_at = 1000", &grace_over).await;
    let of_device = "WHERE device_id = (SELECT device_id FROM sessions WHERE token_hash = $1)";
    sqlx::query(&format!("DELETE FROM user_devices {of_device}")).bind(crate::auth::token_hash(&removed)).execute(&state.db).await.unwrap();
    sqlx::query(&format!("UPDATE user_devices SET generation = generation + 1 {of_device}")).bind(crate::auth::token_hash(&restored)).execute(&state.db).await.unwrap();
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1").bind(crate::auth::token_hash(&revoked)).execute(&state.db).await.unwrap();

    // (Not `/api/auth/me`, which a stopped install may still read.)
    let ask = |token: String| {
        let app = app.clone();
        async move { send(&app, "GET", "/api/servers", Some(&token), None).await }
    };
    let refused = [&expired, &grace_over, &revoked, &"0".repeat(64), &removed, &restored].map(|t| t.clone());
    let free = futures_util::future::join_all(refused.iter().map(|t| ask(t.clone()))).await;
    assert_eq!(free.iter().map(|(s, _)| s.as_u16()).collect::<Vec<_>>()[..4], [401; 4]);
    assert!(free[4..].iter().all(|(s, _)| s.is_client_error()), "{free:?}");
    // (Asking wrote the use of the two that were stopped by their device, not by their session.)
    for t in [&removed, &restored] {
        set("last_used_at = last_used_at - 61000", t).await;
    }
    let before = [session_row(&state, &live).await, session_row(&state, &fresh).await, session_row(&state, &rotated).await];
    // Still valid when the wait for the lock begins, over when it ends.
    sqlx::query("UPDATE sessions SET expires_at = $1 WHERE token_hash = $2").bind(now_ms() + 2500).bind(crate::auth::token_hash(&expiring)).execute(&state.db).await.unwrap();

    let lock = crate::state::begin_write(&state.db).await.unwrap();
    let ((live_answer, fresh_answer), expiring_answer, rotated_answer) =
        tokio::join!(async { tokio::join!(ask(live.clone()), ask(fresh.clone())) }, ask(expiring.clone()), ask(rotated.clone()));
    let locked = futures_util::future::join_all(refused.iter().map(|t| ask(t.clone()))).await;
    assert_eq!(live_answer.0, StatusCode::OK, "{live_answer:?}");
    assert_eq!(fresh_answer.0, StatusCode::OK, "never used before: {fresh_answer:?}");
    assert_eq!(locked, free, "refused as without a lock");
    assert_eq!(expiring_answer.0, StatusCode::UNAUTHORIZED, "it ended while the request waited");
    assert_eq!(rotated_answer.0, StatusCode::OK, "in its grace, for which nothing is ever written");
    let after = [session_row(&state, &live).await, session_row(&state, &fresh).await, session_row(&state, &rotated).await];
    assert_eq!(before, after, "no expiry moved, nothing marked as used");
    lock.rollback().await.unwrap();

    // The next request (after the pause that follows a failed write) does what could not be
    // written: the expiry slides, the use is noted.
    state.touch_failed_at.store(0, std::sync::atomic::Ordering::Relaxed);
    for (t, was) in [(&live, before[0]), (&fresh, before[1])] {
        assert_eq!(ask(t.clone()).await.0, StatusCode::OK);
        let now = session_row(&state, t).await;
        assert!(now.1 > was.1 && now.2 == 1, "{was:?} {now:?}");
        assert!(now.0 >= was.0 && now.0 <= now_ms() + state.session_ttl_ms, "{was:?} {now:?}");
    }
    assert!(session_row(&state, &live).await.0 > before[0].0);
    assert_eq!(ask(rotated).await.0, StatusCode::OK, "in its grace");
}

/// A session that is due to be written: last used over a minute ago.
async fn due(state: &AppState, token: &str) {
    sqlx::query("UPDATE sessions SET last_used_at = last_used_at - 61000, used = 1 WHERE token_hash = $1")
        .bind(crate::auth::token_hash(token)).execute(&state.db).await.unwrap();
}

/// Anybody can send tokens that are no session. They are refused by reading alone: they do not
/// queue for the write lock, nor keep the few connections from those who do have a session.
#[tokio::test]
async fn made_up_tokens_are_refused_at_once_under_a_lock_and_leave_room_for_a_real_one() {
    let state = test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let app = crate::api::router(state.clone());
    let (_, waiting) = signup(&app, "waiting").await;
    let (_, recent) = signup(&app, "recent").await;
    let (_, expired) = signup(&app, "expired").await;
    assert_eq!(me(&app, &recent).await, StatusCode::OK);
    due(&state, &waiting).await;
    sqlx::query("UPDATE sessions SET expires_at = 1000 WHERE token_hash = $1").bind(crate::auth::token_hash(&expired)).execute(&state.db).await.unwrap();

    let lock = crate::state::begin_write(&state.db).await.unwrap();
    let started = std::time::Instant::now();
    let made_up: Vec<String> = (0..60).map(|i| format!("{i:064x}")).chain([expired]).collect();
    let quick = async {
        let refused = futures_util::future::join_all(made_up.iter().map(|t| me(&app, t))).await;
        let served = me(&app, &recent).await;
        (refused, served, started.elapsed())
    };
    let (waited, (refused, served, took)) = tokio::join!(me(&app, &waiting), quick);
    assert!(refused.iter().all(|s| *s == StatusCode::UNAUTHORIZED), "{refused:?}");
    assert_eq!(served, StatusCode::OK);
    assert!(took < std::time::Duration::from_secs(4), "they waited for the lock: {took:?}");
    assert_eq!(waited, StatusCode::OK, "the one whose use is due to be written");
    lock.rollback().await.unwrap();
}

/// One request finds out that the database cannot be written; those after it do not each wait
/// to find out too. A few seconds later it is tried again.
#[tokio::test]
async fn after_a_failed_write_the_next_sessions_are_not_written_for_a_moment() {
    let state = test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let app = crate::api::router(state.clone());
    let (_, first) = signup(&app, "first").await;
    let (_, second) = signup(&app, "second").await;
    for t in [&first, &second] {
        due(&state, t).await;
    }
    let before = session_row(&state, &second).await;
    let lock = crate::state::begin_write(&state.db).await.unwrap();
    assert_eq!(me(&app, &first).await, StatusCode::OK);
    let started = std::time::Instant::now();
    assert_eq!(me(&app, &second).await, StatusCode::OK);
    assert!(started.elapsed() < std::time::Duration::from_secs(4), "it waited too: {:?}", started.elapsed());
    // A pause in writing lets nobody in.
    assert_eq!(me(&app, &"0".repeat(64)).await, StatusCode::UNAUTHORIZED);
    lock.rollback().await.unwrap();
    assert_eq!(session_row(&state, &second).await, before);
    state.touch_failed_at.fetch_sub(crate::auth::TOUCH_PAUSE_MS, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(me(&app, &second).await, StatusCode::OK);
    assert!(session_row(&state, &second).await.1 > before.1, "written again");
}

/// The pause is over and the lock is still held: one request finds that out, not every one that
/// comes just then.
#[tokio::test]
async fn after_the_pause_one_request_tries_the_write_again() {
    let state = test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let app = crate::api::router(state.clone());
    let mut tokens = Vec::new();
    for name in ["one", "two", "three"] {
        let (_, token) = signup(&app, name).await;
        due(&state, &token).await;
        tokens.push(token);
    }
    state.touch_failed_at.store(now_ms() - crate::auth::TOUCH_PAUSE_MS, std::sync::atomic::Ordering::Relaxed);
    let lock = crate::state::begin_write(&state.db).await.unwrap();
    let waits = futures_util::future::join_all(tokens.iter().map(|t| async {
        let started = std::time::Instant::now();
        assert_eq!(me(&app, t).await, StatusCode::OK);
        started.elapsed() > std::time::Duration::from_secs(4)
    }))
    .await;
    assert_eq!(waits.iter().filter(|w| **w).count(), 1, "{waits:?}");
    lock.rollback().await.unwrap();
}

/// The write decides, not the read before it: a session that is ended while a request waits to
/// write its use is refused, and one that is rotated then is in its grace.
#[tokio::test]
async fn a_sign_out_between_the_read_and_the_write_of_a_session_wins() {
    let state = test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let app = crate::api::router(state.clone());
    for (name, change, expected) in [
        ("leaver", "DELETE FROM sessions WHERE token_hash = $1", StatusCode::UNAUTHORIZED),
        ("ended", "UPDATE sessions SET expires_at = 1000 WHERE token_hash = $1", StatusCode::UNAUTHORIZED),
        ("rotator", "UPDATE sessions SET superseded = 1 WHERE token_hash = $1", StatusCode::OK),
    ] {
        for round in 0.. {
            let (_, token) = signup(&app, &format!("{name}{round}")).await;
            due(&state, &token).await;
            let started = std::time::Instant::now();
            let mut other = crate::state::begin_write(&state.db).await.unwrap();
            let request = tokio::spawn({
                let (app, token) = (app.clone(), token.clone());
                async move { me(&app, &token).await }
            });
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            assert!(!request.is_finished(), "it has read the session and waits to write");
            sqlx::query(change).bind(crate::auth::token_hash(&token)).execute(&mut *other).await.unwrap();
            other.commit().await.unwrap();
            // The request waits 5 s for the lock. On a machine that stood still for that long it was
            // answered before the change was made, which is right, and says nothing: once more.
            if started.elapsed() > std::time::Duration::from_secs(4) && round < 5 {
                let _ = request.await;
                state.touch_failed_at.store(0, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
            assert_eq!(request.await.unwrap(), expected, "{name}");
            break;
        }
    }
}

// ---- session rotation ----

/// `POST /api/auth/rotate` with `token` and, if given, a rotation key: (status, new token).
pub(crate) async fn rotate(app: &Router, token: &str, key: Option<&str>) -> (StatusCode, Option<String>) {
    use tower::ServiceExt;
    let mut req = Request::builder().method("POST").uri("/api/auth/rotate").header("authorization", format!("Bearer {token}"));
    if let Some(k) = key {
        req = req.header(crate::auth::ROTATION_KEY_HEADER, k);
    }
    let res = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    (status, v["token"].as_str().map(str::to_string))
}

async fn me(app: &Router, token: &str) -> StatusCode {
    send(app, "GET", "/api/auth/me", Some(token), None).await.0
}

async fn live_sessions(state: &AppState, user: &str) -> Vec<Vec<u8>> {
    sqlx::query_scalar("SELECT token_hash FROM sessions WHERE user_id = $1 AND superseded = 0").bind(user).fetch_all(&state.db).await.unwrap()
}

/// A duplicate of a rotation request that arrives LATE — after the client got the answer and
/// stored it, before it used it — is answered the same token: what the client holds keeps
/// working. (It used to issue another and delete the one the client held: signed out.)
#[tokio::test]
async fn a_late_duplicate_of_a_rotation_changes_nothing() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (user, old) = signup(&app, "dup").await;
    let key = "k".repeat(64);
    let (st, stored) = rotate(&app, &old, Some(&key)).await;
    assert_eq!(st, StatusCode::OK);
    let stored = stored.unwrap();
    // The duplicate.
    let (st, again) = rotate(&app, &old, Some(&key)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(again.as_deref(), Some(stored.as_str()), "the same answer");
    assert_eq!(me(&app, &stored).await, StatusCode::OK, "the stored token works");
    assert_eq!(live_sessions(&state, &user).await, vec![crate::auth::token_hash(&stored)]);
    // After the first use a duplicate is refused, and harms nothing.
    assert_eq!(rotate(&app, &old, Some(&key)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&app, &stored).await, StatusCode::OK);
    // Without the key, or with another, nothing — as before.
    let (_, other) = signup(&app, "dup2").await;
    let (_, s) = rotate(&app, &other, Some(&key)).await;
    assert_ne!(s.as_deref(), Some(stored.as_str()), "another token, another answer for the same key");
    assert_eq!(rotate(&app, &other, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(rotate(&app, &other, Some(&"x".repeat(64))).await.0, StatusCode::UNAUTHORIZED);
}

/// The app registered for push again under the OLD token during its grace (it never got the
/// answer, so it still used that one) — with another device token than the registration that
/// moved to the successor. Asked again, the rotation moves that registration too; a session has
/// one registration (UNIQUE), so the newer one stays. (It used to be refused with a 409.)
#[tokio::test]
async fn a_repeated_rotation_merges_a_registration_made_during_the_grace() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, old) = signup(&app, "regs").await;
    let reg = |apns: &str| serde_json::json!({ "provider": "gateway", "gateway": "https://push.example.org", "apns_token": apns.repeat(32), "voip_token": null, "topic": "io.skwod.app" });
    assert_eq!(send(&app, "POST", "/api/push/register", Some(&old), Some(reg("ab"))).await.0, StatusCode::OK);
    let key = "k".repeat(64);
    let (st, s) = rotate(&app, &old, Some(&key)).await;
    assert_eq!(st, StatusCode::OK);
    let s = s.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert_eq!(send(&app, "POST", "/api/push/register", Some(&old), Some(reg("cd"))).await.0, StatusCode::OK);
    let (st, again) = rotate(&app, &old, Some(&key)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(again.as_deref(), Some(s.as_str()));
    let regs: Vec<(Vec<u8>, String)> = sqlx::query_as("SELECT session_hash, apns_token FROM push_registrations").fetch_all(&state.db).await.unwrap();
    assert_eq!(regs, vec![(crate::auth::token_hash(&s), "cd".repeat(32))], "one registration, the newer, on the successor");
}

/// `POST /api/auth/logout` with `token` and, if given, the rotation key.
async fn logout(app: &Router, token: &str, key: Option<&str>) -> StatusCode {
    use tower::ServiceExt;
    let mut req = Request::builder().method("POST").uri("/api/auth/logout").header("authorization", format!("Bearer {token}"));
    if let Some(k) = key {
        req = req.header(crate::auth::ROTATION_KEY_HEADER, k);
    }
    app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap().status()
}

/// Sign-out while a rotation's answer is outstanding: the app signs out with the token it has —
/// the old one — and its rotation key, and the token issued in its place, which nobody holds,
/// ends with it (it used to stay valid for 30 days, and the push registration that had moved
/// onto it kept waking the device). Signing out with the new token ends the old one's grace.
#[tokio::test]
async fn signing_out_ends_the_rotation_in_flight_and_the_grace() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let reg = serde_json::json!({ "provider": "gateway", "gateway": "https://push.example.org", "apns_token": "ab".repeat(32), "voip_token": null, "topic": "io.skwod.app" });

    // The answer was lost: the app signs out with the old token.
    let (user, old) = signup(&app, "leaver").await;
    assert_eq!(send(&app, "POST", "/api/push/register", Some(&old), Some(reg.clone())).await.0, StatusCode::OK);
    let key = "k".repeat(64);
    let (_, unheld) = rotate(&app, &old, Some(&key)).await;
    let unheld = unheld.unwrap();
    assert_eq!(logout(&app, &old, Some(&key)).await, StatusCode::OK);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1").bind(&user).fetch_one(&state.db).await.unwrap();
    assert_eq!(left, 0, "no session of that sign-in is left");
    let regs: i64 = sqlx::query_scalar("SELECT count(*) FROM push_registrations").fetch_one(&state.db).await.unwrap();
    assert_eq!(regs, 0, "and nothing wakes the device");
    assert_eq!(rotate(&app, &old, Some(&key)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&app, &unheld).await, StatusCode::UNAUTHORIZED);

    // The answer arrived: the app signs out with the new token; the old one's grace ends too.
    let (_, old) = signup(&app, "leaver2").await;
    let (_, new) = rotate(&app, &old, Some(&key)).await;
    let new = new.unwrap();
    assert_eq!(me(&app, &new).await, StatusCode::OK);
    assert_eq!(send(&app, "POST", "/api/auth/logout", Some(&new), None).await.0, StatusCode::OK);
    assert_eq!(me(&app, &old).await, StatusCode::UNAUTHORIZED, "the grace ends with the sign-out");
    assert_eq!(me(&app, &new).await, StatusCode::UNAUTHORIZED);

    // A successor that was USED is somebody's session: a stale sign-out with the old token leaves it.
    let (_, old) = signup(&app, "leaver3").await;
    let (_, new) = rotate(&app, &old, Some(&key)).await;
    let new = new.unwrap();
    assert_eq!(me(&app, &new).await, StatusCode::OK);
    assert_eq!(send(&app, "POST", "/api/auth/logout", Some(&old), None).await.0, StatusCode::OK);
    assert_eq!(me(&app, &new).await, StatusCode::OK);
}

/// Security review of the sign-out above: a token that was rotated away cannot sign out the
/// session that replaced it on its own say-so — not once its grace is over, and not within it
/// without the rotation key (a leaked old token must not sign the real device out). It ends
/// nothing but itself.
#[tokio::test]
async fn an_old_token_without_its_key_or_grace_cannot_sign_out_its_successor() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let key = "k".repeat(64);
    // Within the grace, without the key (or with another).
    let (_, old) = signup(&app, "victim").await;
    let (_, new) = rotate(&app, &old, Some(&key)).await;
    let new = new.unwrap();
    assert_eq!(logout(&app, &old, None).await, StatusCode::OK);
    assert_eq!(me(&app, &new).await, StatusCode::OK, "no key: the successor stands");
    let (_, old) = signup(&app, "victim2").await;
    let (_, new) = rotate(&app, &old, Some(&key)).await;
    let new = new.unwrap();
    assert_eq!(logout(&app, &old, Some(&"x".repeat(64))).await, StatusCode::OK);
    assert_eq!(me(&app, &new).await, StatusCode::OK, "a wrong key: the successor stands");
    // After the grace, even with the key.
    let (_, old) = signup(&app, "victim3").await;
    let (_, new) = rotate(&app, &old, Some(&key)).await;
    let new = new.unwrap();
    sqlx::query("UPDATE sessions SET expires_at = $1 WHERE token_hash = $2").bind(now_ms() - 1).bind(crate::auth::token_hash(&old)).execute(&state.db).await.unwrap();
    assert_eq!(logout(&app, &old, Some(&key)).await, StatusCode::OK);
    assert_eq!(me(&app, &new).await, StatusCode::OK, "an expired token ends nothing but itself");
    // Within the grace, with the key: the outstanding one ends.
    let (_, old) = signup(&app, "victim4").await;
    let (_, new) = rotate(&app, &old, Some(&key)).await;
    let new = new.unwrap();
    assert_eq!(logout(&app, &old, Some(&key)).await, StatusCode::OK);
    assert_eq!(me(&app, &new).await, StatusCode::UNAUTHORIZED);
}

/// POST `body` with `token` and the rotation key.
async fn send_with_key(app: &Router, path: &str, token: &str, key: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    use tower::ServiceExt;
    let req = Request::builder().method("POST").uri(path).header("authorization", format!("Bearer {token}"))
        .header(crate::auth::ROTATION_KEY_HEADER, key).header("content-type", "application/json")
        .body(Body::from(body.to_string())).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

/// A password change made with the OLD token during its grace (the rotation's answer was lost,
/// so the app still uses it) and its rotation key: every OTHER sign-in ends, but not the caller's
/// own — the token issued in its place, which the app gets by asking again with its key, stays,
/// with its push registration. (It was deleted as "another session": the app was signed out minutes later,
/// when the old token's grace ran out.) Made with the new token, the old one ends.
#[tokio::test]
async fn a_password_change_during_the_grace_keeps_the_callers_own_sign_in() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let reg = serde_json::json!({ "provider": "gateway", "gateway": "https://push.example.org", "apns_token": "ab".repeat(32), "voip_token": null, "topic": "io.skwod.app" });
    let (user, old) = signup(&app, "changer").await;
    let elsewhere = crate::tests::login(&app, "changer").await;
    assert_eq!(send(&app, "POST", "/api/push/register", Some(&old), Some(reg)).await.0, StatusCode::OK);
    let key = "k".repeat(64);
    let (_, unheld) = rotate(&app, &old, Some(&key)).await;
    let unheld = unheld.unwrap();
    let change = serde_json::json!({ "old_password": "correct horse", "new_password": "battery staple" });
    let (st, body) = send_with_key(&app, "/api/auth/password", &old, &key, change).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["revoked_sessions"], 1, "the other sign-in");
    assert_eq!(me(&app, &elsewhere).await, StatusCode::UNAUTHORIZED);
    let (st, again) = rotate(&app, &old, Some(&key)).await;
    assert_eq!((st, again.as_deref()), (StatusCode::OK, Some(unheld.as_str())), "the app still gets its new token");
    assert_eq!(me(&app, &unheld).await, StatusCode::OK);
    let regs: Vec<Vec<u8>> = sqlx::query_scalar("SELECT session_hash FROM push_registrations").fetch_all(&state.db).await.unwrap();
    assert_eq!(regs, vec![crate::auth::token_hash(&unheld)], "and keeps its wakes");

    // With the new token: the old one's grace ends.
    let (_, s2) = rotate(&app, &unheld, Some(&"m".repeat(64))).await;
    let s2 = s2.unwrap();
    let change = serde_json::json!({ "old_password": "battery staple", "new_password": "correct horse" });
    assert_eq!(send(&app, "POST", "/api/auth/password", Some(&s2), Some(change)).await.0, StatusCode::OK);
    assert_eq!(me(&app, &unheld).await, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&app, &old).await, StatusCode::UNAUTHORIZED);
    let live = live_sessions(&state, &user).await;
    assert_eq!(live, vec![crate::auth::token_hash(&s2)]);
}

/// The same for an account reset (the new install registers as the only device, every other
/// session ends) made with the old token during its grace.
#[tokio::test]
async fn a_reset_during_the_grace_keeps_the_callers_own_sign_in() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (user, phone_token) = signup(&app, "resetter").await;
    crate::accounts_tests::first_device(&app, &phone_token).await;
    // A new install signs in, rotates (answer lost), and resets with the old token: its hold ran out.
    let fresh = crate::tests::login(&app, "resetter").await;
    let key = "k".repeat(64);
    let (_, unheld) = rotate(&app, &fresh, Some(&key)).await;
    let unheld = unheld.unwrap();
    let mut store = skwod_crypto::SignalStore::generate();
    let (mut body, _) = crate::accounts_tests::keys(&mut store);
    body["force"] = serde_json::json!(true);
    sqlx::query("INSERT INTO e2ee_accounts (user_id, first_device_at, reset_requested_at, reset_identity_key) VALUES ($1, 0, 1, $2)
                 ON CONFLICT (user_id) DO UPDATE SET reset_requested_at = 1, reset_identity_key = excluded.reset_identity_key")
        .bind(&user)
        .bind(store.identity_key())
        .execute(&state.db)
        .await
        .unwrap();
    let (st, res) = send_with_key(&app, "/api/e2ee/devices/register", &fresh, &key, body).await;
    assert_eq!(st, StatusCode::OK, "{res}");
    assert_eq!(me(&app, &phone_token).await, StatusCode::UNAUTHORIZED, "the old device set's sessions end");
    let (st, again) = rotate(&app, &fresh, Some(&key)).await;
    assert_eq!((st, again.as_deref()), (StatusCode::OK, Some(unheld.as_str())));
    assert_eq!(me(&app, &unheld).await, StatusCode::OK, "the resetting install's own sign-in carries on");
}

/// Waits until `n` backends of this test's PostgreSQL database wait for a lock.
pub(crate) async fn lock_waiters(db: &crate::state::Db, n: i64) {
    for _ in 0..300 {
        let w: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").fetch_one(db).await.unwrap();
        if w >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("nobody waits for the lock");
}

/// Interleavings where the old token's grace ends before the stored answer is used: the app
/// stored the new token, was suspended past the grace, and the sweep ran. Its first use still
/// works and keeps the push registration; asking again with the key is refused (the old token
/// is gone); nothing of the new sign-in went with the old one.
#[tokio::test]
async fn the_grace_ends_before_the_stored_answer_is_used() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let reg = serde_json::json!({ "provider": "gateway", "gateway": "https://push.example.org", "apns_token": "ab".repeat(32), "voip_token": null, "topic": "io.skwod.app" });
    let (user, old) = signup(&app, "sleeper").await;
    assert_eq!(send(&app, "POST", "/api/push/register", Some(&old), Some(reg)).await.0, StatusCode::OK);
    let key = "k".repeat(64);
    let (_, stored) = rotate(&app, &old, Some(&key)).await;
    let stored = stored.unwrap();
    sqlx::query("UPDATE sessions SET expires_at = $1 WHERE token_hash = $2").bind(now_ms() - 1).bind(crate::auth::token_hash(&old)).execute(&state.db).await.unwrap();
    // Asked again after the grace (before or after the sweep): refused, harmless.
    assert_eq!(rotate(&app, &old, Some(&key)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(crate::retention::sweep(&state).await.sessions, 1);
    assert_eq!(rotate(&app, &old, Some(&key)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(logout(&app, &old, Some(&key)).await, StatusCode::OK);
    // The first use of the stored token, long after.
    assert_eq!(me(&app, &stored).await, StatusCode::OK);
    assert_eq!(live_sessions(&state, &user).await, vec![crate::auth::token_hash(&stored)]);
    let regs: Vec<Vec<u8>> = sqlx::query_scalar("SELECT session_hash FROM push_registrations").fetch_all(&state.db).await.unwrap();
    assert_eq!(regs, vec![crate::auth::token_hash(&stored)]);
    // And it rotates normally.
    assert_eq!(rotate(&app, &stored, Some(&"m".repeat(64))).await.0, StatusCode::OK);
}

/// The grace ends WHILE a repeated rotation waits for the account lock (Postgres: forced). The
/// time is taken once the lock is held, so it is refused — never answered with a grace that has
/// run out — and the stored token is untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_grace_ends_while_a_repeated_rotation_waits() {
    if std::env::var_os("SKWOD_TEST_POSTGRES").is_none() {
        eprintln!("SKIPPED on SQLite: the order is forced with Postgres row locks");
        return;
    }
    let state = test_state_concurrent().await;
    let app = crate::api::router(state.clone());
    let (user, old) = signup(&app, "waiter").await;
    let key = "k".repeat(64);
    let (_, stored) = rotate(&app, &old, Some(&key)).await;
    let stored = stored.unwrap();
    let mut lock = state.db.begin().await.unwrap();
    sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1").bind(&user).execute(&mut *lock).await.unwrap();
    let retry = {
        let (app, old, key) = (app.clone(), old.clone(), key.clone());
        tokio::spawn(async move { rotate(&app, &old, Some(&key)).await })
    };
    lock_waiters(&state.db, 1).await;
    // The grace ends meanwhile (the clock passes the old token's expiry).
    sqlx::query("UPDATE sessions SET expires_at = $1 WHERE token_hash = $2").bind(now_ms()).bind(crate::auth::token_hash(&old)).execute(&mut *lock).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    lock.commit().await.unwrap();
    assert_eq!(retry.await.unwrap().0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&app, &stored).await, StatusCode::OK);
}

/// The successor's FIRST use and a repeated rotation at the same moment, in both orders (forced on
/// Postgres by holding the successor's row, which the first use writes): asked while the first use
/// is in flight, the repeat is answered the same token; asked after it, refused. The token works
/// either way, and it is the only live one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_successors_first_use_and_a_repeated_rotation_in_either_order() {
    let state = test_state_concurrent().await;
    let app = crate::api::router(state.clone());
    let postgres = std::env::var_os("SKWOD_TEST_POSTGRES").is_some();
    let key = "k".repeat(64);
    for round in 0..4 {
        let (user, old) = signup(&app, &format!("first{round}")).await;
        let (_, s) = rotate(&app, &old, Some(&key)).await;
        let s = s.unwrap();
        let use_first = round % 2 == 1;
        let (used, repeated) = if postgres && !use_first {
            // The first use is in flight (waiting on the successor's row) when the repeat arrives.
            let mut lock = state.db.begin().await.unwrap();
            sqlx::query("UPDATE sessions SET last_used_at = last_used_at WHERE token_hash = $1").bind(crate::auth::token_hash(&s)).execute(&mut *lock).await.unwrap();
            let using = {
                let (app, s) = (app.clone(), s.clone());
                tokio::spawn(async move { me(&app, &s).await })
            };
            lock_waiters(&state.db, 1).await;
            let repeated = rotate(&app, &old, Some(&key)).await;
            lock.rollback().await.unwrap();
            (using.await.unwrap(), repeated)
        } else if use_first {
            let used = me(&app, &s).await;
            (used, rotate(&app, &old, Some(&key)).await)
        } else {
            let repeated = rotate(&app, &old, Some(&key)).await;
            (me(&app, &s).await, repeated)
        };
        assert_eq!(used, StatusCode::OK, "round {round}");
        if use_first {
            assert_eq!(repeated.0, StatusCode::UNAUTHORIZED, "round {round}: after the first use");
        } else {
            assert_eq!((repeated.0, repeated.1.as_deref()), (StatusCode::OK, Some(s.as_str())), "round {round}: the same answer");
        }
        assert_eq!(me(&app, &s).await, StatusCode::OK);
        assert_eq!(live_sessions(&state, &user).await, vec![crate::auth::token_hash(&s)]);
    }
}

/// Postgres: ONE lock order for everything that changes an account's sessions — the account's
/// row (`auth::lock_account`) first. Held here, a rotation, a password change, a device removal,
/// an account deletion and a log-in's new session all queue behind it, so none can miss a
/// session another is about to commit. (A device removal and a deletion used to go ahead.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_changes_queue_behind_the_account_lock() {
    if std::env::var_os("SKWOD_TEST_POSTGRES").is_none() {
        eprintln!("SKIPPED on SQLite: every write transaction holds the one write lock there");
        return;
    }
    let state = test_state_concurrent().await;
    let app = crate::api::router(state.clone());
    let (user, token) = signup(&app, "locked").await;
    let (_phone, device) = crate::accounts_tests::first_device(&app, &token).await;
    let other = crate::tests::login(&app, "locked").await;
    let mut lock = state.db.begin().await.unwrap();
    sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1").bind(&user).execute(&mut *lock).await.unwrap();
    let removal = {
        let (state, user, device) = (state.clone(), user.clone(), device.clone());
        tokio::spawn(async move {
            let mut tx = crate::state::begin_write(&state.db).await.unwrap();
            let n = crate::keydir::purge_device_for_tests(&mut tx, &user, &device).await.unwrap();
            tx.commit().await.unwrap();
            n
        })
    };
    lock_waiters(&state.db, 1).await;
    let rotation = {
        let (app, token) = (app.clone(), token.clone());
        tokio::spawn(async move { rotate(&app, &token, Some(&"k".repeat(64))).await })
    };
    lock_waiters(&state.db, 2).await;
    let signing_in = {
        let app = app.clone();
        tokio::spawn(async move { send(&app, "POST", "/api/auth/login", None, Some(serde_json::json!({ "username": "locked", "password": "correct horse" }))).await.0 })
    };
    lock_waiters(&state.db, 3).await;
    lock.rollback().await.unwrap();
    assert_eq!(removal.await.unwrap(), 1);
    // The removal went first: the device's session and whatever it would have rotated into are gone.
    assert_eq!(rotation.await.unwrap().0, StatusCode::UNAUTHORIZED);
    assert_eq!(signing_in.await.unwrap(), StatusCode::OK);
    let bound: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE device_id = $1").bind(&device).fetch_one(&state.db).await.unwrap();
    assert_eq!(bound, 0, "no session of the removed device is left");
    assert_eq!(me(&app, &other).await, StatusCode::OK);
}

/// A log-in that verified the OLD password while a password change commits does not get a
/// session after the change (forced on Postgres): the session is made under the account lock,
/// only while the password is the one verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_in_racing_a_password_change_gets_no_session_after_it() {
    if std::env::var_os("SKWOD_TEST_POSTGRES").is_none() {
        eprintln!("SKIPPED on SQLite: the order is forced with Postgres row locks");
        return;
    }
    let state = test_state_concurrent().await;
    let app = crate::api::router(state.clone());
    let (user, _) = signup(&app, "racer").await;
    let mut change = state.db.begin().await.unwrap();
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2").bind(crate::auth::hash_secret("battery staple").unwrap()).bind(&user).execute(&mut *change).await.unwrap();
    let signing_in = {
        let app = app.clone();
        tokio::spawn(async move { send(&app, "POST", "/api/auth/login", None, Some(serde_json::json!({ "username": "racer", "password": "correct horse" }))).await.0 })
    };
    lock_waiters(&state.db, 1).await;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1").bind(&user).execute(&mut *change).await.unwrap();
    change.commit().await.unwrap();
    assert_eq!(signing_in.await.unwrap(), StatusCode::UNAUTHORIZED);
    assert!(live_sessions(&state, &user).await.is_empty(), "no session made with the old password");
}

/// Security review: what a password change keeps beyond the caller's own token needs the rotation
/// key. A thief rotated a stolen token; the owner, still on that (now old) token, changes the
/// password: the thief's token ends. With the right key, within the grace, the unused successor
/// is kept; a used one is somebody's session and ends; and only one hop is ever followed.
#[tokio::test]
async fn a_password_change_keeps_a_successor_only_with_the_rotation_key() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let change = |from: &str, to: &str| serde_json::json!({ "old_password": from, "new_password": to });
    let key = "k".repeat(64);

    // The thief rotated; the owner sends no key (it has none for that rotation).
    let (_, owner) = signup(&app, "robbed").await;
    let (_, thief) = rotate(&app, &owner, Some(&"t".repeat(64))).await;
    let thief = thief.unwrap();
    assert_eq!(send(&app, "POST", "/api/auth/password", Some(&owner), Some(change("correct horse", "battery staple"))).await.0, StatusCode::OK);
    assert_eq!(me(&app, &thief).await, StatusCode::UNAUTHORIZED, "no key: the successor ends");
    // …or the owner presents a key of its own: not the one rotated with.
    let (_, owner) = signup(&app, "robbed2").await;
    let (_, thief) = rotate(&app, &owner, Some(&"t".repeat(64))).await;
    let thief = thief.unwrap();
    assert_eq!(send_with_key(&app, "/api/auth/password", &owner, &key, change("correct horse", "battery staple")).await.0, StatusCode::OK);
    assert_eq!(me(&app, &thief).await, StatusCode::UNAUTHORIZED, "a wrong key: the successor ends");

    // The right key within the grace: kept.
    let (_, old) = signup(&app, "keyed").await;
    let (_, s) = rotate(&app, &old, Some(&key)).await;
    let s = s.unwrap();
    assert_eq!(send_with_key(&app, "/api/auth/password", &old, &key, change("correct horse", "battery staple")).await.0, StatusCode::OK);
    assert_eq!(me(&app, &s).await, StatusCode::OK, "the right key: kept");

    // A used successor ends, key or not.
    let (_, old) = signup(&app, "used").await;
    let (_, s) = rotate(&app, &old, Some(&key)).await;
    let s = s.unwrap();
    assert_eq!(me(&app, &s).await, StatusCode::OK);
    assert_eq!(send_with_key(&app, "/api/auth/password", &old, &key, change("correct horse", "battery staple")).await.0, StatusCode::OK);
    assert_eq!(me(&app, &s).await, StatusCode::UNAUTHORIZED, "used: ended");

    // Two hops: old -> s1 (rotated itself, so not kept) -> s2: neither is kept.
    let (user, old) = signup(&app, "hops").await;
    let (_, s1) = rotate(&app, &old, Some(&key)).await;
    let (_, s2) = rotate(&app, &s1.clone().unwrap(), Some(&key)).await;
    assert_eq!(send_with_key(&app, "/api/auth/password", &old, &key, change("correct horse", "battery staple")).await.0, StatusCode::OK);
    assert_eq!(me(&app, &s2.unwrap()).await, StatusCode::UNAUTHORIZED, "the second hop is never followed");
    assert_eq!(me(&app, &s1.unwrap()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(live_sessions(&state, &user).await.len(), 0, "only the caller (superseded, in its grace) is left");
}

/// A loopback origin is never signed for a request that came over p2p — not even one the operator
/// listed in `SKWOD_PUBLIC_URL` for a dev setup. A member's loopback front carries its requests to
/// the host over p2p, and a proof for `http://127.0.0.1:…` made there would prove the HOST to be
/// that member's local process. (The listed case used to be served over p2p.)
#[tokio::test]
async fn a_listed_loopback_origin_is_never_proved_over_p2p() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use tower::ServiceExt;
    let mut state = test_state().await;
    state.public_urls = std::sync::Arc::new(vec!["http://127.0.0.1:3000".to_string()]);
    let app = crate::api::router(state);
    let prove = |p2p: bool| {
        let mut req = Request::builder().method("POST").uri("/api/instance/prove").header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "nonce": B64.encode(b"n"), "origin": "http://127.0.0.1:3000" }).to_string())).unwrap();
        if p2p {
            req.extensions_mut().insert(crate::client_key::P2pPeer { node: "nodeA".into(), node_bytes: [5; 32], relayed: false });
        }
        let app = app.clone();
        async move { app.oneshot(req).await.unwrap().status() }
    };
    assert_eq!(prove(false).await, StatusCode::OK, "listed, not over p2p: as before");
    assert_eq!(prove(true).await, StatusCode::FORBIDDEN);
}

/// Review: an old token in its grace without the rotation key is refused before it is counted —
/// it cannot spend the account's rotations (30 an hour) and get the real device's repeat a 429.
#[tokio::test]
async fn a_keyless_repeat_does_not_spend_the_rotation_limit() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, old) = signup(&app, "limited").await;
    let key = "k".repeat(64);
    let (_, s) = rotate(&app, &old, Some(&key)).await;
    for _ in 0..40 {
        assert_eq!(rotate(&app, &old, None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(rotate(&app, &old, Some(&"x".repeat(64))).await.0, StatusCode::UNAUTHORIZED);
    }
    let (st, again) = rotate(&app, &old, Some(&key)).await;
    assert_eq!((st, again), (StatusCode::OK, s), "the real device's repeat still goes through");
}
