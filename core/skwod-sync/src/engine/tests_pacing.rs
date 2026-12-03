//! 0.54: bundle fetches are paced (`pacing.rs`). The server counts them per (our account, their
//! account), refused ones too, for all of our devices together: a device that keeps asking for a
//! refused bundle keeps the window shut for its siblings as well.

use super::*;

const BUNDLE: &str = "/api/e2ee/prekey-bundle";

fn bundle_posts(seen: &[(String, String)]) -> usize {
    seen.iter().filter(|(m, p)| m == "POST" && p == BUNDLE).count()
}

/// A contact `user` with one pinned device `d1` (no session), listed as such by `mock`.
fn contact(e: &mut Engine, user: &str, store: &SignalStore) -> DeviceAddress {
    let peer = addr(user, "d1");
    pin(e, &peer, &store.identity_key());
    peer
}

/// A direct message to `peer` that reached none of its devices: owed to `peer`.
fn owe(e: &mut Engine, message_id: &str, peer: &DeviceAddress) {
    e.remember_dm(message_id, &format!("c-{}", peer.user_id), &peer.user_id, "hi", now_ms() as i64, None);
    e.owe_deliveries(message_id, [peer.clone()]);
}

/// A 429'd target is not asked for its bundle again before its backoff ends — not by a forced
/// pass (the apps force one on every sealed event, push wake and timer), and not for another
/// message owed to it. Before 0.54 every forced pass asked again, on each of the owner's devices.
#[tokio::test]
async fn a_forced_pass_does_not_refetch_a_rate_limited_target() {
    let bob_store = SignalStore::generate();
    let row = dir_row("bob", "d1", &bob_store.identity_key(), None);
    let mock = Mock::start(move |_, path| match path {
        BUNDLE => (429, serde_json::json!({ "error": "rate limited" })),
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "devices": [row.clone()] })),
        _ => (200, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    let bob = contact(&mut me, "bob", &bob_store);
    owe(&mut me, "msg1", &bob);
    owe(&mut me, "msg2", &bob);
    mock.take();

    me.retry_deliveries(true).await;
    assert_eq!(bundle_posts(&mock.take()), 1, "a fresh delivery is tried at once — and once for the device, not once per message");
    for _ in 0..5 {
        me.retry_deliveries(true).await;
    }
    assert_eq!(bundle_posts(&mock.take()), 0, "forced passes wait out the 429");
    assert_eq!(me.pending_deliveries(), 2, "still owed");

    // A new message owed to the same account waits for the same hold: the server counts per
    // account, not per message or device.
    owe(&mut me, "msg3", &bob);
    me.retry_deliveries(true).await;
    assert_eq!(bundle_posts(&mock.take()), 0);
    // And so does a send of any other kind (the outbox, a repair): one hold for the target.
    let chat = Content::Chat { conversation_id: "c-bob".into(), message_id: "x".into(), text: "hi".into(), sent_at: 1, sync_peer: None };
    let err = me.send_content(std::slice::from_ref(&bob), &chat).await.unwrap_err();
    assert!(matches!(err, EngineError::Client(ClientError::Status { status: 429, .. })), "the same 429 to the caller: {err:?}");
    assert_eq!(bundle_posts(&mock.take()), 0);

    // The hold survives a reload of the state (iOS reloads it on every return to the front).
    let mut again = mock.engine("me", "m1");
    again.load_state(&me.export_state());
    again.retry_deliveries(true).await;
    assert_eq!(bundle_posts(&mock.take()), 0);
}

/// When the hold ends the target is asked once more; another 429 holds it for longer, and a
/// `Retry-After` longer than our own backoff is honoured.
#[tokio::test]
async fn the_bundle_hold_grows_and_takes_retry_after() {
    let mut bob_store = SignalStore::generate();
    let row = dir_row("bob", "d1", &bob_store.identity_key(), None);
    let served = served_bundle(&mut bob_store);
    let serve = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let serving = serve.clone();
    let mock = Mock::start(move |_, path| match path {
        BUNDLE if serving.load(std::sync::atomic::Ordering::SeqCst) => (200, served.clone()),
        BUNDLE => (429, serde_json::json!({ "error": "rate limited" })),
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "devices": [row.clone()] })),
        _ => (200, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    let bob = contact(&mut me, "bob", &bob_store);
    let chat = Content::Chat { conversation_id: "c-bob".into(), message_id: "x".into(), text: "hi".into(), sent_at: 1, sync_peer: None };
    let _ = me.send_content(std::slice::from_ref(&bob), &chat).await;
    let first = me.pacing.bundle_holds["bob"];
    let now = now_ms() as i64;
    assert!(first.until_ms - now > pacing::BUNDLE_HOLD_MIN_MS - 5_000, "at least the server's minute window");

    // Time passes: the hold ends, the next send asks again, and is refused again.
    me.pacing.bundle_holds.get_mut("bob").unwrap().until_ms = now - 1;
    mock.take();
    let _ = me.send_content(std::slice::from_ref(&bob), &chat).await;
    assert_eq!(bundle_posts(&mock.take()), 1);
    let second = me.pacing.bundle_holds["bob"];
    assert_eq!(second.strikes, 2);
    assert!(second.until_ms - now > 2 * pacing::BUNDLE_HOLD_MIN_MS - 5_000, "doubled");

    // Capped…
    let mut b = pacing::Backoff::default();
    for _ in 0..40 {
        b.strike(0, pacing::BUNDLE_HOLD_MIN_MS, pacing::BUNDLE_HOLD_MAX_MS, None);
    }
    assert_eq!(b.until_ms, pacing::BUNDLE_HOLD_MAX_MS);
    // …and the server's Retry-After is taken up to the same cap (review 0.54 L3: no hold is
    // ever longer than the server's longest window, an hour); a short Retry-After never
    // shortens our own backoff.
    let mut b = pacing::Backoff::default();
    b.strike(0, pacing::BUNDLE_HOLD_MIN_MS, pacing::BUNDLE_HOLD_MAX_MS, Some(1_800));
    assert_eq!(b.until_ms, 1_800_000);
    let mut b = pacing::Backoff::default();
    b.strike(0, pacing::BUNDLE_HOLD_MIN_MS, pacing::BUNDLE_HOLD_MAX_MS, Some(7_200));
    assert_eq!(b.until_ms, pacing::BUNDLE_HOLD_MAX_MS);
    let mut b = pacing::Backoff::default();
    b.strike(0, pacing::BUNDLE_HOLD_MIN_MS, pacing::BUNDLE_HOLD_MAX_MS, Some(1));
    assert_eq!(b.until_ms, pacing::BUNDLE_HOLD_MIN_MS);

    // A bundle that is served ends the hold and its count: a session is made.
    me.pacing.bundle_holds.get_mut("bob").unwrap().until_ms = now - 1;
    serve.store(true, std::sync::atomic::Ordering::SeqCst);
    mock.take();
    me.ensure_session(&bob).await.unwrap();
    assert_eq!(bundle_posts(&mock.take()), 1);
    assert!(me.store.has_session(&bob));
    assert!(!me.pacing.bundle_holds.contains_key("bob"), "the hold and its strikes are gone");
}

/// What the key directory would answer for `store`'s bundle.
fn served_bundle(store: &mut SignalStore) -> serde_json::Value {
    let b = bundle_of(store);
    serde_json::json!({
        "registration_id": b.registration_id,
        "identity_key": B64.encode(&b.identity_key),
        "signed_prekey": { "id": b.signed_pre_key.id, "public": B64.encode(&b.signed_pre_key.public), "signature": B64.encode(&b.signed_pre_key.signature) },
        "kyber_prekey": { "id": b.kyber_pre_key.id, "public": B64.encode(&b.kyber_pre_key.public), "signature": B64.encode(&b.kyber_pre_key.signature) },
        "one_time_prekey": b.pre_key.map(|k| serde_json::json!({ "id": k.id, "public": B64.encode(&k.public) })),
        "delivery_key": B64.encode([7u8; 32]),
    })
}

/// The Retry-After header is read (delta-seconds only, capped).
#[test]
fn retry_after_is_read_from_the_answer() {
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
    let of = |v: &str| {
        let mut h = HeaderMap::new();
        h.insert(RETRY_AFTER, HeaderValue::from_str(v).unwrap());
        crate::client::retry_after_of(&h)
    };
    assert_eq!(of("120"), Some(120));
    assert_eq!(of(" 5 "), Some(5));
    assert_eq!(of("99999999"), Some(crate::client::MAX_RETRY_AFTER_S));
    assert_eq!(of("Wed, 21 Oct 2015 07:28:00 GMT"), None, "a date counts as none: our own backoff applies");
    assert_eq!(crate::client::retry_after_of(&HeaderMap::new()), None);
}

/// Only a delivery never tried, or last stopped by the network, skips its backoff on a forced
/// pass. A 4xx or a key on hold waits like a 429.
#[tokio::test]
async fn a_forced_pass_skips_the_backoff_only_after_a_network_failure() {
    let bob_store = SignalStore::generate();
    let row = dir_row("bob", "d1", &bob_store.identity_key(), None);
    let status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(503));
    let answer = status.clone();
    let mock = Mock::start(move |_, path| match path {
        BUNDLE => (answer.load(std::sync::atomic::Ordering::SeqCst), serde_json::json!({ "error": "nope" })),
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "devices": [row.clone()] })),
        _ => (200, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    let bob = contact(&mut me, "bob", &bob_store);
    owe(&mut me, "msg1", &bob);
    mock.take();
    // The host is away (503): every forced pass may try again; it costs the target nothing.
    for _ in 0..3 {
        me.retry_deliveries(true).await;
    }
    assert_eq!(bundle_posts(&mock.take()), 3);
    // Refused outright (a 4xx that is not a 429): the backoff holds.
    status.store(404, std::sync::atomic::Ordering::SeqCst);
    me.retry_deliveries(true).await;
    assert_eq!(bundle_posts(&mock.take()), 1);
    for _ in 0..3 {
        me.retry_deliveries(true).await;
    }
    assert_eq!(bundle_posts(&mock.take()), 0, "a 404 waits for its backoff");
    // An unforced pass (a mailbox sync) never skipped it.
    me.retry_deliveries(false).await;
    assert_eq!(bundle_posts(&mock.take()), 0);
}

/// A fresh delivery still goes out at once, on a forced pass, while ANOTHER contact is held.
#[tokio::test]
async fn a_fresh_delivery_still_goes_out_immediately() {
    let ca = CertAuthority::generate().unwrap();
    let (bob_store, mut carol_store) = (SignalStore::generate(), SignalStore::generate());
    let bob_row = dir_row("bob", "d1", &bob_store.identity_key(), None);
    let carol_row = dir_row("carol", "d1", &carol_store.identity_key(), None);
    let mock = Mock::start(move |_, path| match path {
        BUNDLE => (429, serde_json::json!({ "error": "rate limited" })),
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "devices": [bob_row.clone()] })),
        "/api/e2ee/users/carol/devices" => (200, serde_json::json!({ "devices": [carol_row.clone()] })),
        "/api/e2ee/sealed/send" => (200, serde_json::json!({ "results": [{ "status": "ok" }] })),
        _ => (200, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    me.trust_root = Some(ca.trust_root_public.clone());
    let cert = ca.issue(&me.local().unwrap(), &me.store.identity_key(), now_ms() + DAY_MS).unwrap();
    me.cert = Some((cert, now_ms() + DAY_MS));
    let bob = contact(&mut me, "bob", &bob_store);
    let carol = contact(&mut me, "carol", &carol_store);
    let local = me.local().unwrap();
    me.store.process_bundle(&local, &carol, &bundle_of(&mut carol_store)).unwrap();
    me.peer_delivery.insert(carol.name().unwrap(), vec![1u8; 32]);
    // Bob is held after a 429.
    owe(&mut me, "to-bob", &bob);
    me.retry_deliveries(true).await;
    mock.take();

    // A new message owed to carol (30 s before it would be due by itself) goes at once.
    owe(&mut me, "to-carol", &carol);
    me.retry_deliveries(true).await;
    let seen = mock.take();
    assert!(seen.iter().any(|(_, p)| p == "/api/e2ee/sealed/send"), "deposited: {seen:?}");
    assert_eq!(bundle_posts(&seen), 0, "and bob was not asked again");
    assert_eq!(me.pending_deliveries(), 1, "only bob's is still owed");
}

/// Repairs of one device back off — ten minutes, then doubling — and a message from it that
/// decrypts starts the backoff over. Remembered across a reload (it used to reset on each).
#[tokio::test]
async fn repeated_repairs_back_off() {
    let bob_store = SignalStore::generate();
    let row = dir_row("bob", "d1", &bob_store.identity_key(), None);
    let mock = Mock::start(move |_, path| match path {
        BUNDLE => (404, serde_json::json!({ "error": "no bundle" })),
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "devices": [row.clone()] })),
        _ => (200, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    let bob = contact(&mut me, "bob", &bob_store);
    let name = bob.name().unwrap();
    mock.take();

    let mut gaps = Vec::new();
    for round in 0..4 {
        me.repair_session(&bob).await;
        assert_eq!(bundle_posts(&mock.take()), 1, "round {round}: repaired");
        me.repair_session(&bob).await;
        assert_eq!(bundle_posts(&mock.take()), 0, "round {round}: not again at once");
        // Reloaded (iOS, on every return to the front): still backed off.
        let mut again = mock.engine("me", "m1");
        again.load_state(&me.export_state());
        again.repair_session(&bob).await;
        assert_eq!(bundle_posts(&mock.take()), 0, "round {round}: not after a reload either");
        let b = me.pacing.repairs[&name];
        gaps.push(b.until_ms - now_ms() as i64);
        // Time passes.
        me.pacing.repairs.get_mut(&name).unwrap().until_ms = 0;
    }
    let minute = 60_000;
    for (i, gap) in gaps.iter().enumerate() {
        let want = pacing::REPAIR_MIN_MS << i;
        assert!((gap - want).abs() < minute, "repair {i}: waits {gap} ms, wants ~{want}");
    }
    let mut b = pacing::Backoff::default();
    for _ in 0..30 {
        b.strike(0, pacing::REPAIR_MIN_MS, pacing::REPAIR_MAX_MS, None);
    }
    assert_eq!(b.until_ms, pacing::REPAIR_MAX_MS, "capped");
}

/// A message from the device that decrypts starts the repair backoff over — but does not lift
/// the floor after the last repair: traffic that is half readable does not repair on every
/// unreadable envelope.
#[tokio::test]
async fn a_readable_message_resets_the_growth_not_the_floor() {
    let ca = CertAuthority::generate().unwrap();
    let mut bob_store = SignalStore::generate();
    let mock = Mock::start(|_, path| match path {
        BUNDLE => (404, serde_json::json!({ "error": "no bundle" })),
        _ => (200, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    me.trust_root = Some(ca.trust_root_public.clone());
    let bob = contact(&mut me, "bob", &bob_store);
    let name = bob.name().unwrap();
    // Three repairs in a row that did not help.
    for _ in 0..3 {
        me.pacing.repairs.entry(name.clone()).or_default().until_ms = 0;
        me.repair_session(&bob).await;
    }
    assert_eq!(me.pacing.repairs[&name].strikes, 3);
    mock.take();

    // Then something from bob decrypts.
    let chat = Content::Chat { conversation_id: "c-bob".into(), message_id: "ok".into(), text: "hi".into(), sent_at: 1, sync_peer: None };
    let envelope = seal_first(&ca, &mut bob_store, &bob, &mut me, &chat);
    assert!(receive(&mut me, &envelope).await.is_none(), "read");
    let b = me.pacing.repairs[&name];
    assert_eq!(b.strikes, 0, "the growth starts over");
    assert!(b.until_ms - now_ms() as i64 <= pacing::REPAIR_MIN_MS, "the wait is at most the floor now");
    // An unreadable one right after: no repair yet (the floor after the last one holds).
    me.repair_session(&bob).await;
    assert_eq!(bundle_posts(&mock.take()), 0);
    // After the floor, the next repair waits the floor again, not 80 minutes.
    me.pacing.repairs.get_mut(&name).unwrap().until_ms = 0;
    me.repair_session(&bob).await;
    assert_eq!(me.pacing.repairs[&name].strikes, 1);
}

/// A device whose key is held (a reinstall nobody vouched for) or blocked is never repaired: its
/// session is not archived and its bundle is not asked for. Nor is anyone's while their
/// account's bundles are on hold — the session would be thrown away with nothing to replace it.
#[tokio::test]
async fn held_devices_are_never_repaired() {
    let (mut b2_store, mut b3_store, mut b4_store) = (SignalStore::generate(), SignalStore::generate(), SignalStore::generate());
    let mock = Mock::start(|_, _| (200, serde_json::json!({})));
    let mut me = mock.engine("me", "m1");
    let local = me.local().unwrap();
    let (b2, b3, b4) = (addr("bob", "b2"), addr("bob", "b3"), addr("bob", "b4"));
    // Sessions with all three, from when they were trusted.
    for (peer, store) in [(&b2, &mut b2_store), (&b3, &mut b3_store), (&b4, &mut b4_store)] {
        pin(&mut me, peer, &store.identity_key());
        me.store.process_bundle(&local, peer, &bundle_of(store)).unwrap();
    }
    // b2 is now a held key change, b3 a key the user blocked.
    let c = me.contacts.get_mut("bob").unwrap();
    for (d, k) in [("b2", b2_store.identity_key()), ("b3", b3_store.identity_key())] {
        c.vouched.remove(d);
        c.unvouched.insert(d.into(), k);
    }
    me.keyhold.rejected.entry("bob".into()).or_default().insert(b3_store.identity_key(), 1);
    mock.take();

    me.repair_session(&b2).await;
    me.repair_session(&b3).await;
    assert!(me.store.has_session(&b2) && me.store.has_session(&b3), "their sessions are left alone");
    assert!(mock.take().is_empty(), "and nothing is asked of the server");

    // b4 is trusted, but bob's bundles are on hold: no repair either (it would archive the
    // session and then be refused the bundle to rebuild it).
    me.contacts.get_mut("bob").unwrap().unvouched.clear();
    me.pacing.hold_bundles("bob", now_ms() as i64, None);
    me.repair_session(&b4).await;
    assert!(me.store.has_session(&b4));
    assert!(mock.take().is_empty());
}
