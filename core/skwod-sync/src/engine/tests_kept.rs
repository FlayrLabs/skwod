//! What must not be lost, or sent twice, when the connection goes away at a bad moment.

use super::chanchain::Integrity;
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn bob_is_known(me: &mut Engine) -> DeviceAddress {
    let b1 = addr("bob", "b1");
    pin(me, &b1, &SignalStore::generate().identity_key());
    b1
}

fn chat(message_id: &str, text: &str) -> Vec<u8> {
    Content::Chat { conversation_id: "conv".into(), message_id: message_id.into(), text: text.into(), sent_at: 1, sync_peer: None }.encode().unwrap()
}

/// A message is read (it cannot be read again) and then the host cannot say who the conversation
/// is with: kept, without any "key changed" fuss, and filed by a later pass.
#[tokio::test]
async fn a_message_whose_conversation_could_not_be_looked_up_is_filed_later() {
    let up = Arc::new(AtomicBool::new(false));
    let host_up = up.clone();
    let mock = Mock::start(move |_, path| match path {
        "/api/dms" if host_up.load(Ordering::SeqCst) => (200, serde_json::json!({ "conversations": [{ "conversation_id": "conv", "participants": ["me", "bob"] }] })),
        _ => (503, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    let local = me.local().unwrap();
    let b1 = bob_is_known(&mut me);
    me.handle_content(&local, b1.clone(), &chat("x1", "hello"), now_ms() as i64).await;
    assert!(me.take_dms().is_empty());
    assert_eq!(me.held_message_count("bob"), 0, "not a message waiting for a decision");
    assert!(me.take_held_arrivals().is_empty() && me.take_security_notices().is_empty());
    me.file_waiting(&local).await;
    assert!(me.take_dms().is_empty(), "still away");
    // It survives a restart.
    let state = me.export_state();
    let mut me = mock.engine("me", "m1");
    assert_eq!(me.load_state(&state), LoadOutcome::Restored);
    up.store(true, Ordering::SeqCst);
    me.file_waiting(&local).await;
    let got = me.take_dms();
    assert_eq!(got.iter().map(|d| d.message_id.as_str()).collect::<Vec<_>>(), ["x1"]);
    me.file_waiting(&local).await;
    assert!(me.take_dms().is_empty(), "filed once");
    // An answer that says they are NOT in it is an answer: dropped, not kept.
    let other = Content::Chat { conversation_id: "not-ours".into(), message_id: "x2".into(), text: "hi".into(), sent_at: 1, sync_peer: None }.encode().unwrap();
    me.handle_content(&local, b1, &other, now_ms() as i64).await;
    assert!(me.held_inbound.is_empty());
}

/// Two deliveries owed to a device that turns out to be gone, one to somebody else: taking the
/// first two out of the list must not cost the third its place.
#[tokio::test]
async fn one_persons_removed_device_does_not_cost_another_their_message() {
    let mock = Mock::start(|_, path| {
        if path.contains("/users/carol/") {
            (200, serde_json::json!({ "devices": [] }))
        } else {
            (503, serde_json::json!({}))
        }
    });
    let mut me = mock.engine("me", "m1");
    let b1 = bob_is_known(&mut me);
    let c1 = addr("carol", "c1");
    pin(&mut me, &c1, &SignalStore::generate().identity_key());
    for (id, peer) in [("m1", &c1), ("m2", &c1), ("m3", &b1)] {
        me.remember_dm(id, "conv", &peer.user_id, "hello", 1, None);
        me.owe_deliveries(id, [peer.clone()]);
    }
    me.retry_deliveries(true).await;
    assert_eq!(me.acct.pending_dm.iter().map(|p| (p.message_id.as_str(), p.device.clone())).collect::<Vec<_>>(), [("m3", b1)]);
}

/// Deleted is deleted: not sent again to a device that was still owed it, and a deletion a
/// device missed is owed to it. An edit: whoever is still owed the message gets the new words.
#[tokio::test]
async fn a_deleted_or_edited_message_is_not_delivered_as_it_was() {
    let mut me = engine("me", "m1");
    let b1 = bob_is_known(&mut me);
    let b2 = addr("bob", "b2");
    me.remember_dm("m1", "conv", "bob", "first words", 1, None);
    me.owe_deliveries("m1", [b1.clone()]);
    // An edit only b2 missed; b1 is still owed the message itself.
    me.reword_sent_dm("m1", "second words");
    me.owe_dm_op("conv", "bob", "m1", Some("second words"), vec![b1.clone(), b2.clone()]);
    assert!(matches!(me.owed_content("m1", false), Some(Content::Chat { text, .. }) if text == "second words"));
    let owed = |me: &Engine| me.acct.pending_dm.iter().map(|p| (p.message_id.clone(), p.device.clone())).collect::<Vec<_>>();
    assert_eq!(owed(&me), [("m1".to_string(), b1.clone()), ("op:m1".to_string(), b2.clone())]);
    assert!(matches!(me.owed_content("op:m1", false), Some(Content::DmEdit { message_id, text, sync_peer: None, .. }) if message_id == "m1" && text == "second words"));
    assert!(matches!(me.owed_content("op:m1", true), Some(Content::DmEdit { sync_peer: Some(p), .. }) if p == "bob"));
    // Deleted.
    me.forget_sent_dm("m1");
    assert!(owed(&me).is_empty() && me.owed_content("m1", false).is_none());
    me.owe_dm_op("conv", "bob", "m1", None, vec![b2.clone()]);
    assert_eq!(owed(&me), [("op:m1".to_string(), b2)]);
    assert!(matches!(me.owed_content("op:m1", false), Some(Content::DmDelete { .. })));
}

/// The host stored a checkpoint but the answer was lost, and more was written since: the next
/// try names the very same entries, also after a restart. (One more under the same number is
/// what a reader takes for tampering.)
#[tokio::test]
async fn an_unanswered_checkpoint_is_sent_again_unchanged() {
    let mock = Mock::start(|_, _| (503, serde_json::json!({})));
    let mut alice = mock.engine("alice", "a1");
    let _ = alice.pq_public();
    let mut bob = engine("bob", "b1");
    let ik = alice.store.identity_key();
    let key = alice.pq_public().unwrap();
    hand_key(&mut alice, &mut bob, "c").await;
    bob.pq_note_linking("alice", &ik);
    let _ = bob.pq_anchor_key("alice", &ik, &key, pq::AnchorSource::Verified, 0);
    let a1 = addr("alice", "a1");
    let post = |alice: &mut Engine, id: &str| {
        let w = B64.decode(alice.channel_ciphertext("c", id, None, false, "hi").unwrap()).unwrap();
        alice.cc_record("c", chanchain::Op::Post, id);
        w
    };
    let read = |bob: &mut Engine, w: &[u8]| {
        let pt = bob.open_channel_message("channel:c", &a1, w).unwrap();
        if let Some((id, _, _)) = pt.meta {
            bob.cc_commit_read("c", &id, &a1);
        }
    };
    let w0 = post(&mut alice, "m0");
    // What the host stored without saying so.
    let (stored, _) = alice.cc_checkpoint_due("c", true).unwrap();
    alice.cc_send_due("c", true).await;
    assert_eq!(alice.cc.p.own["c"].sent, 1);
    let w1 = post(&mut alice, "m1");
    // (As stored, and read back.)
    let row = alice.cc.p.row(&chanchain::row_key('o', &["c"])).unwrap();
    let mut again = chanchain::ChainPersist::default();
    assert!(again.take_row(&chanchain::row_key('o', &["c"]), &row));
    assert_eq!(again.own["c"].sent, 1);
    let (retry, next) = alice.cc_checkpoint_due("c", true).unwrap();
    assert_eq!((next.seq, next.pending.len(), next.sent), (1, 1, 0));
    alice.cc.p.own.insert("c".into(), next);
    let (later, _) = alice.cc_checkpoint_due("c", true).unwrap();
    let seal = |alice: &mut Engine, text: &str| {
        let id = skwod_crypto::new_distribution_id().to_string();
        B64.decode(alice.channel_ciphertext("c", &id, None, false, text).unwrap()).unwrap()
    };
    read(&mut bob, &w0);
    read(&mut bob, &w1);
    for text in [stored, retry, later] {
        let w = seal(&mut alice, &text);
        read(&mut bob, &w);
    }
    assert!(bob.take_security_notices().is_empty(), "a false tamper warning");
    for m in ["m0", "m1"] {
        assert_eq!(bob.channel_message_integrity("c", m), Integrity::Confirmed);
    }
}

/// Looked up once while their account had no device yet: their first device is then simply
/// theirs, not a changed key. Once anything was accepted (or blocked), that is over.
#[test]
fn a_first_device_after_an_empty_listing_is_no_key_change() {
    let mut me = engine("me", "m1");
    let (bob1, bob2) = (SignalStore::generate(), SignalStore::generate());
    let row = |d: &str, k: &SignalStore| serde_json::json!({ "devices": [dir_row("bob", d, &k.identity_key(), None)] });
    let ingest = |me: &mut Engine, v: &serde_json::Value| me.ingest_devices(Some("bob"), &v["devices"]).len();
    assert_eq!(ingest(&mut me, &serde_json::json!({ "devices": [] })), 0);
    assert_eq!(ingest(&mut me, &row("b1", &bob1)), 1);
    assert!(!me.contact_held("bob") && me.take_security_notices().is_empty());
    // Delisted, then another key: held, whatever was listed in between.
    assert_eq!(ingest(&mut me, &serde_json::json!({ "devices": [] })), 0);
    assert_eq!(ingest(&mut me, &row("b2", &bob2)), 0);
    assert!(me.contact_held("bob"));
}

/// The mailbox of a device nobody opens any more is full: the first delivery waits for it, the
/// ones right after do not (everything else on this device waits while a delivery does).
#[tokio::test]
async fn a_mailbox_that_stays_full_is_not_waited_for_every_time() {
    let ca = skwod_crypto::certs::CertAuthority::generate().unwrap();
    let mut bob_store = SignalStore::generate();
    let mock = Mock::start(|_, path| match path {
        "/api/e2ee/sealed/send" => (200, serde_json::json!({ "results": [{ "status": "busy" }] })),
        _ => (200, serde_json::json!({})),
    });
    let mut alice = mock.engine("alice", "a1");
    alice.trust_root = Some(ca.trust_root_public.clone());
    let cert = ca.issue(&alice.local().unwrap(), &alice.store.identity_key(), now_ms() + DAY_MS).unwrap();
    alice.cert = Some((cert, now_ms() + DAY_MS));
    let bob = addr("bob", "b1");
    pin(&mut alice, &bob, &bob_store.identity_key());
    let local = alice.local().unwrap();
    alice.store.process_bundle(&local, &bob, &bundle_of(&mut bob_store)).unwrap();
    alice.peer_delivery.insert(bob.name().unwrap(), vec![1u8; 32]);
    alice.mailbox.absent.insert(bob_store.identity_key(), now_ms());
    let chat = Content::Chat { conversation_id: "c".into(), message_id: "m".into(), text: "hi".into(), sent_at: 1, sync_peer: None };
    let tries = |mock: &Mock| mock.take().iter().filter(|(_, p)| p == "/api/e2ee/sealed/send").count();
    mock.take();
    assert!(alice.send_content(std::slice::from_ref(&bob), &chat).await.is_err());
    assert_eq!(tries(&mock), 4);
    assert!(alice.send_content(std::slice::from_ref(&bob), &chat).await.is_err());
    assert_eq!(tries(&mock), 1, "asked once, not waited for");
    alice.full_mailboxes.clear();
    assert!(alice.send_content(std::slice::from_ref(&bob), &chat).await.is_err());
    assert_eq!(tries(&mock), 4);
}

/// A prekey rotation whose answer was lost: the old keys stay the current ones (it is tried
/// again), and somebody who was already served the new ones can still be read.
#[tokio::test]
async fn an_unanswered_rotation_keeps_both_sets_of_keys() {
    let mut bob = SignalStore::generate();
    let first = bob.generate_signed_prekey().unwrap();
    bob.generate_last_resort_kyber().unwrap();
    let before = SignalStore::from_bytes(&bob.to_bytes()).unwrap();
    let created = bob.signed_prekey_created_ms();
    std::thread::sleep(std::time::Duration::from_millis(5));
    // (Bob's bundle as the server would serve it after the rotation.)
    let served = bundle_of(&mut bob);
    assert_ne!(served.signed_pre_key.id, first.id);
    assert!(bob.keep_unconfirmed_rotation(&before));
    assert_eq!(bob.signed_prekey_created_ms(), created, "due again");
    let mut to = engine("bob", "b1");
    let a = addr("alice", "a1");
    let mut alice = SignalStore::generate();
    let ca = skwod_crypto::certs::CertAuthority::generate().unwrap();
    to.trust_root = Some(ca.trust_root_public.clone());
    pin(&mut to, &a, &alice.identity_key());
    bob.accept_identity(&a, &alice.identity_key()).unwrap();
    to.store = bob;
    let b = to.local().unwrap();
    alice.process_bundle(&a, &b, &served).unwrap();
    let cert = ca.issue(&a, &alice.identity_key(), now_ms() + DAY_MS).unwrap();
    let wire = alice.sealed_encrypt(&b, &to.store.identity_key(), &cert, &Content::SessionReset.encode().unwrap()).unwrap();
    assert_eq!(receive(&mut to, &wire).await, None, "opened");
}
