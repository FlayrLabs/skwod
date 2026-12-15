//! Post-quantum mailbox layer (`mailbox.rs`; uses the helpers in `tests.rs`).

use std::sync::{Arc, Mutex};

use super::*;
use skwod_crypto::mailbox::{self as cmb, MailboxKey, MailboxSecret, SEAL_OVERHEAD};
use skwod_crypto::pq::PqSecret;

const T0: u64 = 1_700_000_000_000;
const HOUR: u64 = 3_600_000;

/// A mock host whose answer to `GET /api/e2ee/mailbox-key` (and to the upload) can be changed.
struct Host {
    mock: Mock,
    lookup: Arc<Mutex<(u16, serde_json::Value)>>,
    upload: Arc<Mutex<u16>>,
}

fn host() -> Host {
    let lookup = Arc::new(Mutex::new((200, serde_json::json!({ "mailbox_key": null }))));
    let upload = Arc::new(Mutex::new(200u16));
    let (l, u) = (lookup.clone(), upload.clone());
    let mock = Mock::start(move |method, path| {
        if path.starts_with("/api/e2ee/mailbox-key") {
            return l.lock().unwrap().clone();
        }
        if method == "POST" && path == "/api/e2ee/devices/mailbox-key" {
            return (*u.lock().unwrap(), serde_json::json!({}));
        }
        (404, serde_json::json!({}))
    });
    Host { mock, lookup, upload }
}

/// A contact device as this engine sees it: pinned identity, anchored PQ key, a mailbox key.
struct Peer {
    addr: DeviceAddress,
    store: SignalStore,
    pq: PqSecret,
}

impl Peer {
    fn new(me: &mut Engine, user: &str, device: &str) -> Self {
        let store = SignalStore::generate();
        let pq = PqSecret::generate();
        let ik = store.identity_key();
        me.ingest_devices(Some(user), &serde_json::json!([dir_row(user, device, &ik, None)]));
        let _ = me.pq_anchor_key(user, &ik, &pq.public(), pq::AnchorSource::Session, 0);
        Peer { addr: addr(user, device), store, pq }
    }

    fn ik(&self) -> Vec<u8> {
        self.store.identity_key()
    }

    /// What the host serves for `secret` as key `id` made at `at`, signed by `signer`'s PQ key.
    fn served_by(&self, signer: &PqSecret, secret: &MailboxSecret, id: u32, at: u64) -> (u16, serde_json::Value) {
        let record = secret.record(id, at).encode();
        let ec = self.store.sign_mailbox_key(&self.addr.user_id, &record).unwrap();
        let pq = signer.cosign(&cmb::key_message(&self.addr.user_id, &self.ik(), &record), &self.ik());
        (200, serde_json::json!({ "mailbox_key": { "record": B64.encode(&record), "signature": B64.encode(ec), "pq_signature": B64.encode(pq) } }))
    }

    fn served(&self, secret: &MailboxSecret, id: u32, at: u64) -> (u16, serde_json::Value) {
        self.served_by(&self.pq, secret, id, at)
    }

    fn open(&self, secret: &MailboxSecret, wire: &[u8]) -> Option<Vec<u8>> {
        cmb::unwrap(secret, &self.addr.name().unwrap(), &self.ik(), wire)
    }
}

/// Force the next send to look at the host again.
fn expire(me: &mut Engine, peer: &Peer) {
    if let Some(p) = me.mailbox.p.peers.get_mut(&peer.ik()) {
        p.checked_ms = 0;
    }
    me.mailbox.absent.clear();
}

#[tokio::test]
async fn a_device_that_showed_a_mailbox_key_never_gets_an_unwrapped_envelope() {
    let h = host();
    let mut me = h.mock.engine("me", "m1");
    let bob = Peer::new(&mut me, "bob", "b1");
    let envelope = vec![0x11u8; 500];

    // Never shown a key (an older app, or an older host): unwrapped, as before.
    assert_eq!(me.mailbox_seal(&bob.addr, &envelope).await.unwrap(), envelope);
    *h.lookup.lock().unwrap() = (404, serde_json::json!({}));
    expire(&mut me, &bob);
    assert_eq!(me.mailbox_seal(&bob.addr, &envelope).await.unwrap(), envelope, "an older host");

    // A valid co-signed key: wrapped, and only bob's mailbox key opens it. Exact overhead.
    let k1 = MailboxSecret::generate();
    *h.lookup.lock().unwrap() = bob.served(&k1, 1, T0);
    expire(&mut me, &bob);
    let wire = me.mailbox_seal(&bob.addr, &envelope).await.unwrap();
    assert_eq!(wire.len(), envelope.len() + SEAL_OVERHEAD);
    assert_eq!(bob.open(&k1, &wire).as_deref(), Some(&envelope[..]));

    // THE DOWNGRADE: the host strips the key, says "no such route", serves a key co-signed by
    // a PQ key it made up, serves an EC-only record, serves an older genuine key, or fails.
    // Every envelope stays wrapped under the key bob showed.
    let forger = PqSecret::generate();
    let mut ec_only = bob.served(&MailboxSecret::generate(), 9, T0 + HOUR);
    ec_only.1["mailbox_key"]["pq_signature"] = serde_json::json!(B64.encode([0u8; skwod_crypto::pq::DSA_SIGNATURE_LEN]));
    for answer in [
        (200, serde_json::json!({ "mailbox_key": null })),
        (200, serde_json::json!({})),
        (404, serde_json::json!({})),
        (403, serde_json::json!({})),
        bob.served_by(&forger, &MailboxSecret::generate(), 7, T0 + HOUR),
        ec_only,
        bob.served(&MailboxSecret::generate(), 2, T0 - HOUR),
        (500, serde_json::json!({})),
    ] {
        *h.lookup.lock().unwrap() = answer.clone();
        expire(&mut me, &bob);
        let wire = me.mailbox_seal(&bob.addr, &envelope).await.unwrap();
        assert_eq!(bob.open(&k1, &wire).as_deref(), Some(&envelope[..]), "{answer:?}");
    }
    // A listing hint pointing elsewhere only makes it look again; it changes nothing by itself.
    me.mailbox_note_listed(&bob.ik(), Some("00112233aabbccdd"));
    expire(&mut me, &bob);
    let wire = me.mailbox_seal(&bob.addr, &envelope).await.unwrap();
    assert!(bob.open(&k1, &wire).is_some());

    // The mark survives a restart.
    let saved = me.export_state();
    let mut again = h.mock.engine("me", "m1");
    assert!(matches!(again.load_state(&saved), LoadOutcome::Restored));
    *h.lookup.lock().unwrap() = (200, serde_json::json!({ "mailbox_key": null }));
    expire(&mut again, &bob);
    assert!(bob.open(&k1, &again.mailbox_seal(&bob.addr, &envelope).await.unwrap()).is_some(), "after a restart");

    // A newer genuine key is taken.
    let k2 = MailboxSecret::generate();
    *h.lookup.lock().unwrap() = bob.served(&k2, 3, T0 + 7 * 24 * HOUR);
    expire(&mut me, &bob);
    let wire = me.mailbox_seal(&bob.addr, &envelope).await.unwrap();
    assert_eq!(bob.open(&k2, &wire).as_deref(), Some(&envelope[..]));
    assert!(bob.open(&k1, &wire).is_none());

    // The anchor changes to a key the recorded record does not verify under: no usable key is
    // left, and the send FAILS (it is never sent unwrapped), until a valid key arrives.
    let replacement = PqSecret::generate();
    me.pq.anchors.anchors.get_mut(&bob.ik()).unwrap().pq = replacement.public().as_bytes().to_vec();
    *h.lookup.lock().unwrap() = (200, serde_json::json!({ "mailbox_key": null }));
    for _ in 0..2 {
        assert!(matches!(me.mailbox_seal(&bob.addr, &envelope).await, Err(EngineError::Protocol(mailbox::MAILBOX_UNAVAILABLE))));
    }
    assert!(me.mailbox.p.peers.contains_key(&bob.ik()), "the mark itself is kept");
    let k3 = MailboxSecret::generate();
    *h.lookup.lock().unwrap() = bob.served_by(&replacement, &k3, 4, T0);
    let wire = me.mailbox_seal(&bob.addr, &envelope).await.unwrap();
    assert_eq!(bob.open(&k3, &wire).as_deref(), Some(&envelope[..]), "a valid key under the new anchor (any date)");
}

#[tokio::test]
async fn a_key_is_taken_only_under_an_anchor_and_a_fetch_failure_without_one_sends_nothing() {
    let h = host();
    let mut me = h.mock.engine("me", "m1");
    let carol = Peer::new(&mut me, "carol", "c1");
    let envelope = vec![0x11u8; 64];
    // Not knowing whether a device has a key is not "it has none": nothing goes.
    *h.lookup.lock().unwrap() = (500, serde_json::json!({}));
    assert!(me.mailbox_seal(&carol.addr, &envelope).await.is_err());
    // No PQ anchor for the device: a served key cannot be checked, so it is not taken.
    me.pq.anchors.anchors.remove(&carol.ik());
    *h.lookup.lock().unwrap() = carol.served(&MailboxSecret::generate(), 1, T0);
    expire(&mut me, &carol);
    assert_eq!(me.mailbox_seal(&carol.addr, &envelope).await.unwrap(), envelope);
    assert!(me.mailbox.p.peers.is_empty());
    // A record dated far ahead is not taken.
    let _ = me.pq_anchor_key("carol", &carol.ik(), &carol.pq.public(), pq::AnchorSource::Session, 0);
    *h.lookup.lock().unwrap() = carol.served(&MailboxSecret::generate(), 1, now_ms() + 30 * 24 * HOUR);
    expire(&mut me, &carol);
    assert_eq!(me.mailbox_seal(&carol.addr, &envelope).await.unwrap(), envelope);
    // Too big once wrapped: refused here rather than deposited and silently dropped.
    let k = MailboxSecret::generate();
    *h.lookup.lock().unwrap() = carol.served(&k, 2, T0);
    expire(&mut me, &carol);
    let big = vec![0x11u8; MAX_WIRE_ENVELOPE - 100];
    assert!(matches!(me.mailbox_seal(&carol.addr, &big).await, Err(EngineError::Protocol(TOO_LARGE))));
    // Bound to the device it was made for.
    let wire = me.mailbox_seal(&carol.addr, &envelope).await.unwrap();
    assert!(cmb::unwrap(&k, "carol:c2", &carol.ik(), &wire).is_none());
}

#[tokio::test]
async fn own_keys_rotate_weekly_and_are_deleted_after_the_overlap() {
    let h = host();
    let mut me = h.mock.engine("me", "m1");
    let _ = me.pq_secret();
    me.pq.id.server_has_key = true;
    let local = me.local().unwrap();
    let saved: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let s = saved.clone();
    me.set_state_sink(Box::new(move |state: &[u8], _, _| {
        s.lock().unwrap().push(state.to_vec());
        true
    }));

    // An upload the host does not take: the key is on disk first, and offered again (same id).
    *h.upload.lock().unwrap() = 500;
    assert!(me.mailbox_maintain(T0).await.is_err());
    assert!(!me.mailbox_key_published());
    let pending = me.mailbox.p.own[0].key_id;
    let on_disk = saved.lock().unwrap().last().cloned().unwrap();
    let mut restored = h.mock.engine("me", "m1");
    assert!(matches!(restored.load_state(&on_disk), LoadOutcome::Restored));
    assert_eq!(restored.mailbox.p.own.iter().map(|k| k.key_id).collect::<Vec<_>>(), [pending], "persisted before it was offered");
    *h.upload.lock().unwrap() = 200;
    me.mailbox_maintain(T0).await.unwrap();
    assert!(me.mailbox_key_published());
    assert_eq!((me.mailbox.p.own.len(), me.mailbox.p.own[0].key_id), (1, pending));
    let k1 = me.mailbox.p.own[0].secret().unwrap();
    let rec1 = k1.record(pending, T0);
    let envelope = vec![0x11u8; 200];
    let to_k1 = cmb::wrap(&local.name().unwrap(), &me.store.identity_key(), &rec1, &envelope);
    assert_eq!(me.mailbox_open(&local, &to_k1).as_deref(), Some(&envelope[..]));

    // Within the week: nothing new.
    me.mailbox_maintain(T0 + 6 * 24 * HOUR).await.unwrap();
    assert_eq!(me.mailbox.p.own.len(), 1);
    // A week on: a new key; the old one is kept through the overlap.
    let rotated = T0 + mailbox::ROTATION_MS;
    me.mailbox_maintain(rotated).await.unwrap();
    assert_eq!(me.mailbox.p.own.len(), 2);
    assert_eq!(me.mailbox.p.own[0].superseded_ms, Some(rotated));
    let k2 = me.mailbox.p.own[1].clone();
    let to_k2 = cmb::wrap(&local.name().unwrap(), &me.store.identity_key(), &k2.secret().unwrap().record(k2.key_id, k2.created_ms), &envelope);
    assert!(k2.created_ms > T0);
    // 30 days after the rotation (the host's retention): both still open.
    me.mailbox_prune(rotated + 30 * 24 * HOUR);
    assert_eq!(me.mailbox_open(&local, &to_k1).as_deref(), Some(&envelope[..]), "within the overlap");
    assert_eq!(me.mailbox_open(&local, &to_k2).as_deref(), Some(&envelope[..]));
    // Past the overlap the old private half is gone: what was wrapped to it is dropped, never
    // read as an unwrapped envelope.
    me.mailbox_prune(rotated + mailbox::OVERLAP_MS);
    assert_eq!(me.mailbox.p.own.len(), 1);
    assert_eq!(me.mailbox_open(&local, &to_k1), None);
    assert_eq!(me.mailbox_open(&local, &to_k2).as_deref(), Some(&envelope[..]));
    assert!(!me.export_state().windows(64).any(|w| w == k1.seed()), "the old key is not in the state");
    // Plain envelopes (older senders) are still read; a wrapped-looking malformed one is not.
    assert_eq!(me.mailbox_open(&local, &envelope).as_deref(), Some(&envelope[..]));
    assert_eq!(me.mailbox_open(&local, &to_k2[..300]), None);

    // A device that does not rotate (here: the host has no such route) never deletes its key.
    let mut quiet = h.mock.engine("me", "m2");
    let _ = quiet.pq_secret();
    quiet.pq.id.server_has_key = true;
    quiet.mailbox_maintain(T0).await.unwrap();
    *h.upload.lock().unwrap() = 404;
    quiet.mailbox_maintain(T0 + 90 * 24 * HOUR).await.unwrap();
    assert_eq!(quiet.mailbox.p.own.iter().filter(|k| k.published && k.superseded_ms.is_none()).count(), 1, "no successor published, nothing deleted");
    assert!(quiet.mailbox.p.host_retry_at > T0 + 90 * 24 * HOUR);
    // The notification extension never makes or rotates keys.
    let mut nse = h.mock.engine("me", "m3");
    let _ = nse.pq_secret();
    nse.pq.id.server_has_key = true;
    nse.set_passive();
    nse.mailbox_maintain(T0).await.unwrap();
    assert!(nse.mailbox.p.own.is_empty());
}

#[test]
fn the_mailbox_section_is_versioned_and_never_defaulted() {
    let mut e = engine("me", "m1");
    e.mailbox.p.peers.insert(vec![5; 33], mailbox::PeerKey {
        user_id: "bob".into(),
        record: vec![1],
        ec_sig: vec![],
        pq_sig: vec![],
        created_ms: 1,
        anchor_id: [0; 32],
        checked_ms: 1,
        usable: true,
    });
    let good = e.mailbox.export();
    assert!(good.starts_with(b"SKMB\x01"));
    assert!(mailbox::MailboxState::import(None).raw.is_none());
    assert_eq!(mailbox::MailboxState::import(Some(&good)).p.peers.len(), 1);
    let mut v2 = good.clone();
    v2[4] = 2;
    let mut cut = good.clone();
    cut.truncate(good.len() - 3);
    for bad in [v2, cut, b"XXXX\x01".to_vec(), Vec::new()] {
        let st = mailbox::MailboxState::import(Some(&bad));
        assert_eq!(st.raw.as_deref(), Some(&bad[..]), "kept aside byte for byte, never defaulted");
        assert_eq!(st.export(), bad, "and written back unchanged");
    }
    // A whole state with an unreadable mailbox section loads (identity and sessions are kept),
    // with the section set aside: devices that may be marked get nothing, nothing new is
    // published, and the user's PQ repair clears it.
    let state = e.export_state();
    let pos = state.windows(5).position(|w| w == b"SKMB\x01").unwrap();
    let mut broken = state.clone();
    broken[pos + 4] = 9;
    let mut loaded = engine("me", "m1");
    assert!(!matches!(loaded.load_state(&broken), LoadOutcome::Unreadable));
    assert!(loaded.mailbox_unreadable() && loaded.pq_status().unreadable);
    assert!(loaded.mailbox_unreadable_for(&[5; 33]), "named in the stored bytes");
    assert!(!loaded.mailbox_unreadable_for(&[7; 33]), "a device never seen is sent to as before");
    assert!(Engine::mailbox_backup_readable(&{
        let mut out = Vec::new();
        e.mailbox_backup_section(&mut out);
        out
    }));
    let mut out = Vec::new();
    loaded.mailbox_backup_section(&mut out);
    assert!(!Engine::mailbox_backup_readable(&out), "a backup never launders the set-aside bytes");
    loaded.pq_reset_unreadable();
    assert!(!loaded.mailbox_unreadable() && loaded.mailbox.p.peers.is_empty());
}

/// A PQ linker that saw our PQ key always seals hybrid: a classical bundle from it stops the
/// link, and a hybrid bundle is never read as classical.
#[test]
fn the_link_bundle_is_hybrid_whenever_both_sides_are_post_quantum() {
    let mut linker = engine("alice", "a1");
    let mut newbie = engine("alice", "pending");
    let code = skwod_crypto::link::generate_code();
    let new_ik = newbie.store.identity_key();
    let new_pq = newbie.pq_public().unwrap();
    let linker_pq = linker.pq_public().unwrap();
    let linker_ik = linker.store.identity_key();
    linker.siblings.insert("a0".into(), vec![5; 33]);

    let v3 = linker.link_bundle_for(&code, "alice", &new_ik, Some(&new_pq)).unwrap();
    assert_eq!(linker.mailbox.classical_link_bundles, 0);
    assert!(skwod_crypto::link::is_bundle_v3(&B64.decode(&v3).unwrap()));
    let v2 = linker.link_bundle_for(&code, "alice", &new_ik, None).unwrap();
    assert_eq!(linker.mailbox.classical_link_bundles, 1, "the classical case is counted");

    // From a linker whose approval verified as post-quantum: only the hybrid bundle.
    assert!(matches!(newbie.apply_link_bundle(&code, "alice", &linker_ik, Some(&linker_pq), Some(&v2)), Err(EngineError::Protocol(accounts::LINK_BUNDLE_REFUSED))));
    assert!(newbie.siblings.is_empty());
    let mut bent = B64.decode(&v3).unwrap();
    *bent.last_mut().unwrap() ^= 1;
    assert!(newbie.apply_link_bundle(&code, "alice", &linker_ik, Some(&linker_pq), Some(&B64.encode(bent))).is_err());
    assert!(newbie.apply_link_bundle(&code, "alice", &linker_ik, Some(&PqSecret::generate().public()), Some(&v3)).is_err(), "another linker key");
    // A hybrid bundle without a post-quantum approval around it is not read either.
    assert!(newbie.apply_link_bundle(&code, "alice", &linker_ik, None, Some(&v3)).is_err());
    assert!(newbie.siblings.is_empty());
    newbie.apply_link_bundle(&code, "alice", &linker_ik, Some(&linker_pq), Some(&v3)).unwrap();
    assert_eq!(newbie.siblings.get("a0"), Some(&vec![5; 33]));
    // From an older (classical) linker: the v2 bundle as before.
    let mut other = engine("alice", "pending2");
    let v2_other = linker.link_bundle_for(&code, "alice", &other.store.identity_key(), None).unwrap();
    other.apply_link_bundle(&code, "alice", &linker_ik, None, Some(&v2_other)).unwrap();
    assert_eq!(other.siblings.get("a0"), Some(&vec![5; 33]));
}

/// What the host serves for `bob`'s key `secret` (id `id`, made at `at`), signed by his keys.
fn served_record(store: &SignalStore, pq: &PqSecret, user: &str, secret: &MailboxSecret, id: u32, at: u64) -> serde_json::Value {
    let ik = store.identity_key();
    let record = secret.record(id, at).encode();
    let ec = store.sign_mailbox_key(user, &record).unwrap();
    let cosig = pq.cosign(&cmb::key_message(user, &ik, &record), &ik);
    serde_json::json!({ "mailbox_key": { "record": B64.encode(&record), "signature": B64.encode(ec), "pq_signature": B64.encode(cosig) } })
}

/// A device that was restored (or rotated) drops the key a sender recorded: the host answers
/// the deposit "gone", the sender looks the key up again and the re-deposit is wrapped under the
/// new one. While the host has no new key, the device is not sent to at all (never unwrapped).
#[tokio::test]
async fn a_deposit_gone_for_its_mailbox_key_is_wrapped_again_under_the_new_one() {
    // What the host serves on the second lookup: a newer key, no key at all, or the same key
    // (then the "gone" was for the delivery key, not the wrap).
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        Newer,
        Nothing,
        Same,
    }
    for then in [Then::Newer, Then::Nothing, Then::Same] {
        let host_has_new_key = then == Then::Newer;
        let ca = CertAuthority::generate().unwrap();
        let mut bob_store = SignalStore::generate();
        let bob_pq = PqSecret::generate();
        let ik = bob_store.identity_key();
        let row = dir_row("bob", "b1", &ik, None);
        let old = served_record(&bob_store, &bob_pq, "bob", &MailboxSecret::generate(), 1, T0);
        let new = match then {
            Then::Newer => served_record(&bob_store, &bob_pq, "bob", &MailboxSecret::generate(), 2, T0 + 1),
            Then::Nothing => serde_json::json!({ "mailbox_key": null }),
            Then::Same => old.clone(),
        };
        let deposits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = deposits.clone();
        let mock = Mock::start(move |_, path| {
            let done = n.load(std::sync::atomic::Ordering::SeqCst);
            match path {
                "/api/e2ee/sealed/send" => {
                    n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let status = if done == 0 || then == Then::Nothing { "gone" } else { "ok" };
                    (200, serde_json::json!({ "results": [{ "status": status }] }))
                }
                "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "user_id": "bob", "devices": [row.clone()] })),
                p if p.starts_with("/api/e2ee/mailbox-key") => (200, if done == 0 { old.clone() } else { new.clone() }),
                _ => (200, serde_json::json!({})),
            }
        });
        let mut alice = mock.engine("alice", "a1");
        alice.trust_root = Some(ca.trust_root_public.clone());
        let cert = ca.issue(&alice.local().unwrap(), &alice.store.identity_key(), now_ms() + DAY_MS).unwrap();
        alice.cert = Some((cert, now_ms() + DAY_MS));
        let bob = addr("bob", "b1");
        pin(&mut alice, &bob, &ik);
        let _ = alice.pq_anchor_key("bob", &ik, &bob_pq.public(), pq::AnchorSource::Session, 0);
        let local = alice.local().unwrap();
        alice.store.process_bundle(&local, &bob, &bundle_of(&mut bob_store)).unwrap();
        alice.peer_delivery.insert(bob.name().unwrap(), vec![1u8; 32]);
        mock.take();

        let chat = Content::Chat { conversation_id: "c".into(), message_id: "m".into(), text: "hi".into(), sent_at: 1, sync_peer: None };
        let sent = alice.send_content(std::slice::from_ref(&bob), &chat).await;
        let paths: Vec<String> = mock.take().into_iter().map(|(_, p)| p).collect();
        let lookup = "/api/e2ee/mailbox-key?user_id=bob&device_id=b1".to_string();
        let mut expected = vec![lookup.clone(), "/api/e2ee/sealed/send".to_string(), "/api/e2ee/users/bob/devices".into(), lookup];
        let named: Vec<(String, String)> =
            alice.take_security_notices().into_iter().filter(|n| n.kind == "device_needs_update").map(|n| (n.user_id, n.device_id)).collect();
        let recorded = alice.mailbox.p.peers.get(&ik).expect("still marked");
        assert!(recorded.usable);
        if then != Then::Nothing {
            expected.push("/api/e2ee/sealed/send".into());
            assert_eq!(sent.unwrap(), vec![bob.clone()], "delivered, wrapped under the host's current key");
            assert_eq!(MailboxKey::decode(&recorded.record).unwrap().key_id, if host_has_new_key { 2 } else { 1 });
            assert!(named.is_empty(), "a stale delivery key is no reason to name the device");
        } else {
            // Not retried under the key the host refused, and not silent: the device is named.
            assert!(matches!(sent, Err(EngineError::Protocol(mailbox::MAILBOX_UNAVAILABLE))), "{sent:?}");
            assert_eq!(MailboxKey::decode(&recorded.record).unwrap().key_id, 1, "the host's silence changes nothing recorded");
            assert_eq!(named, vec![("bob".to_string(), "b1".to_string())]);
        }
        assert_eq!(paths, expected);
    }
}

/// The key backup carries the device's mailbox keys and its marks. A restore takes them back
/// as REPLACED keys (they still open what was wrapped to them, are deleted when their overlap
/// ends, and are never published again), publishes a fresh key dated after all of them, and
/// refuses a backup whose mailbox section does not decode.
#[tokio::test]
async fn the_key_backup_carries_mailbox_keys_and_marks_and_a_restore_publishes_a_newer_key() {
    let h = host();
    let mut me = h.mock.engine("me", "m1");
    me.pq.id.server_has_key = true;
    let _ = me.pq_public(); // makes the PQ identity
    let bob = Peer::new(&mut me, "bob", "b1");
    let k = MailboxSecret::generate();
    *h.lookup.lock().unwrap() = bob.served(&k, 9, T0);
    me.mailbox_seal(&bob.addr, &[0x11u8; 50]).await.unwrap();
    // A clock far ahead of the restoring install's: the published key is dated "later".
    let ahead = now_ms() + 3 * 24 * HOUR;
    me.mailbox_maintain(ahead).await.unwrap();
    assert!(me.mailbox_key_published() && me.take_mailbox_backup_due(), "publishing makes the backup due");
    assert!(!me.take_mailbox_backup_due());
    let old = me.mailbox.p.own[0].clone();
    let mut out = Vec::new();
    me.mailbox_backup_section(&mut out);
    assert!(Engine::mailbox_backup_readable(&out));

    let h2 = host();
    let mut restored = h2.mock.engine("me", "m1");
    restored.store = SignalStore::from_bytes(&me.store.export_identity()).unwrap();
    restored.pq.id.seed = me.pq.id.seed; // the PQ identity comes back with the backup too
    restored.pq.id.server_has_key = true;
    let sections = accounts::read_sections(&out).unwrap();
    restored.mailbox_apply_backup(&sections, now_ms());
    assert_eq!(restored.mailbox.p.peers.get(&bob.ik()).map(|p| p.created_ms), Some(T0), "the mark came back");
    let back = &restored.mailbox.p.own[0];
    assert_eq!((back.key_id, back.published), (old.key_id, true));
    assert!(back.superseded_ms.is_some() && !restored.mailbox_key_published(), "replaced, never published again");
    // What was wrapped to the old key still opens on the restored install.
    let local = restored.local().unwrap();
    let wire = cmb::wrap(&local.name().unwrap(), &restored.store.identity_key(), &old.secret().unwrap().record(old.key_id, old.created_ms), &[0x11u8; 70]);
    assert_eq!(restored.mailbox_open(&local, &wire).as_deref(), Some(&[0x11u8; 70][..]));
    // The restore publishes a fresh key, dated after every restored one (peers never take an
    // older key), even on a clock behind the old install's.
    restored.mailbox_maintain(now_ms()).await.unwrap();
    assert!(restored.mailbox_key_published());
    let fresh = restored.mailbox.p.own.iter().find(|k| k.superseded_ms.is_none()).unwrap();
    assert!(fresh.created_ms > old.created_ms && fresh.key_id != old.key_id);
    // Applying the backup again changes nothing held (no key dropped, none duplicated).
    let count = restored.mailbox.p.own.len();
    restored.mailbox_apply_backup(&sections, now_ms());
    assert_eq!(restored.mailbox.p.own.len(), count);
    // A section that does not decode: the restore is refused before anything is replaced.
    let mut bad = Vec::new();
    accounts::write_section(&mut bad, mailbox::SECTION_MAILBOX, b"SKMB\x07junk");
    assert!(!Engine::mailbox_backup_readable(&bad));
    // Past the overlap the restored key is deleted like any replaced key.
    restored.mailbox_prune(now_ms() + mailbox::OVERLAP_MS + HOUR);
    assert!(restored.mailbox.p.own.iter().all(|k| k.key_id != old.key_id));
}

/// The lockout is never silent. A recorded key that stops verifying fails a message to that
/// device, and the message names it (`device_needs_update`); plumbing sends (key hand-offs,
/// retry requests) and owed-delivery retries add no notice. This device's OWN unreadable
/// section is its own repair, and names nobody else.
#[tokio::test]
async fn a_send_blocked_by_a_mailbox_key_names_the_device() {
    let ca = CertAuthority::generate().unwrap();
    let mut bob_store = SignalStore::generate();
    let bob_pq = PqSecret::generate();
    let ik = bob_store.identity_key();
    let row = dir_row("bob", "b1", &ik, None);
    let record = served_record(&bob_store, &bob_pq, "bob", &MailboxSecret::generate(), 1, T0);
    let mock = Mock::start(move |_, path| match path {
        "/api/e2ee/sealed/send" => (200, serde_json::json!({ "results": [{ "status": "ok" }] })),
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "user_id": "bob", "devices": [row.clone()] })),
        p if p.starts_with("/api/e2ee/mailbox-key") => (200, record.clone()),
        _ => (200, serde_json::json!({})),
    });
    let mut alice = mock.engine("alice", "a1");
    alice.trust_root = Some(ca.trust_root_public.clone());
    let cert = ca.issue(&alice.local().unwrap(), &alice.store.identity_key(), now_ms() + DAY_MS).unwrap();
    alice.cert = Some((cert, now_ms() + DAY_MS));
    let bob = addr("bob", "b1");
    pin(&mut alice, &bob, &ik);
    let _ = alice.pq_anchor_key("bob", &ik, &bob_pq.public(), pq::AnchorSource::Session, 0);
    let local = alice.local().unwrap();
    alice.store.process_bundle(&local, &bob, &bundle_of(&mut bob_store)).unwrap();
    alice.peer_delivery.insert(bob.name().unwrap(), vec![1u8; 32]);
    let chat = |id: &str| Content::Chat { conversation_id: "c".into(), message_id: id.into(), text: "hi".into(), sent_at: 1, sync_peer: None };
    let needs_update = |e: &mut Engine| -> Vec<(String, String)> {
        e.take_security_notices().into_iter().filter(|n| n.kind == "device_needs_update").map(|n| (n.user_id, n.device_id)).collect()
    };

    assert_eq!(alice.send_content(std::slice::from_ref(&bob), &chat("m1")).await.unwrap(), vec![bob.clone()]);
    assert!(alice.mailbox.p.peers.contains_key(&ik), "marked");
    assert!(needs_update(&mut alice).is_empty());

    // The anchor moves to a key the recorded record does not verify under.
    alice.pq.anchors.anchors.get_mut(&ik).unwrap().pq = PqSecret::generate().public().as_bytes().to_vec();
    let sent = alice.send_content(std::slice::from_ref(&bob), &chat("m2")).await;
    assert!(matches!(sent, Err(EngineError::Protocol(mailbox::MAILBOX_UNAVAILABLE))), "{sent:?}");
    assert_eq!(needs_update(&mut alice), vec![("bob".to_string(), "b1".to_string())]);

    // Plumbing fails the same way, closed, but names nobody.
    let plumbing = Content::RetryRequest { channel_id: None, ids: vec!["x".into()] };
    assert!(alice.send_content(std::slice::from_ref(&bob), &plumbing).await.is_err());
    assert!(needs_update(&mut alice).is_empty());
    // An owed-delivery retry: the message named the device when it was sent.
    assert!(alice.send_content_quietly(std::slice::from_ref(&bob), &chat("m2")).await.is_err());
    assert!(needs_update(&mut alice).is_empty());
    // A reply and a group message are messages too; a later plain send still names it.
    let reply = Content::DmReply { conversation_id: "c".into(), message_id: "m4".into(), text: "re".into(), sent_at: 1, reply_to: "m1".into(), sync_peer: None };
    let grouped = Content::Grouped { members: vec!["alice".into(), "bob".into(), "carol".into()], inner: chat("m5").encode().unwrap() };
    let grouped_reply = Content::Grouped { members: vec!["alice".into(), "bob".into(), "carol".into()], inner: reply.encode().unwrap() };
    for content in [&reply, &grouped, &grouped_reply, &chat("m6")] {
        let sent = alice.send_content(std::slice::from_ref(&bob), content).await;
        assert!(matches!(sent, Err(EngineError::Protocol(mailbox::MAILBOX_UNAVAILABLE))), "{sent:?}");
        assert_eq!(needs_update(&mut alice), vec![("bob".to_string(), "b1".to_string())]);
    }

    // This device's own section unreadable: its repair, not bob's update.
    alice.mailbox.raw = Some([b"junk".as_slice(), &ik].concat());
    let sent = alice.send_content(std::slice::from_ref(&bob), &chat("m3")).await;
    assert!(matches!(sent, Err(EngineError::Protocol(mailbox::MAILBOX_UNREADABLE))), "{sent:?}");
    assert!(needs_update(&mut alice).is_empty());
}
