//! Hybrid post-quantum device identity (`pq.rs`; uses the helpers in `tests.rs`).

use super::*;
use skwod_crypto::pq::{self as cpq, PqPublic, PqSecret};

fn mock() -> Mock {
    Mock::start(|_, _| (404, serde_json::json!({})))
}

async fn deliver(to: &mut Engine, from: &DeviceAddress, content: &Content) {
    let local = to.local().unwrap();
    // As `receive_envelope` notes it: here, on the current session.
    to.spq.arrived_on = to.store.session_base_key(from);
    to.handle_content(&local, from.clone(), &content.encode().unwrap(), 0).await;
    to.spq.arrived_on = None;
}

/// `to` starts a session with `from` (as `ensure_session` would, without the network).
fn session(to: &mut Engine, from: &mut Engine) {
    let (lt, lf) = (to.local().unwrap(), from.local().unwrap());
    let bundle = bundle_of(&mut from.store);
    to.store.process_bundle(&lt, &lf, &bundle).unwrap();
}

/// What `from` announces: its PQ identity, bound by both of its keys.
fn announcement(from: &mut Engine, prekeys_pq: bool) -> Content {
    announce_with(from, if prekeys_pq { pq::PQF_PREKEYS } else { 0 })
}

fn announce_with(from: &mut Engine, flags: u8) -> Content {
    let secret = from.pq_secret().unwrap();
    let bind = from.store.sign_pq_bind(&secret, from.user_id.as_deref().unwrap()).unwrap();
    Content::PqIdentity { pq_public: secret.public().as_bytes().to_vec(), bind, flags }
}

/// Anchor a key for a device the test has not listed: it is first made known (as a device being
/// linked), as the store only keeps slots for known devices.
fn anchor(e: &mut Engine, user: &str, ik: &[u8], key: &PqPublic, source: pq::AnchorSource, flags: u8) -> pq::AnchorOutcome {
    e.pq_note_linking(user, ik);
    e.pq_anchor_key(user, ik, key, source, flags)
}

fn siblings(mock: &Mock) -> (Engine, Engine) {
    let mut a1 = key_holder(mock, "a1", [9u8; 32]);
    let mut a2 = key_holder(mock, "a2", [9u8; 32]);
    link_pair(&mut a1, &mut a2);
    (a1, a2)
}

#[test]
fn pq_variants_are_appended() {
    let tag = |c: Content| postcard::to_stdvec(&c).unwrap()[0];
    let last = tag(Content::HistoryStatus { id: [0; 16], status: 0 });
    assert_eq!(tag(Content::PqIdentity { pq_public: vec![], bind: vec![], flags: 0 }), last + 1);
    assert_eq!(tag(Content::PqAck { pq_id: [0; 32], flags: 0 }), last + 2);
}

/// A session that existed before this device got its PQ identity carries `Session` weight.
#[tokio::test]
async fn an_announcement_on_a_pre_existing_session_anchors_as_session() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    session(&mut a2, &mut a1);
    let _ = a2.pq_secret().unwrap(); // a2 upgrades: the session above is now "pre-existing"
    let content = announcement(&mut a1, true);
    deliver(&mut a2, &a1.local().unwrap(), &content).await;
    let ik = a1.store.identity_key();
    assert_eq!(a2.pq_anchor(&ik), Some(a1.pq_public().unwrap()));
    assert_eq!(a2.pq.anchors.anchors[&ik].source, pq::AnchorSource::Session);
    assert_eq!(a2.pq.anchors.anchors[&ik].flags, pq::PQF_PREKEYS);
    assert_eq!(a2.pq_devices("alice").iter().find(|d| d.device_id == "a1").unwrap().state, PqTrust::NotVerified);
}

/// A session is not proof of who is on the other end by itself: an announcement on a
/// session newer than this device's PQ identity is worth no more than the directory.
#[tokio::test]
async fn an_announcement_on_a_newer_session_is_only_directory_grade() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let _ = a2.pq_secret().unwrap();
    session(&mut a2, &mut a1); // made after a2's PQ identity, not on a PQ-verified bundle
    let content = announcement(&mut a1, false);
    deliver(&mut a2, &a1.local().unwrap(), &content).await;
    assert_eq!(a2.pq.anchors.anchors[&a1.store.identity_key()].source, pq::AnchorSource::Directory);

    // Replacing the pre-existing session demotes it too: the base key no longer matches.
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut b1, mut b2) = siblings(&mock);
    session(&mut b2, &mut b1);
    let _ = b2.pq_secret().unwrap();
    session(&mut b2, &mut b1); // a new session replaces the snapshotted one
    let content = announcement(&mut b1, false);
    deliver(&mut b2, &b1.local().unwrap(), &content).await;
    assert_eq!(b2.pq.anchors.anchors[&b1.store.identity_key()].source, pq::AnchorSource::Directory);
}

/// A binding with a valid EC half and a different ML-DSA key does not replace an anchored PQ
/// key: the anchor stays, the device is flagged.
#[tokio::test]
async fn a_different_pq_key_for_an_anchored_device_is_a_conflict_not_a_replacement() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    session(&mut a2, &mut a1);
    let _ = a2.pq_secret().unwrap();
    let genuine = announcement(&mut a1, true);
    deliver(&mut a2, &a1.local().unwrap(), &genuine).await;
    let ik = a1.store.identity_key();
    let anchored = a2.pq_anchor(&ik).unwrap();

    let forged = PqSecret::generate();
    let bind = a1.store.sign_pq_bind(&forged, "alice").unwrap(); // an EC half alone carries no weight
    deliver(&mut a2, &a1.local().unwrap(), &Content::PqIdentity { pq_public: forged.public().as_bytes().to_vec(), bind, flags: pq::PQF_PREKEYS }).await;
    assert_eq!(a2.pq_anchor(&ik), Some(anchored), "the anchor is not replaced");
    assert!(a2.pq_conflict(&ik).is_some());
    assert_eq!(a2.contact_pq_trust("alice"), PqTrust::Mismatch);

}

/// A bare id in a host listing has no binding: it never records a conflict, never changes an
/// anchor, and so cannot be used to have a verified key dropped.
#[tokio::test]
async fn a_listing_never_records_a_conflict_or_touches_an_anchor() {
    let mock = mock();
    let (mut b1, mut b2) = siblings(&mock);
    session(&mut b2, &mut b1);
    let _ = b2.pq_secret().unwrap();
    let genuine = announcement(&mut b1, true);
    deliver(&mut b2, &b1.local().unwrap(), &genuine).await;
    let ik = b1.store.identity_key();
    let key = b2.pq_anchor(&ik).unwrap();
    b2.pq_mark_verified("alice", &[cpq::DeviceKeys { ec_identity_key: ik.clone(), pq: Some(key.clone()) }]).unwrap();
    assert_eq!(b2.pq.anchors.anchors[&ik].source, pq::AnchorSource::Verified);
    b2.pq_note_listed("alice", &ik, Some(&PqSecret::generate().public().id_hex()));
    assert!(b2.pq.anchors.anchors.values().all(|a| a.conflict.is_none()));
    assert_eq!(b2.pq_forget_conflicts("alice"), 0);
    assert_eq!(b2.pq_anchor(&ik), Some(key));
    assert_eq!(b2.pq.anchors.anchors[&ik].source, pq::AnchorSource::Verified);
    assert_eq!(b2.contact_pq_trust("alice"), PqTrust::Verified);
}

/// Accepting a changed key never silently drops a Verified anchor: a bound key that arrived
/// with only first-use strength stays a conflict until the v3 number is compared again, and
/// comparing the number that covers the new key replaces it. A non-verified anchor is replaced
/// by the offered key on acceptance.
#[tokio::test]
async fn accepting_a_changed_key_keeps_a_verified_anchor_until_the_number_is_compared() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let ik = a1.store.identity_key();
    let old = PqSecret::generate().public();
    let _ = anchor(&mut a2, "alice", &ik, &old, pq::AnchorSource::Verified, 0);
    let new = a1.pq_public().unwrap();
    // The new key, bound, from the host (first-use strength).
    assert_eq!(a2.pq_anchor_key("alice", &ik, &new, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::Conflict);
    assert_eq!(a2.pq_forget_conflicts("alice"), 1, "still needs the safety number");
    assert_eq!(a2.pq_anchor(&ik), Some(old.clone()));
    assert_eq!(a2.contact_pq_trust("alice"), PqTrust::Mismatch);
    // The v3 number now covers the offered key; comparing it replaces the anchor.
    assert_eq!(a2.pq_device_keys(std::slice::from_ref(&ik))[0].pq, Some(new.clone()));
    a2.pq_mark_verified("alice", &[cpq::DeviceKeys { ec_identity_key: ik.clone(), pq: Some(new.clone()) }]).unwrap();
    assert_eq!(a2.pq_anchor(&ik), Some(new.clone()));
    assert_eq!(a2.pq.anchors.anchors[&ik].source, pq::AnchorSource::Verified);
    assert!(a2.pq.anchors.anchors.values().all(|a| a.conflict.is_none()));

    // Not verified: acceptance takes the offered key (capped at its own strength).
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut b1, mut b2) = siblings(&mock);
    let ik = b1.store.identity_key();
    let _ = anchor(&mut b2, "alice", &ik, &old, pq::AnchorSource::Session, 0);
    let new = b1.pq_public().unwrap();
    assert_eq!(b2.pq_anchor_key("alice", &ik, &new, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::Conflict);
    assert_eq!(b2.pq_forget_conflicts("alice"), 0);
    assert_eq!(b2.pq_anchor(&ik), Some(new));
    assert_eq!(b2.pq.anchors.anchors[&ik].source, pq::AnchorSource::Directory);
}

/// A stronger source replaces a first-use anchor instead of being held as a conflict.
#[test]
fn a_stronger_source_replaces_a_first_use_anchor() {
    let mock = mock();
    let (a1, mut a2) = siblings(&mock);
    let ik = a1.store.identity_key();
    let (tofu, real) = (PqSecret::generate().public(), PqSecret::generate().public());
    let _ = anchor(&mut a2, "alice", &ik, &tofu, pq::AnchorSource::Directory, pq::PQF_PREKEYS);
    assert_eq!(a2.pq_anchor_key("alice", &ik, &real, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::Conflict, "same strength: no");
    assert_eq!(a2.pq_anchor_key("alice", &ik, &real, pq::AnchorSource::Code, 0), pq::AnchorOutcome::Replaced);
    assert_eq!(a2.pq_anchor(&ik), Some(real.clone()));
    assert!(a2.pq.anchors.anchors.values().all(|a| a.conflict.is_none()));
    // But never a Session (or stronger) anchor.
    let other = PqSecret::generate().public();
    assert_eq!(a2.pq_anchor_key("alice", &ik, &other, pq::AnchorSource::Verified, 0), pq::AnchorOutcome::Conflict);
    assert_eq!(a2.pq_anchor(&ik), Some(real));
}

#[tokio::test]
async fn a_binding_that_does_not_verify_or_names_another_account_is_ignored() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    session(&mut a2, &mut a1);
    let secret = a1.pq_secret().unwrap();
    let other_account = a1.store.sign_pq_bind(&secret, "mallory").unwrap();
    deliver(&mut a2, &a1.local().unwrap(), &Content::PqIdentity { pq_public: secret.public().as_bytes().to_vec(), bind: other_account, flags: pq::PQF_PREKEYS }).await;
    assert!(a2.pq_anchor(&a1.store.identity_key()).is_none());
    // A binding by ANOTHER EC key for this PQ key.
    let stranger = SignalStore::generate();
    let bind = stranger.sign_pq_bind(&secret, "alice").unwrap();
    deliver(&mut a2, &a1.local().unwrap(), &Content::PqIdentity { pq_public: secret.public().as_bytes().to_vec(), bind, flags: pq::PQF_PREKEYS }).await;
    assert!(a2.pq_anchor(&a1.store.identity_key()).is_none());
    // No session with the sender at all: ignored.
    let (mut c1, mut c2) = siblings(&mock);
    let content = announcement(&mut c1, true);
    deliver(&mut c2, &c1.local().unwrap(), &content).await;
    assert!(c2.pq_anchor(&c1.store.identity_key()).is_none());
}

/// A bundle as the host would serve it for `e`, with or without PQ co-signatures.
fn bundle_json(e: &mut Engine, cosigned: bool, one_time: bool) -> serde_json::Value {
    let spk = e.store.generate_signed_prekey().unwrap();
    let (kyber, last_resort) = if one_time { (e.store.generate_one_time_kyber(3).unwrap(), false) } else { (vec![e.store.generate_last_resort_kyber().unwrap()], true) };
    let mut v = serde_json::json!({
        "identity_key": B64.encode(e.store.identity_key()),
        "signed_prekey": { "id": spk.id, "public": B64.encode(&spk.public), "signature": B64.encode(&spk.signature) },
        "kyber_prekey": { "id": kyber[1 % kyber.len()].id, "public": B64.encode(&kyber[1 % kyber.len()].public), "signature": B64.encode(&kyber[1 % kyber.len()].signature) },
        "kyber_last_resort": last_resort,
    });
    if !cosigned {
        return v;
    }
    v["signed_prekey"]["pq_signature"] = serde_json::json!(e.pq_cosign_b64(&spk.public).unwrap());
    if last_resort {
        v["kyber_prekey"]["pq_signature"] = serde_json::json!(e.pq_cosign_b64(&kyber[0].public).unwrap());
    } else {
        let leaves: Vec<[u8; 32]> = kyber.iter().map(|k| cpq::kyber_leaf(k.id, &k.public)).collect();
        let root = cpq::kyber_batch_root(&leaves).unwrap();
        v["kyber_batch"] = serde_json::json!({ "root": B64.encode(root), "count": 3, "pq_signature": e.pq_cosign_b64(&cpq::kyber_batch_message(&root, 3)).unwrap() });
        v["kyber_prekey"]["pq_index"] = serde_json::json!(1);
        v["kyber_prekey"]["pq_path"] = serde_json::json!(cpq::kyber_batch_path(&leaves, 1).unwrap().iter().map(|h| B64.encode(h)).collect::<Vec<_>>());
    }
    v
}

/// Once a device's PQ key is anchored (and it said its prekeys are co-signed), an EC-only or
/// wrongly co-signed bundle for it is refused: the host cannot hand out a Kyber key of its own.
#[tokio::test]
async fn prekey_bundles_of_an_anchored_device_need_valid_pq_cosignatures() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let _ = a1.pq_secret().unwrap();
    let (peer, pin) = (a1.local().unwrap(), a1.store.identity_key());

    // Not anchored, classical bundle: allowed (classical), not PQ-verified.
    assert!(!a2.pq_check_bundle(&peer, &pin, &bundle_json(&mut a1, false, false)).unwrap());

    let pk = a1.pq_public().unwrap();
    assert_eq!(a2.pq_anchor_key("alice", &pin, &pk, pq::AnchorSource::Session, pq::PQF_PREKEYS), pq::AnchorOutcome::New);
    assert!(a2.pq_check_bundle(&peer, &pin, &bundle_json(&mut a1, true, false)).unwrap(), "last-resort, co-signed");
    assert!(a2.pq_check_bundle(&peer, &pin, &bundle_json(&mut a1, true, true)).unwrap(), "one-time in a co-signed batch");
    assert!(a2.pq_check_bundle(&peer, &pin, &bundle_json(&mut a1, false, false)).is_err(), "EC-only: a downgrade");

    // Co-signed by a key that is not the anchored one (the host's own ML-DSA key).
    let mut forged = bundle_json(&mut a1, true, false);
    let stranger = PqSecret::generate();
    let spk = B64.decode(forged["signed_prekey"]["public"].as_str().unwrap()).unwrap();
    forged["signed_prekey"]["pq_signature"] = serde_json::json!(B64.encode(stranger.cosign(&spk, &pin)));
    assert!(a2.pq_check_bundle(&peer, &pin, &forged).is_err());
    // The Kyber key swapped for another under the genuine signed-prekey co-signature.
    let mut swapped = bundle_json(&mut a1, true, false);
    let other = bundle_json(&mut a1, true, false);
    swapped["kyber_prekey"]["public"] = other["signed_prekey"]["public"].clone();
    assert!(a2.pq_check_bundle(&peer, &pin, &swapped).is_err());
    // A one-time key outside its batch (wrong index).
    let mut moved = bundle_json(&mut a1, true, true);
    moved["kyber_prekey"]["pq_index"] = serde_json::json!(2);
    assert!(a2.pq_check_bundle(&peer, &pin, &moved).is_err());
    // A bundle offering a PQ key other than the anchored one.
    let mut offered = bundle_json(&mut a1, true, false);
    let s = SignalStore::from_bytes(&a1.store.to_bytes()).unwrap();
    offered["pq_public"] = serde_json::json!(B64.encode(stranger.public().as_bytes()));
    offered["pq_bind"] = serde_json::json!(B64.encode(s.sign_pq_bind(&stranger, "alice").unwrap()));
    assert!(matches!(a2.pq_check_bundle(&peer, &pin, &offered), Err(EngineError::IdentityChanged(_))));
}

/// A bundle carrying the device's PQ key is TOFU-anchored (`Directory`) when nothing is anchored,
/// and its co-signatures are then required.
#[tokio::test]
async fn a_bundle_with_a_pq_key_anchors_it_on_first_use() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let secret = a1.pq_secret().unwrap();
    let (peer, pin) = (a1.local().unwrap(), a1.store.identity_key());
    let mut v = bundle_json(&mut a1, true, false);
    v["pq_public"] = serde_json::json!(B64.encode(secret.public().as_bytes()));
    v["pq_bind"] = serde_json::json!(B64.encode(a1.store.sign_pq_bind(&secret, "alice").unwrap()));
    // Taken on first use, but a key first seen in this very response does not make the
    // session PQ-verified (nothing for `pq_note_initiated`).
    assert!(!a2.pq_check_bundle(&peer, &pin, &v).unwrap());
    assert_eq!(a2.pq.anchors.anchors[&pin].source, pq::AnchorSource::Directory);
    assert_eq!(a2.pq.anchors.anchors[&pin].flags, pq::PQF_PREKEYS);
    // And later bundles under that first-use anchor still do not count as verified.
    assert!(!a2.pq_check_bundle(&peer, &pin, &v).unwrap());
    let mut stripped = bundle_json(&mut a1, false, false);
    stripped["pq_public"] = v["pq_public"].clone();
    stripped["pq_bind"] = v["pq_bind"].clone();
    assert!(a2.pq_check_bundle(&peer, &pin, &stripped).is_err());
    // A listing that names another key: the bundle is refused before anything is anchored.
    let (mut b1, mut b2) = siblings(&mock);
    let s = b1.pq_secret().unwrap();
    let pin = b1.store.identity_key();
    b2.pq_note_listed("alice", &pin, Some(&PqSecret::generate().public().id_hex()));
    let mut v = bundle_json(&mut b1, true, false);
    v["pq_public"] = serde_json::json!(B64.encode(s.public().as_bytes()));
    v["pq_bind"] = serde_json::json!(B64.encode(b1.store.sign_pq_bind(&s, "alice").unwrap()));
    assert!(b2.pq_check_bundle(&b1.local().unwrap(), &pin, &v).is_err());
    assert!(b2.pq_anchor(&pin).is_none());
}

#[tokio::test]
async fn uploads_carry_cosignatures_that_verify() {
    let mock = mock();
    let mut e = key_holder(&mock, "a1", [9u8; 32]);
    let (body, _) = e.key_upload_body().unwrap();
    let pk = PqPublic::decode(&B64.decode(body["pq_public"].as_str().unwrap()).unwrap()).unwrap();
    let ik = e.store.identity_key();
    assert!(pk.verify_bind("alice", &ik, &B64.decode(body["pq_bind"].as_str().unwrap()).unwrap()));
    let b = |v: &serde_json::Value| B64.decode(v.as_str().unwrap()).unwrap();
    assert!(pk.verify_cosign(&b(&body["signed_prekey"]["public"]), &ik, &b(&body["signed_prekey"]["pq_signature"])));
    assert!(pk.verify_cosign(&b(&body["last_resort_kyber_prekey"]["public"]), &ik, &b(&body["last_resort_kyber_prekey"]["pq_signature"])));
    let root: [u8; 32] = b(&body["kyber_batch"]["root"]).try_into().unwrap();
    let count = body["kyber_batch"]["count"].as_u64().unwrap() as u32;
    assert!(pk.verify_cosign(&cpq::kyber_batch_message(&root, count), &ik, &b(&body["kyber_batch"]["pq_signature"])));
    for k in body["one_time_kyber_prekeys"].as_array().unwrap() {
        let path: Vec<[u8; 32]> = k["pq_path"].as_array().unwrap().iter().map(|h| b(h).try_into().unwrap()).collect();
        let leaf = cpq::kyber_leaf(k["id"].as_u64().unwrap() as u32, &b(&k["public"]));
        assert!(cpq::verify_kyber_batch_path(&root, count, k["pq_index"].as_u64().unwrap() as u32, &leaf, &path));
    }
    // A device without a PQ identity uploads exactly what it did before.
    let mut plain = serde_json::json!({ "signed_prekey": { "public": B64.encode([1u8; 33]) } });
    let fresh = mock.engine("bob", "b1");
    let mut fresh = fresh;
    fresh.pq_sign_prekeys(&mut plain);
    assert!(plain["signed_prekey"].get("pq_signature").is_none());
}

#[tokio::test]
async fn the_pq_identity_and_anchors_survive_a_restart_and_a_backup() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    session(&mut a2, &mut a1);
    let _ = a2.pq_secret().unwrap();
    let content = announcement(&mut a1, true);
    deliver(&mut a2, &a1.local().unwrap(), &content).await;
    let (status, ik) = (a2.pq_status(), a1.store.identity_key());
    assert!(status.enrolled && status.pq_id_hex.len() == 64);

    let mut again = mock.engine("alice", "a2");
    assert!(!matches!(again.load_state(&a2.export_state()), LoadOutcome::Unreadable));
    assert_eq!(again.pq_status(), status);
    assert_eq!(again.pq_anchor(&ik), a2.pq_anchor(&ik));
    assert_eq!(again.pq.id.pre_pq_sessions, a2.pq.id.pre_pq_sessions);

    // The key backup carries the identity and the anchors; the host must be told again.
    let mut restored = mock.engine("alice", "a2");
    restored.apply_backup_ext(&a2.backup_ext());
    assert_eq!(restored.pq_status().pq_id_hex, status.pq_id_hex);
    assert!(!restored.pq_status().server_has_key);
    assert_eq!(restored.pq_anchor(&ik), a2.pq_anchor(&ik));

    // A state from before PQ identity loads with none (made at the next maintenance).
    let old = mock.engine("alice", "a9");
    let mut loaded = mock.engine("alice", "a9");
    let _ = loaded.load_state(&old.export_state());
    assert!(!loaded.pq_status().enrolled);
}

#[tokio::test]
async fn our_own_pq_ack_is_recorded_only_for_our_current_key() {
    let mock = mock();
    let (mut a1, a2) = siblings(&mock);
    let id = a1.pq_public().unwrap().id();
    let l2 = a2.local().unwrap();
    deliver(&mut a1, &l2, &Content::PqAck { pq_id: [7; 32], flags: pq::PQF_PREKEYS }).await;
    assert!(a1.pq.id.acked.is_empty());
    deliver(&mut a1, &l2, &Content::PqAck { pq_id: id, flags: pq::PQF_PREKEYS }).await;
    assert_eq!(a1.pq.id.acked.get(&l2.name().unwrap()), Some(&pq::PQF_PREKEYS));
}

fn statement(device: &str) -> skwod_crypto::link::OwnerStatement {
    skwod_crypto::link::OwnerStatement {
        v: 1,
        kind: skwod_crypto::link::STATEMENT_RETENTION.to_string(),
        server_id: "srv".into(),
        object: String::new(),
        body: "{}".into(),
        seq: 1,
        at: 1,
        device_id: device.into(),
    }
}

/// Mixed versions: a record from a signer without a PQ key (an older build) is taken on its EC
/// signature; once the signer's PQ key is anchored from a session, an EC-only record, a PQ half
/// by another key or over another message is refused, and only both halves together count.
#[tokio::test]
async fn signed_records_need_both_halves_once_the_signer_is_anchored() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let ik = a1.store.identity_key();
    let none = serde_json::json!({});
    // A record from a signer with no anchor at all: accepted (classical), not remembered.
    let mut unanchored = statement("a1");
    unanchored.seq = 8;
    let unanchored_ec = a1.store.sign_owner_statement(&unanchored).unwrap();
    assert!(a2.pq_statement_ok(&unanchored, &ik, &unanchored_ec, &none));
    // First use from the host: a record accepted EC-only now is remembered for this signer.
    let key = a1.pq_public().unwrap();
    let _ = anchor(&mut a2, "alice", &ik, &key, pq::AnchorSource::Directory, 0);
    let mut early = statement("a1");
    early.seq = 9;
    let early_ec = a1.store.sign_owner_statement(&early).unwrap();
    assert!(a2.pq_statement_ok(&early, &ik, &early_ec, &none));

    // a1 announces on a pre-existing session: anchored at Session strength.
    session(&mut a2, &mut a1);
    let _ = a2.pq_secret().unwrap();
    let content = announcement(&mut a1, true);
    deliver(&mut a2, &a1.local().unwrap(), &content).await;
    assert_eq!(a2.pq.anchors.anchors[&ik].source, pq::AnchorSource::Session);

    // The record taken under the first-use anchor stays valid; the unremembered one and one
    // first seen now with only an EC half are refused, whatever the signer says about itself.
    assert!(a2.pq_statement_ok(&early, &ik, &early_ec, &none));
    assert!(!a2.pq_statement_ok(&unanchored, &ik, &unanchored_ec, &none));
    let st = statement("a1");
    let ec = a1.store.sign_owner_statement(&st).unwrap();
    assert!(!a2.pq_statement_ok(&st, &ik, &ec, &none));
    // A PQ half by some other key: refused.
    let other = PqSecret::generate();
    let forged = serde_json::json!({ "pq_signature": B64.encode(other.cosign(&st.message(), &ik)) });
    assert!(!a2.pq_statement_ok(&st, &ik, &ec, &forged));
    // A genuine PQ half over a different record: refused.
    let mut st2 = statement("a1");
    st2.seq = 2;
    let wrong = serde_json::json!({ "pq_signature": a1.pq_cosign_b64(&st2.message()).unwrap() });
    assert!(!a2.pq_statement_ok(&st, &ik, &ec, &wrong));
    // Both halves: accepted. A bad EC half with a good PQ half: refused.
    let good = serde_json::json!({ "pq_signature": a1.pq_cosign_b64(&st.message()).unwrap() });
    assert!(a2.pq_statement_ok(&st, &ik, &ec, &good));
    let mut bad_ec = ec.clone();
    bad_ec[0] ^= 1;
    assert!(!a2.pq_statement_ok(&st, &ik, &bad_ec, &good));
}

/// A first-use (directory) anchor keeps old EC-only records valid (they were signed before the
/// signer had a PQ key), but a PQ half that is present must verify.
#[tokio::test]
async fn a_directory_anchor_checks_a_present_pq_half_and_tolerates_an_absent_one() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let ik = a1.store.identity_key();
    let _ = a2.pq_secret().unwrap();
    session(&mut a2, &mut a1);
    let content = announcement(&mut a1, false);
    deliver(&mut a2, &a1.local().unwrap(), &content).await;
    assert_eq!(a2.pq.anchors.anchors[&ik].source, pq::AnchorSource::Directory);
    let st = statement("a1");
    let ec = a1.store.sign_owner_statement(&st).unwrap();
    assert!(a2.pq_statement_ok(&st, &ik, &ec, &serde_json::json!({})));
    let forged = serde_json::json!({ "pq_signature": B64.encode(PqSecret::generate().cosign(&st.message(), &ik)) });
    assert!(!a2.pq_statement_ok(&st, &ik, &ec, &forged));
}

/// A record claiming to be ours needs our PQ half once this device has its PQ key, unless this
/// device took exactly that record before it had a PQ identity.
#[tokio::test]
async fn a_record_claiming_to_be_ours_needs_our_pq_half() {
    let mock = mock();
    let (mut a1, _a2) = siblings(&mock);
    let ik = a1.store.identity_key();
    let mut early = statement("a1");
    early.seq = 5;
    let early_ec = a1.store.sign_owner_statement(&early).unwrap();
    assert!(a1.pq_statement_ok(&early, &ik, &early_ec, &serde_json::json!({})));
    let _ = a1.pq_secret().unwrap();
    assert!(a1.pq_statement_ok(&early, &ik, &early_ec, &serde_json::json!({})), "taken before");
    let st = statement("a1");
    let ec = a1.store.sign_owner_statement(&st).unwrap();
    assert!(!a1.pq_statement_ok(&st, &ik, &ec, &serde_json::json!({})));
    let good = serde_json::json!({ "pq_signature": a1.pq_cosign_b64(&st.message()).unwrap() });
    assert!(a1.pq_statement_ok(&st, &ik, &ec, &good));
}

/// Records remembered before a signer was strongly anchored survive a restart and a backup;
/// flags declared for an EC identity key only grow (a weaker announcement does not clear them).
#[tokio::test]
async fn remembered_records_persist_and_flags_only_grow() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let ik = a1.store.identity_key();
    let st = statement("a1");
    let ec = a1.store.sign_owner_statement(&st).unwrap();
    let key = a1.pq_public().unwrap();
    let _ = anchor(&mut a2, "alice", &ik, &key, pq::AnchorSource::Directory, 0);
    assert!(a2.pq_statement_ok(&st, &ik, &ec, &serde_json::json!({})));
    session(&mut a2, &mut a1);
    let _ = a2.pq_secret().unwrap();
    let strong = announcement(&mut a1, true);
    deliver(&mut a2, &a1.local().unwrap(), &strong).await;
    let weaker = announcement(&mut a1, false);
    deliver(&mut a2, &a1.local().unwrap(), &weaker).await;
    assert_eq!(a2.pq.anchors.anchors[&ik].flags, pq::PQF_PREKEYS);

    // Restart: the remembered record still counts, a new EC-only one does not.
    let mut again = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(again.load_state(&a2.export_state()), LoadOutcome::Restored);
    assert!(again.pq_statement_ok(&st, &ik, &ec, &serde_json::json!({})));
    let mut other = statement("a1");
    other.seq = 3;
    let other_ec = a1.store.sign_owner_statement(&other).unwrap();
    assert!(!again.pq_statement_ok(&other, &ik, &other_ec, &serde_json::json!({})));
    // Folded at maintenance and carried in the backup.
    a2.pq_fold_legacy();
    let mut restored = engine("alice", "a2");
    restored.apply_backup_ext(&a2.backup_ext());
    assert!(restored.pq.anchors.legacy.get(&ik).is_some_and(|s| s.contains_key(&cpq::record_hash(&ik, &st.message()))));
}

/// The remembered set is per signer and bounded per signer: flooding one signer's set evicts
/// only that signer's oldest entries, never another's, and a strongly anchored signer's set
/// is never evicted. A signer without any anchor gets nothing remembered.
#[test]
fn the_remembered_set_is_per_signer_and_bounded() {
    let mock = mock();
    let (a1, mut a2) = siblings(&mock);
    let (ik, other) = (a1.store.identity_key(), SignalStore::generate().identity_key());
    let none = SignalStore::generate().identity_key();
    let _ = anchor(&mut a2, "alice", &ik, &PqSecret::generate().public(), pq::AnchorSource::Directory, 0);
    let _ = anchor(&mut a2, "bob", &other, &PqSecret::generate().public(), pq::AnchorSource::Session, 0);
    let keep = cpq::record_hash(&other, b"kept");
    a2.pq.anchors.legacy.entry(other.clone()).or_default().insert(keep, 1);
    for i in 0..600u32 {
        assert!(a2.pq_accepts(true, &ik, &i.to_be_bytes(), None));
        assert!(a2.pq_accepts(true, &none, &i.to_be_bytes(), None));
    }
    a2.pq_fold_legacy();
    assert!(a2.pq.anchors.legacy[&ik].len() <= 512);
    assert!(a2.pq.anchors.legacy[&other].contains_key(&keep));
    assert!(!a2.pq.anchors.legacy.contains_key(&none), "no anchor, nothing remembered");
}

/// Remove `tag` sections with exactly `body` from a blob (a state or backup as an older build
/// wrote it, without PQ sections).
fn strip_section(blob: &[u8], tag: u8, body: &[u8]) -> Vec<u8> {
    let mut needle = vec![tag];
    needle.extend_from_slice(&(body.len() as u32).to_le_bytes());
    needle.extend_from_slice(body);
    let at = blob.windows(needle.len()).position(|w| w == needle.as_slice()).expect("section present");
    [&blob[..at], &blob[at + needle.len()..]].concat()
}

/// A present PQ section that does not decode (corrupt, an unknown layout, or the bare version
/// byte of an earlier commit) is never defaulted and never fails the load: it is kept byte for
/// byte, that part of PQ is off (no new trust, no new identity), and everything else loads.
#[tokio::test]
async fn an_unreadable_pq_section_switches_pq_off_and_keeps_everything_else() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    session(&mut a2, &mut a1);
    let _ = a2.pq_secret().unwrap();
    let content = announcement(&mut a1, true);
    deliver(&mut a2, &a1.local().unwrap(), &content).await;
    let good = a2.pq.export_anchors();
    assert_eq!(&good[..4], b"SPQ\x02");
    let st = pq::PqState::import(None, Some(&good));
    assert!(st.anchors_raw.is_none() && !st.anchors.anchors.is_empty());
    for bad in [[&[1u8][..], &good[4..]].concat(), [&b"SPQ\x03"[..], &good[4..]].concat(), good[..good.len() / 2].to_vec(), Vec::new()] {
        let st = pq::PqState::import(Some(&bad), Some(&bad));
        assert_eq!(st.anchors_raw.as_deref(), Some(bad.as_slice()));
        assert_eq!(st.identity_raw.as_deref(), Some(bad.as_slice()));
        assert_eq!(st.export_anchors(), bad, "written back as it was");
    }

    // A state whose anchors section is damaged loads with its identity, sessions and siblings.
    let identity_body = a2.pq.export_identity();
    let state = a2.export_state();
    let broken = strip_section(&state, pq::SECTION_PQ_ANCHORS, &good);
    let mut broken_with = broken.clone();
    accounts::write_section(&mut broken_with, pq::SECTION_PQ_ANCHORS, b"SPQ\x09garbage");
    let mut e = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(e.load_state(&broken_with), LoadOutcome::Restored);
    assert_eq!(e.store.identity_key(), a2.store.identity_key());
    assert_eq!(e.siblings, a2.siblings);
    assert!(e.store.has_session_with(&a1.local().unwrap(), &a1.store.identity_key()));
    assert!(e.pq_status().unreadable);
    let ik = a1.store.identity_key();
    assert_eq!(e.pq_anchor_key("alice", &ik, &PqSecret::generate().public(), pq::AnchorSource::Verified, 0), pq::AnchorOutcome::Refused);
    assert!(e.pq.anchors.anchors.is_empty(), "nothing newly trusted");
    assert_eq!(e.pq.export_anchors(), b"SPQ\x09garbage".to_vec());
    // Fail closed: nothing EC-only from a device that may have been anchored (a sibling here),
    // also through the older-host link rule; a never-seen signer is unaffected.
    e.pq.id.server_has_key = false;
    assert!(!e.pq_accepts(true, &ik, b"record", None));
    assert!(!e.pq_link_accepts(true, &ik, b"link", None));
    let stranger = SignalStore::generate().identity_key();
    assert!(e.pq_accepts(true, &stranger, b"record", None));
    // New devices and key changes are refused with a clear error.
    let refused = |r: Result<(), EngineError>| matches!(r, Err(EngineError::Protocol(m)) if m == pq::PQ_UNREADABLE);
    assert!(refused(e.approve_link("ABCD-EFGH").await.map(|_| ())));
    assert!(refused(e.approve_pair("ABCD-EFGH", "req", &stranger).await));
    assert!(refused(e.confirm_restored_sibling("a1").await));
    // The repair: anchors set aside, and records are judged as for a new device again.
    e.pq_reset_unreadable();
    assert!(!e.pq_status().unreadable);
    assert!(e.pq_accepts(true, &ik, b"record", None));
    // A damaged identity section: no new PQ identity is made over it.
    let mut bad_id = strip_section(&state, pq::SECTION_PQ_IDENTITY, &identity_body);
    accounts::write_section(&mut bad_id, pq::SECTION_PQ_IDENTITY, &[0xff; 8]);
    let mut f = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(f.load_state(&bad_id), LoadOutcome::Restored);
    assert!(f.pq_secret().is_none() && f.pq_public().is_none() && f.pq_status().unreadable);
    assert!(f.key_upload_body().is_ok(), "registration and re-keys still work, classically");
    assert!(f.pq_enroll().await.is_err());
    // A backup with a damaged PQ section is refused before anything on this device changes.
    let backup = a2.export_backup();
    let mut bad = strip_section(&backup, pq::SECTION_PQ_ANCHORS, &a2.pq.export_anchors());
    accounts::write_section(&mut bad, pq::SECTION_PQ_ANCHORS, b"SPQ\x09garbage");
    let mut target = engine("alice", "a3");
    let before = target.export_state();
    let r = target.restore_backup(&bad, None, None).await;
    assert!(matches!(r, Err(EngineError::Protocol(m)) if m == pq::PQ_BACKUP_UNREADABLE), "{r:?}");
    assert_eq!(target.export_state(), before, "nothing replaced");
    // A device whose own identity section is damaged carries it as it is in its backups.
    let mut carried = Vec::new();
    f.pq_backup_sections(&mut carried);
    assert!(!Engine::pq_backup_readable(&carried));
}

/// A state and a backup as the current release writes them (no PQ sections at all) load
/// with nothing lost and PQ simply not set up yet.
#[tokio::test]
async fn a_state_and_backup_without_pq_sections_load_unchanged() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    session(&mut a2, &mut a1);
    // As the release build writes it: the same blob minus the two PQ sections.
    let state = a2.export_state();
    let state = strip_section(&state, pq::SECTION_PQ_IDENTITY, &a2.pq.export_identity());
    let state = strip_section(&state, pq::SECTION_PQ_ANCHORS, &a2.pq.export_anchors());
    let mut e = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(e.load_state(&state), LoadOutcome::Restored);
    assert_eq!(e.store.identity_key(), a2.store.identity_key());
    assert_eq!((e.user_id.clone(), e.device_id.clone()), (a2.user_id.clone(), a2.device_id.clone()));
    assert_eq!(e.siblings, a2.siblings);
    assert!(e.store.has_session_with(&a1.local().unwrap(), &a1.store.identity_key()));
    let st = e.pq_status();
    assert!(!st.enrolled && !st.unreadable);
    assert!(e.pq_public().is_some(), "made at the next maintenance");
    // Its re-export carries everything the release blob had.
    let mut again = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(again.load_state(&e.export_state()), LoadOutcome::Restored);
    assert_eq!(again.siblings, a2.siblings);

    // The backup tail as the release writes it.
    let mut pq_only = Vec::new();
    a2.pq_backup_sections(&mut pq_only);
    let mut ext = a2.backup_ext();
    for (tag, body) in accounts::read_sections(&pq_only).unwrap() {
        ext = strip_section(&ext, tag, body);
    }
    let mut restored = engine("alice", "a2");
    restored.apply_backup_ext(&ext);
    assert_eq!(restored.contacts.len(), a2.contacts.len());
    assert!(!restored.pq_status().unreadable && restored.pq.id.seed.is_none());
}

/// Flags carried by an EC identity key survive conflicts, acceptance and verification; a
/// conflicting bundle whose co-signatures verify under the offered key records PQF_PREKEYS.
#[tokio::test]
async fn downgrade_flags_survive_conflicts_acceptance_and_verification() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let (peer, pin) = (a1.local().unwrap(), a1.store.identity_key());
    let old = PqSecret::generate().public();
    let _ = anchor(&mut a2, "alice", &pin, &old, pq::AnchorSource::Session, pq::PQF_PREKEYS);
    // a1's real key arrives in a co-signed bundle: a conflict that records PQF_PREKEYS.
    let secret = a1.pq_secret().unwrap();
    let mut v = bundle_json(&mut a1, true, false);
    v["pq_public"] = serde_json::json!(B64.encode(secret.public().as_bytes()));
    v["pq_bind"] = serde_json::json!(B64.encode(a1.store.sign_pq_bind(&secret, "alice").unwrap()));
    assert!(matches!(a2.pq_check_bundle(&peer, &pin, &v), Err(EngineError::IdentityChanged(_))));
    assert_eq!(a2.pq_conflict(&pin).unwrap().flags, pq::PQF_PREKEYS);
    // Accepted: the new anchor keeps PQF_PREKEYS, so an EC-only bundle is still refused.
    assert_eq!(a2.pq_forget_conflicts("alice"), 0);
    assert_eq!(a2.pq_anchor(&pin), Some(secret.public()));
    assert_eq!(a2.pq.anchors.anchors[&pin].flags & pq::PQF_PREKEYS, pq::PQF_PREKEYS);
    assert!(a2.pq_check_bundle(&peer, &pin, &bundle_json(&mut a1, false, false)).is_err());

    // Verification over a conflict keeps the old anchor's flags too.
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (b1, mut b2) = siblings(&mock);
    let ik = b1.store.identity_key();
    let _ = anchor(&mut b2, "alice", &ik, &old, pq::AnchorSource::Verified, pq::PQF_PREKEYS);
    let new = PqSecret::generate().public();
    let _ = anchor(&mut b2, "alice", &ik, &new, pq::AnchorSource::Directory, 0);
    b2.pq_mark_verified("alice", &[cpq::DeviceKeys { ec_identity_key: ik.clone(), pq: Some(new.clone()) }]).unwrap();
    assert_eq!(b2.pq_anchor(&ik), Some(new.clone()));
    assert_eq!(b2.pq.anchors.anchors[&ik].flags, pq::PQF_PREKEYS);
    // A Directory anchor replaced by a stronger source keeps its flags.
    let mut c = engine("carol", "c1");
    let _ = anchor(&mut c, "alice", &ik, &old, pq::AnchorSource::Directory, pq::PQF_PREKEYS);
    assert_eq!(anchor(&mut c, "alice", &ik, &new, pq::AnchorSource::Code, 0), pq::AnchorOutcome::Replaced);
    assert_eq!(c.pq.anchors.anchors[&ik].flags, pq::PQF_PREKEYS);
}

/// The v3 safety number: offered only once every device on both sides has a PQ key; it is the
/// number the other side computes; confirming it makes their keys Verified and the contact
/// verified; the v3 QR matches only the other side's own code.
#[tokio::test]
async fn the_v3_safety_number_needs_every_pq_key_and_verifies_them() {
    let b1 = SignalStore::generate();
    let row = dir_row("bob", "b1", &b1.identity_key(), None);
    let mock = Mock::start(move |_, path| match path {
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "user_id": "bob", "devices": [row.clone()] })),
        _ => (200, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    assert_eq!(me.safety_number_v3("bob").await.unwrap(), None, "nobody has a PQ key yet");
    let mine = me.pq_public().unwrap();
    assert_eq!(me.safety_number_v3("bob").await.unwrap(), None, "bob's device is classical");
    let bob_pq = PqSecret::generate();
    let _ = anchor(&mut me, "bob", &b1.identity_key(), &bob_pq.public(), pq::AnchorSource::Session, 0);
    let here = me.safety_number_v3("bob").await.unwrap().expect("both sides post-quantum");

    // What Bob's device computes: his device and key, and mine.
    let theirs = [cpq::DeviceKeys { ec_identity_key: b1.identity_key(), pq: Some(bob_pq.public()) }];
    let ours = [cpq::DeviceKeys { ec_identity_key: me.store.identity_key(), pq: Some(mine) }];
    let (b, m) = cpq::account_fingerprints_v3("bob", &theirs, "me", &ours).unwrap();
    assert_eq!(here, if b <= m { format!("{b}{m}") } else { format!("{m}{b}") });
    // Bob's QR (his half first) matches here; my own QR does not.
    assert_eq!(me.check_safety_qr_v3("bob", &cpq::safety_qr_payload_v3(&b, &m)).await.unwrap(), Some(here.clone()));
    let own = me.safety_qr_v3("bob").await.unwrap().unwrap();
    assert!(me.check_safety_qr_v3("bob", &own).await.is_err());

    // A wrong number changes nothing; the right one verifies.
    assert!(me.verify_contact_v3("bob", &"1".repeat(60)).await.is_err());
    assert_eq!(me.contact_pq_trust("bob"), PqTrust::NotVerified);
    me.verify_contact_v3("bob", &here).await.unwrap();
    assert_eq!(me.contact_pq_trust("bob"), PqTrust::Verified);
    assert!(me.is_verified(&addr("bob", "")));
}

/// A bundle offering a bound PQ key with missing or wrong co-signatures anchors nothing, and a
/// session started on a first-use key is never graded as `Session` for later announcements.
#[tokio::test]
async fn a_first_use_key_is_anchored_only_after_its_cosignatures_verify_and_never_launders_up() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let secret = a1.pq_secret().unwrap();
    let (peer, pin) = (a1.local().unwrap(), a1.store.identity_key());
    let bound = |e: &mut Engine, v: &mut serde_json::Value| {
        v["pq_public"] = serde_json::json!(B64.encode(secret.public().as_bytes()));
        v["pq_bind"] = serde_json::json!(B64.encode(e.store.sign_pq_bind(&secret, "alice").unwrap()));
    };
    let mut bare = bundle_json(&mut a1, false, false);
    bound(&mut a1, &mut bare);
    assert!(a2.pq_check_bundle(&peer, &pin, &bare).is_err());
    assert!(a2.pq_anchor(&pin).is_none(), "nothing persisted from a failed check");
    let mut wrong = bundle_json(&mut a1, true, false);
    bound(&mut a1, &mut wrong);
    let spk = B64.decode(wrong["signed_prekey"]["public"].as_str().unwrap()).unwrap();
    wrong["signed_prekey"]["pq_signature"] = serde_json::json!(B64.encode(PqSecret::generate().cosign(&spk, &pin)));
    assert!(a2.pq_check_bundle(&peer, &pin, &wrong).is_err());
    assert!(a2.pq_anchor(&pin).is_none());

    // The full path: a2 starts a session on a co-signed bundle that first shows a1's key.
    let _ = a2.pq_secret().unwrap();
    let mut v = bundle_json(&mut a1, true, false);
    bound(&mut a1, &mut v);
    let verified = a2.pq_check_bundle(&peer, &pin, &v).unwrap();
    session(&mut a2, &mut a1);
    if verified {
        a2.pq_note_initiated(&peer);
    }
    let content = announcement(&mut a1, true);
    deliver(&mut a2, &peer, &content).await;
    assert_eq!(a2.pq.anchors.anchors[&pin].source, pq::AnchorSource::Directory, "not laundered up to Session");
}

/// A link request that carries any PQ field must bind its key to the code, or it is passed
/// over (never approved as classical); one with none is a classical request.
#[test]
fn a_link_request_with_an_unbound_pq_key_is_not_approved() {
    let ik = SignalStore::generate().identity_key();
    let key = PqSecret::generate().public();
    assert!(Engine::pq_link_offer("123456", "alice", &ik, &serde_json::json!({})).unwrap().is_none());
    let proof = cpq::request_proof_v2("123456", "alice", &ik, &key.id());
    let good = serde_json::json!({ "pq_public": B64.encode(key.as_bytes()), "proof_v2": B64.encode(&proof) });
    assert_eq!(Engine::pq_link_offer("123456", "alice", &ik, &good).unwrap(), Some(key.clone()));
    let only_key = serde_json::json!({ "pq_public": B64.encode(key.as_bytes()) });
    assert!(Engine::pq_link_offer("123456", "alice", &ik, &only_key).is_err());
    assert!(Engine::pq_link_offer("654321", "alice", &ik, &good).is_err(), "another code");
    let swapped = serde_json::json!({ "pq_public": B64.encode(PqSecret::generate().public().as_bytes()), "proof_v2": B64.encode(&proof) });
    assert!(Engine::pq_link_offer("123456", "alice", &ik, &swapped).is_err());
}

/// On an older host (it never took this device's PQ key) an EC-only link signature in a
/// listing still counts for a linker with at most a first-use anchor, as such a host cannot
/// relay its co-signature. A linker anchored at Session or stronger (or this device) always
/// needs both halves, whatever the host.
#[test]
fn an_ec_only_link_counts_only_on_an_older_host() {
    let mock = mock();
    let (a1, mut a2) = siblings(&mock);
    let ik = a1.store.identity_key();
    let _ = anchor(&mut a2, "alice", &ik, &PqSecret::generate().public(), pq::AnchorSource::Directory, 0);
    let msg = skwod_crypto::link::link_message("alice", b"new device");
    a2.pq.id.server_has_key = false;
    // A first-use linker needs no host answer at all (first-use anchors never enforce the PQ
    // half), so a restart before the first enrollment changes nothing here.
    a2.pq.host_without_pq = false;
    assert!(a2.pq_link_accepts(true, &ik, &msg, None));
    a2.pq.host_without_pq = true;
    assert!(a2.pq_link_accepts(true, &ik, &msg, None));
    assert!(!a2.pq_link_accepts(false, &ik, &msg, None), "the EC half still has to verify");
    // A PQ half that does not verify is refused whatever the host.
    let wrong = PqSecret::generate().cosign(&msg, &ik);
    assert!(!a2.pq_link_accepts(true, &ik, &msg, Some(&wrong)));
    // A linker anchored at Session or stronger always gets the full check, whatever the host.
    let strong = SignalStore::generate().identity_key();
    let _ = anchor(&mut a2, "alice", &strong, &PqSecret::generate().public(), pq::AnchorSource::Session, 0);
    a2.pq.id.server_has_key = false;
    assert!(!a2.pq_link_accepts(true, &strong, &msg, None));
    // And so does this device's own key.
    let own = a2.store.identity_key();
    let _ = a2.pq_secret().unwrap();
    assert!(!a2.pq_link_accepts(true, &own, &msg, None));
}

/// The slot store under random load from many accounts, every source and listing changes
/// (vouched and host-only devices), one account flooding: nothing the host does removes or
/// lowers what a device proved, a strong slot keeps its key, a listed proved device's slot and
/// conflict survive, an action for one account never changes another account's slots, a refusal changes
/// nothing, and the size stays within one slot per known device, at most the per-account limit.
#[test]
fn the_slot_store_holds_its_invariants_under_random_load() {
    let mock = mock();
    let (_a1, mut e) = siblings(&mock);
    let keys: Vec<PqPublic> = (0..12).map(|_| PqSecret::generate().public()).collect();
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let sources = [pq::AnchorSource::Directory, pq::AnchorSource::Session, pq::AnchorSource::Code, pq::AnchorSource::Verified];
    // Every device ever listed, per account (the size bound counts these).
    let mut ever: BTreeMap<String, BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut devices: Vec<(String, String, Vec<u8>)> = Vec::new();
    let mut strong: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let (mut refused, mut made) = (0, 0);
    let mut n = 0u64;
    let listed_now = |e: &Engine, u: &str, d: &str| e.contacts.get(u).is_some_and(|c| c.live.contains(d));
    // What a device must show: that it had a PQ key here (a slot or a tombstone), and whether its
    // prekeys must be co-signed.
    let requirement = |e: &Engine, ik: &[u8]| {
        let t = &e.pq.anchors;
        match (t.anchors.get(ik), t.tombs.get(ik)) {
            (Some(a), _) => Some(a.flags & pq::PQF_PREKEYS),
            (None, Some(t)) => Some(t.flags & pq::PQF_PREKEYS),
            (None, None) => None,
        }
    };
    let mut required: BTreeMap<Vec<u8>, (String, u8)> = BTreeMap::new();
    // Host-only devices the host stopped listing (to list them again).
    let mut parked: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for step in 0..6000u32 {
        let user = if rnd(2) == 0 { "flood".to_string() } else { format!("u{}", rnd(40)) };
        let before = e.pq.anchors.anchors.clone();
        let others = |m: &BTreeMap<Vec<u8>, pq::PqAnchor>| m.iter().filter(|(_, a)| a.user_id != user).map(|(k, a)| (k.clone(), a.clone())).collect::<Vec<_>>();
        let protected: Vec<(Vec<u8>, Option<Vec<u8>>)> = devices.iter().filter(|d| listed_now(&e, &d.0, &d.1)).filter_map(|d| before.get(&d.2).map(|a| (d.2.clone(), a.conflict.as_ref().map(|c| c.offered.clone())))).collect();
        match rnd(10) {
            // A new device is listed: vouched for by its account, or host-only (held).
            0 | 1 => {
                n += 1;
                let (d, ik) = (format!("d{n}"), [&b"ik"[..], &n.to_be_bytes()].concat());
                let c = e.contacts.entry(user.clone()).or_default();
                if rnd(3) == 0 {
                    c.unvouched.insert(d.clone(), ik.clone());
                } else {
                    c.vouched.insert(d.clone(), ik.clone());
                    c.live.insert(d.clone());
                }
                ever.entry(user.clone()).or_default().insert(ik.clone());
                devices.push((user.clone(), d, ik));
            }
            // The host stops listing a device, or lists it again.
            2 => {
                let mine: Vec<&(String, String, Vec<u8>)> = devices.iter().filter(|d| d.0 == user).collect();
                if !mine.is_empty() {
                    let d = mine[rnd(mine.len() as u64) as usize].1.clone();
                    let c = e.contacts.get_mut(&user).unwrap();
                    if let Some(k) = c.unvouched.remove(&d) {
                        parked.insert(d, k);
                    } else if let Some(k) = parked.remove(&d) {
                        c.unvouched.insert(d, k);
                    } else if !c.live.remove(&d) {
                        c.live.insert(d);
                    }
                }
            }
            // Maintenance.
            3 => e.pq_prune(),
            // A key for a device: listed, delisted or never seen.
            _ => {
                let mine: Vec<&(String, String, Vec<u8>)> = devices.iter().filter(|d| d.0 == user).collect();
                let ik = if mine.is_empty() || rnd(8) == 0 { [&b"unknown"[..], &step.to_be_bytes()].concat() } else { mine[rnd(mine.len() as u64) as usize].2.clone() };
                let key = keys[rnd(keys.len() as u64) as usize].clone();
                let flags = if rnd(2) == 0 { pq::PQF_PREKEYS } else { 0 };
                let source = if user == "flood" && rnd(10) != 0 { pq::AnchorSource::Directory } else { sources[rnd(4) as usize] };
                let outcome = e.pq_anchor_key(&user, &ik, &key, source, flags);
                match outcome {
                    pq::AnchorOutcome::Refused => {
                        refused += 1;
                        assert_eq!(e.pq.anchors.anchors, before, "a refusal changes nothing");
                    }
                    pq::AnchorOutcome::New => made += 1,
                    _ => {}
                }
                if outcome != pq::AnchorOutcome::Refused {
                    assert!(e.pq.anchors.anchors.contains_key(&ik), "a success is held");
                }
                assert_eq!(others(&e.pq.anchors.anchors), others(&before), "another account's slots never change");
            }
        }
        // Nothing the host does (listing, unlisting, listing again) and no maintenance ever
        // removes or lowers what a device must show.
        for (ik, (_, flags)) in &required {
            let f = requirement(&e, ik).expect("a requirement is never removed");
            assert_eq!(f & flags, *flags, "a requirement never drops");
        }
        // What a device proved (vouched for, PQ prekeys confirmed, or a strong source) is kept
        // for good; a host-only entry may go.
        for (ik, a) in &e.pq.anchors.anchors {
            if e.pq_proved(ik, a) {
                required.insert(ik.clone(), (a.user_id.clone(), a.flags & pq::PQF_PREKEYS));
            }
        }
        for (ik, t) in &e.pq.anchors.tombs {
            required.insert(ik.clone(), (t.user_id.clone(), t.flags & pq::PQF_PREKEYS));
        }
        for u in e.pq.anchors.tombs.values().map(|t| &t.user_id) {
            let entries = e.pq.anchors.tombs.values().filter(|t| t.user_id == *u).count() + e.pq.anchors.anchors.values().filter(|a| a.user_id == *u).count();
            assert!(entries <= 64, "{u}: {entries} slots and tombstones");
            assert!(e.pq_contact_has_keys(u), "an account with a tombstone still has keys");
        }
        let now = &e.pq.anchors.anchors;
        for (ik, key) in &strong {
            assert_eq!(now.get(ik).map(|a| &a.pq), Some(key), "a strong slot keeps its key");
        }
        for (ik, offered) in &protected {
            let a = now.get(ik).expect("a listed device's slot survives");
            // Its conflict survives, unless the offered key itself became the anchor.
            assert!(offered.as_ref().is_none_or(|o| a.conflict.is_some() || a.pq == *o), "its conflict survives");
        }
        for (ik, a) in now {
            if a.source >= pq::AnchorSource::Session {
                strong.insert(ik.clone(), a.pq.clone());
            }
        }
        // One slot per device ever listed, at most the limit per account.
        for (u, set) in &ever {
            let mine: Vec<&Vec<u8>> = now.iter().filter(|(_, a)| a.user_id == *u).map(|(k, _)| k).collect();
            assert!(mine.len() <= set.len().min(16), "{u}: {} slots", mine.len());
            assert!(mine.iter().all(|k| set.contains(*k)), "a slot only for a device that was listed");
        }
        let total: usize = ever.values().map(|s| s.len().min(16)).sum();
        assert!(now.values().filter(|a| a.user_id != "alice").count() <= total);
    }
    assert!(made > 100 && refused > 100 && strong.len() > 50, "made {made}, refused {refused}, strong {}", strong.len());
    // The flood never keeps another account from a slot.
    let c = e.contacts.entry("newcomer".into()).or_default();
    c.vouched.insert("x".into(), b"fresh".to_vec());
    c.live.insert("x".into());
    assert_eq!(e.pq_anchor_key("newcomer", b"fresh", &keys[0], pq::AnchorSource::Session, 0), pq::AnchorOutcome::New);
}

/// An account at its device limit: a further device is not anchored (fail closed), its first
/// use is refused, and pruning an unlisted Directory slot of that account makes room.
#[tokio::test]
async fn an_account_past_its_device_limit_fails_closed() {
    let mock = mock();
    let (_a1, mut e) = siblings(&mock);
    let c = e.contacts.entry("bob".into()).or_default();
    for i in 0..17u8 {
        c.vouched.insert(format!("d{i}"), vec![i; 33]);
        c.live.insert(format!("d{i}"));
    }
    let key = PqSecret::generate().public();
    for i in 0..16u8 {
        assert_eq!(e.pq_anchor_key("bob", &[i; 33], &key, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::New);
    }
    assert_eq!(e.pq_anchor_key("bob", &[16; 33], &key, pq::AnchorSource::Session, 0), pq::AnchorOutcome::Refused);
    // Not a device of bob's: refused whatever the room.
    assert_eq!(e.pq_anchor_key("carol", &[16; 33], &key, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::Refused);
    // The number can not be verified past the limit (checked before anything is marked).
    let all: Vec<cpq::DeviceKeys> = (0..17u8).map(|i| cpq::DeviceKeys { ec_identity_key: vec![i; 33], pq: Some(key.clone()) }).collect();
    assert!(!e.pq_can_record("bob", &all));
    assert!(e.pq_mark_verified("bob", &all).is_err());
    assert_eq!(e.pq.anchors.anchors[&vec![0u8; 33]].source, pq::AnchorSource::Directory, "nothing was marked");
    // A listed device's slot is never pruned; an unlisted Directory slot is.
    e.pq_prune();
    assert_eq!(e.pq.anchors.anchors.values().filter(|a| a.user_id == "bob").count(), 16);
    e.contacts.get_mut("bob").unwrap().live.remove("d0");
    assert_eq!(e.pq_anchor_key("bob", &[16; 33], &key, pq::AnchorSource::Session, 0), pq::AnchorOutcome::New);
    assert!(!e.pq.anchors.anchors.contains_key(&vec![0u8; 33]));
    assert!(e.pq.anchors.tombs.contains_key(&vec![0u8; 33]), "kept as a tombstone");
}

/// A device whose slot went (no longer listed) keeps its requirement: listed again, an EC-only
/// bundle for it is refused; a device its owner removed (signed) is forgotten for good.
#[tokio::test]
async fn a_device_listed_again_is_never_taken_as_classical() {
    let mock = mock();
    let (mut a1, mut a2) = siblings(&mock);
    let (peer, pin) = (a1.local().unwrap(), a1.store.identity_key());
    let key = a1.pq_public().unwrap();
    assert_eq!(anchor(&mut a2, "alice", &pin, &key, pq::AnchorSource::Directory, pq::PQF_PREKEYS), pq::AnchorOutcome::New);
    a2.pq_tomb(&pin);
    assert!(a2.pq_anchor(&pin).is_none() && a2.pq_contact_has_keys("alice"));
    assert!(a2.pq_check_bundle(&peer, &pin, &bundle_json(&mut a1, false, false)).is_err());
    // With its key and co-signatures it gets a slot again, with the flag it had.
    let secret = a1.pq_secret().unwrap();
    let mut v = bundle_json(&mut a1, true, false);
    v["pq_public"] = serde_json::json!(B64.encode(secret.public().as_bytes()));
    v["pq_bind"] = serde_json::json!(B64.encode(a1.store.sign_pq_bind(&secret, "alice").unwrap()));
    a2.pq_check_bundle(&peer, &pin, &v).unwrap();
    assert_eq!(a2.pq.anchors.anchors[&pin].flags & pq::PQF_PREKEYS, pq::PQF_PREKEYS);
    assert!(a2.pq.anchors.tombs.is_empty());
    // A contact's device removed by a removal its owner signed: forgotten at maintenance.
    let c = a2.contacts.entry("bob".into()).or_default();
    c.vouched.insert("b1".into(), b"bob-1".to_vec());
    c.live.insert("b1".into());
    assert_eq!(a2.pq_anchor_key("bob", b"bob-1", &key, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::New);
    a2.contacts.get_mut("bob").unwrap().live.clear();
    a2.pq_prune();
    assert!(a2.pq.anchors.tombs.contains_key(b"bob-1".as_slice()));
    a2.acct.contact_tombstones.entry("bob".into()).or_default().insert(b"bob-1".to_vec());
    a2.pq_prune();
    assert!(!a2.pq.anchors.tombs.contains_key(b"bob-1".as_slice()) && !a2.pq.anchors.anchors.contains_key(b"bob-1".as_slice()));
}

/// A stored version 1 anchors section (conflicts in their own table) loads as slots with the
/// conflict inside, including a conflict whose anchor was gone (kept, with no usable key).
#[test]
fn a_version_1_anchors_section_is_migrated() {
    let key = PqSecret::generate().public();
    let other = PqSecret::generate().public();
    let conflict = |u: &str| pq::PqConflict { user_id: u.into(), offered_id: other.id(), at: 2, offered: other.as_bytes().to_vec(), source: pq::AnchorSource::Directory, flags: 1 };
    let v1 = pq::PqState::v1_anchors_for_test(vec![(b"ik-a".to_vec(), "bob".into(), key.as_bytes().to_vec())], vec![(b"ik-a".to_vec(), conflict("bob")), (b"ik-b".to_vec(), conflict("bob"))]);
    let st = pq::PqState::import(None, Some(&v1));
    assert!(st.anchors_raw.is_none());
    let a = &st.anchors.anchors[&b"ik-a".to_vec()];
    assert_eq!((a.pq.as_slice(), a.conflict.as_ref().map(|c| c.user_id.as_str())), (key.as_bytes(), Some("bob")));
    let b = &st.anchors.anchors[&b"ik-b".to_vec()];
    assert!(b.pq.is_empty() && b.conflict.is_some());
    // Written back as version 2, read back the same.
    let back = pq::PqState::import(None, Some(&st.export_anchors()));
    assert_eq!(back.anchors.anchors, st.anchors.anchors);
    assert_eq!(st.export_anchors()[3], 2);
}

/// The current release writes per-skwod bot removals at tag 0xAC. Such a state loads with that
/// data where it belongs and is never read as a PQ section (the PQ identity has its own tag).
#[test]
fn a_release_state_with_bot_removals_is_never_read_as_pq() {
    let mock = mock();
    let (mut a1, _a2) = siblings(&mock);
    a1.note_bot_removed("srv", "bot-1", 3, 1_000);
    let gone = a1.bots.export();
    assert!(gone.iter().any(|(tag, body)| *tag == 0xAC && !body.is_empty()));
    assert_ne!(pq::SECTION_PQ_IDENTITY, 0xAC);
    let state = a1.export_state();
    let state = strip_section(&state, pq::SECTION_PQ_IDENTITY, &a1.pq.export_identity());
    let state = strip_section(&state, pq::SECTION_PQ_ANCHORS, &a1.pq.export_anchors());
    let mut e = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(e.load_state(&state), LoadOutcome::Restored);
    let st = e.pq_status();
    assert!(!st.unreadable && !st.enrolled, "{st:?}");
    assert_eq!(e.bots.export(), gone);
}

/// While this device holds a post-quantum anchor or conflict for a contact, the classical
/// number never verifies them (only the post-quantum one does; `verify_contact` checks this
/// after reading the directory, the live suite covers that path).
#[test]
fn a_classical_number_never_verifies_a_contact_with_pq_keys() {
    let mock = mock();
    let (mut a1, _a2) = siblings(&mock);
    let ik = SignalStore::generate().identity_key();
    for user in ["bob", "carol"] {
        let c = a1.contacts.entry(user.to_string()).or_default();
        c.vouched.insert("d1".into(), ik.clone());
        c.live.insert("d1".into());
    }
    let _ = anchor(&mut a1, "bob", &ik, &PqSecret::generate().public(), pq::AnchorSource::Directory, 0);
    assert!(a1.pq_contact_has_keys("bob"));
    let other = PqSecret::generate().public();
    a1.pq.anchors.anchors.clear();
    let conflict = pq::PqConflict { user_id: "carol".into(), offered_id: other.id(), at: 1, offered: other.as_bytes().to_vec(), source: pq::AnchorSource::Directory, flags: 0 };
    let slot = pq::PqAnchor { user_id: "erin".into(), pq: Vec::new(), source: pq::AnchorSource::Directory, at: 1, flags: 0, conflict: Some(conflict) };
    a1.pq.anchors.anchors.insert(ik, slot);
    assert!(a1.pq_contact_has_keys("carol"));
    assert!(!a1.pq_contact_has_keys("dave"));
    // User-wide: a device that is gone, or no contact entry at all, still counts.
    a1.contacts.get_mut("carol").unwrap().live.clear();
    assert!(a1.pq_contact_has_keys("carol"));
    a1.contacts.remove("carol");
    assert!(a1.pq_contact_has_keys("carol"));
}

/// Only a host's "no such route" answer to the enrollment marks it as an older host (which is
/// what lets an EC-only link from a first-use linker count); a 409 is an error and does not.
#[tokio::test]
async fn only_a_missing_route_marks_an_older_host() {
    for (status, older) in [(404, true), (405, true), (409, false), (500, false)] {
        let mock = Mock::start(move |_, path| if path == "/api/e2ee/devices/pq-identity" { (status, serde_json::json!({})) } else { (200, serde_json::json!({})) });
        let (_a1, mut a2) = siblings(&mock);
        a2.pq.id.server_has_key = false;
        let r = a2.pq_enroll().await;
        assert_eq!(r.is_ok(), older, "{status}");
        assert_eq!(a2.pq.host_without_pq, older, "{status}");
        assert!(!a2.pq.id.server_has_key);
    }
}

/// Tombstones are never evicted: once an account's slots and tombstones reach the limit, its
/// new devices are refused (fail closed for that account only) and every requirement stays.
#[test]
fn an_account_at_its_entry_limit_refuses_new_devices_and_keeps_every_tombstone() {
    let mock = mock();
    let (_a1, mut e) = siblings(&mock);
    let key = PqSecret::generate().public();
    let ik = |i: u32| [&b"bob-"[..], &i.to_be_bytes()].concat();
    for i in 0..64u32 {
        let c = e.contacts.entry("bob".into()).or_default();
        c.vouched.insert(format!("d{i}"), ik(i));
        c.live.insert(format!("d{i}"));
        assert_eq!(e.pq_anchor_key("bob", &ik(i), &key, pq::AnchorSource::Directory, pq::PQF_PREKEYS), pq::AnchorOutcome::New, "{i}");
        e.contacts.get_mut("bob").unwrap().live.remove(&format!("d{i}"));
        e.pq_prune();
    }
    assert_eq!(e.pq.anchors.tombs.len(), 64);
    let c = e.contacts.entry("bob".into()).or_default();
    c.vouched.insert("new".into(), ik(99));
    c.live.insert("new".into());
    assert_eq!(e.pq_anchor_key("bob", &ik(99), &key, pq::AnchorSource::Session, 0), pq::AnchorOutcome::Refused);
    e.pq_prune();
    assert_eq!(e.pq.anchors.tombs.len(), 64, "no tombstone is evicted");
    // A device with a tombstone takes its own place back.
    e.contacts.get_mut("bob").unwrap().live.insert("d0".into());
    assert_eq!(e.pq_anchor_key("bob", &ik(0), &key, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::New);
    assert_eq!(e.pq.anchors.anchors[&ik(0)].flags & pq::PQF_PREKEYS, pq::PQF_PREKEYS);
    // Another account is unaffected.
    let c = e.contacts.entry("carol".into()).or_default();
    c.vouched.insert("c1".into(), b"carol-1".to_vec());
    c.live.insert("c1".into());
    assert_eq!(e.pq_anchor_key("carol", b"carol-1", &key, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::New);
}

/// Host-only entries (a held device nobody vouched for, never confirmed) make room for a device
/// of the same account, oldest first; once only proved entries are left the account is full
/// (fail closed for it alone) until the user resets that contact's keys.
#[test]
fn host_only_entries_make_room_and_a_full_contact_is_reset_by_the_user() {
    let mock = mock();
    let (_a1, mut e) = siblings(&mock);
    let key = PqSecret::generate().public();
    let ik = |i: u8| vec![i; 33];
    let c = e.contacts.entry("bob".into()).or_default();
    for i in 0..16u8 {
        c.unvouched.insert(format!("h{i}"), ik(i));
    }
    for i in 0..16u8 {
        assert_eq!(e.pq_anchor_key("bob", &ik(i), &key, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::New);
    }
    assert!(!e.pq_contact_full("bob"), "host-only entries can still make room");
    // Vouched devices take the room of host-only ones, oldest first.
    for i in 16..32u8 {
        let c = e.contacts.get_mut("bob").unwrap();
        c.vouched.insert(format!("v{i}"), ik(i));
        c.live.insert(format!("v{i}"));
        assert_eq!(e.pq_anchor_key("bob", &ik(i), &key, pq::AnchorSource::Directory, 0), pq::AnchorOutcome::New, "{i}");
    }
    assert!((0..16u8).all(|i| !e.pq.anchors.anchors.contains_key(&ik(i))));
    // Only proved entries left: full, for bob alone.
    let c = e.contacts.get_mut("bob").unwrap();
    c.vouched.insert("v99".into(), ik(99));
    c.live.insert("v99".into());
    assert_eq!(e.pq_anchor_key("bob", &ik(99), &key, pq::AnchorSource::Session, 0), pq::AnchorOutcome::Refused);
    assert!(e.pq_contact_full("bob"));
    let c = e.contacts.entry("carol".into()).or_default();
    c.vouched.insert("c1".into(), b"carol-1".to_vec());
    c.live.insert("c1".into());
    assert_eq!(e.pq_anchor_key("carol", b"carol-1", &key, pq::AnchorSource::Session, 0), pq::AnchorOutcome::New);
    // The user's reset of bob's keys: bob's devices are first-use again; carol is untouched.
    e.pq_reset_contact("bob");
    assert!(!e.pq_contact_full("bob") && !e.pq_contact_has_keys("bob"));
    assert_eq!(e.pq_anchor_key("bob", &ik(99), &key, pq::AnchorSource::Session, 0), pq::AnchorOutcome::New);
    assert!(e.pq.anchors.anchors.contains_key(b"carol-1".as_slice()));
}

/// Flags from the host are no proof: a held device's first-use slot that says its prekeys are
/// co-signed still makes room. Checking whether a compared set can be recorded changes nothing,
/// and a refused marking leaves every slot as it was. A contact reset keeps the strong keys of
/// devices the account still vouches for.
#[test]
fn host_flags_prove_nothing_room_checks_are_dry_runs_and_a_reset_keeps_vouched_strong_keys() {
    let mock = mock();
    let (_a1, mut e) = siblings(&mock);
    let key = PqSecret::generate().public();
    let ik = |i: u8| vec![i; 33];
    let c = e.contacts.entry("bob".into()).or_default();
    c.unvouched.insert("h".into(), ik(0));
    for i in 1..16u8 {
        c.vouched.insert(format!("v{i}"), ik(i));
        c.live.insert(format!("v{i}"));
    }
    assert_eq!(e.pq_anchor_key("bob", &ik(0), &key, pq::AnchorSource::Directory, pq::PQF_PREKEYS), pq::AnchorOutcome::New);
    for i in 1..16u8 {
        let source = if i < 4 { pq::AnchorSource::Session } else { pq::AnchorSource::Directory };
        assert_eq!(e.pq_anchor_key("bob", &ik(i), &key, source, 0), pq::AnchorOutcome::New);
    }
    assert!(!e.pq_proved(&ik(0), &e.pq.anchors.anchors[&ik(0)]), "a host's flag is no proof");
    // Two new vouched devices: room for one (the held slot), not two.
    let c = e.contacts.get_mut("bob").unwrap();
    for i in [20u8, 21] {
        c.vouched.insert(format!("v{i}"), ik(i));
        c.live.insert(format!("v{i}"));
    }
    let set = |ids: &[u8]| ids.iter().map(|i| cpq::DeviceKeys { ec_identity_key: ik(*i), pq: Some(key.clone()) }).collect::<Vec<_>>();
    let before = e.pq.anchors.anchors.clone();
    let all: Vec<u8> = (0..16).chain([20, 21]).collect();
    assert!(!e.pq_can_record("bob", &set(&all)));
    assert!(e.pq_mark_verified("bob", &set(&all)).is_err());
    assert_eq!(e.pq.anchors.anchors, before, "a refusal changes nothing");
    let one: Vec<u8> = (1..16).chain([20]).collect();
    assert!(e.pq_can_record("bob", &set(&one)));
    assert_eq!(e.pq.anchors.anchors, before, "a dry run changes nothing");
    e.pq_mark_verified("bob", &set(&one)).unwrap();
    assert!(!e.pq.anchors.anchors.contains_key(&ik(0)) && e.pq.anchors.anchors[&ik(20)].source == pq::AnchorSource::Verified);
    // Reset: Session/Verified keys of listed vouched devices stay; the rest goes.
    e.contacts.get_mut("bob").unwrap().live.remove("v1");
    e.pq_reset_contact("bob");
    assert!(!e.pq.anchors.anchors.contains_key(&ik(1)), "a device no longer listed is reset");
    assert!(e.pq.anchors.anchors.contains_key(&ik(2)) && e.pq.anchors.anchors.contains_key(&ik(20)));
    assert!(e.pq.anchors.tombs.values().all(|t| t.user_id != "bob"));
}

/// A Verified slot of a device the host stops listing keeps its key through a v3 comparison
/// of the remaining set: listed again, an EC-only record from it still does not count.
#[test]
fn a_verified_device_unlisted_and_listed_again_still_needs_both_halves() {
    let mock = mock();
    let (_a1, mut e) = siblings(&mock);
    let key = PqSecret::generate().public();
    let c = e.contacts.entry("bob".into()).or_default();
    for (d, k) in [("b1", b"bob-1"), ("b2", b"bob-2")] {
        c.vouched.insert(d.into(), k.to_vec());
        c.live.insert(d.into());
    }
    assert_eq!(e.pq_anchor_key("bob", b"bob-1", &key, pq::AnchorSource::Verified, 0), pq::AnchorOutcome::New);
    assert_eq!(e.pq_anchor_key("bob", b"bob-2", &key, pq::AnchorSource::Session, 0), pq::AnchorOutcome::New);
    e.contacts.get_mut("bob").unwrap().live.remove("b1");
    e.pq_prune();
    let compared = [cpq::DeviceKeys { ec_identity_key: b"bob-2".to_vec(), pq: Some(key.clone()) }];
    e.pq_mark_verified("bob", &compared).unwrap();
    e.pq_settle_compared("bob", &compared);
    e.contacts.get_mut("bob").unwrap().live.insert("b1".into());
    assert_eq!(e.pq_anchor(b"bob-1"), Some(key));
    assert!(!e.pq_accepts(true, b"bob-1", b"record", None), "EC-only still refused");
    // Nothing to add: verification of the known set needs no room, even past the limit.
    assert!(e.pq_can_record("bob", &compared));
}
