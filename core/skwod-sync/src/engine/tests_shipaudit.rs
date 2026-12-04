//! Fixes from the 2026-12-03 shipping audit (uses the helpers in `tests.rs`).

use super::*;

// ---- M1: a removal is acknowledged only once all of it has arrived ----

/// The host delivers the sibling set and drops the rest of the burst (the removal and the new
/// account key). The old acknowledgement of the set alone no longer ends the re-sends, the
/// re-sends have no attempt cap, and only an acknowledgement naming the whole of the current
/// `SiblingSync` (a stale one does not) ends them.
#[tokio::test]
async fn a_removal_is_re_sent_until_the_whole_of_it_is_acknowledged() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let old = [9u8; 32];
    let mut a1 = key_holder(&mock, "a1", old);
    let mut a2 = key_holder(&mock, "a2", old);
    link_pair(&mut a1, &mut a2);
    let a3 = sibling_with_store(&mut a1, "a3", 1).identity_key();
    a2.siblings.insert("a3".into(), a3.clone());
    a2.store.accept_identity(&addr("alice", "a3"), &a3).unwrap();
    // a1 removes a3: the key rotates and a2 is owed the removal.
    a1.tombstone(a3.clone());
    assert_eq!(a1.acct.key_ring.epoch, 1);
    assert!(a1.acct.sibling_sync.contains_key("a2"));
    let (l1, l2) = (a1.local().unwrap(), a2.local().unwrap());

    // Only the sibling set gets through; a2 answers it the old way.
    let devices: Vec<(String, Vec<u8>)> = a1.siblings.iter().map(|(d, k)| (d.clone(), k.clone())).collect();
    a2.handle_content(&l2, l1.clone(), &Content::Siblings { devices }.encode().unwrap(), 0).await;
    a1.handle_content(&l1, l2.clone(), &Content::SiblingsAck.encode().unwrap(), 0).await;
    assert!(a2.siblings.contains_key("a3"), "a2 never heard of the removal");
    assert!(a1.acct.sibling_sync.contains_key("a2"), "the old ack covers the set only: still owed");

    // However many tries it takes: never given up on, and spaced out.
    a1.acct.sibling_sync.insert("a2".into(), (50, 0));
    a1.sync_siblings().await;
    let (attempts, next) = a1.acct.sibling_sync["a2"];
    assert_eq!(attempts, 51);
    let wait = next - now_ms() as i64;
    assert!(wait > accounts::SIBLING_SYNC_INTERVAL_MS && wait <= accounts::SIBLING_SYNC_MAX_INTERVAL_MS, "{wait}");

    // The bundle arrives: the removal and the new key are applied together.
    let bundle = a1.sibling_sync_content();
    let Content::SiblingSync { devices, tombstones, epoch, account_key } = &bundle else { panic!("a SiblingSync") };
    let digest = accounts::sibling_sync_digest(devices, tombstones, *epoch, account_key.as_ref());
    let stale = accounts::sibling_sync_digest(devices, &[], 0, Some(&old));
    a2.handle_content(&l2, l1.clone(), &bundle.encode().unwrap(), 0).await;
    assert!(!a2.siblings.contains_key("a3"), "the removed device is no longer trusted");
    assert!(a2.own_tombstoned(&a3));
    // (The removal rotated a2's key as well; at the same epoch the smaller key wins, and the two
    // converge on it — `concurrent_rotations_converge`.) Either way a2 is off the old key.
    assert_eq!(a2.acct.key_ring.epoch, 1);
    assert_ne!(a2.acct.account_key, Some(old));
    assert_eq!(a2.acct.account_key, a2.acct.account_key.min(a1.acct.account_key));

    // An acknowledgement of an older sync ends nothing; the one naming this sync does.
    a1.handle_content(&l1, l2.clone(), &Content::SiblingSyncAck { digest: stale }.encode().unwrap(), 0).await;
    assert!(a1.acct.sibling_sync.contains_key("a2"));
    a1.handle_content(&l1, l2.clone(), &Content::SiblingSyncAck { digest }.encode().unwrap(), 0).await;
    assert!(!a1.acct.sibling_sync.contains_key("a2"));

    // From a device that is not a verified sibling: nothing ended.
    a1.acct.sibling_sync.insert("a2".into(), (0, 0));
    let bob = pin_fresh(&mut a1, "bob", "b1");
    a1.handle_content(&l1, bob, &Content::SiblingSyncAck { digest }.encode().unwrap(), 0).await;
    assert!(a1.acct.sibling_sync.contains_key("a2"));
}

/// A `SiblingSync` from a device that is not a verified sibling applies nothing.
#[tokio::test]
async fn a_sibling_sync_from_a_stranger_applies_nothing() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let mut me = key_holder(&mock, "a1", [9u8; 32]);
    let a3 = sibling_with_store(&mut me, "a3", 1).identity_key();
    let local = me.local().unwrap();
    let forged = Content::SiblingSync { devices: vec![("x".into(), SignalStore::generate().identity_key())], tombstones: vec![a3], epoch: 5, account_key: Some([1u8; 32]) };
    let bob = pin_fresh(&mut me, "bob", "b1");
    me.handle_content(&local, bob, &forged.encode().unwrap(), 0).await;
    assert!(me.siblings.contains_key("a3") && !me.siblings.contains_key("x"));
    assert_eq!(me.acct.key_ring.epoch, 0);
    assert_eq!(me.acct.account_key, Some([9u8; 32]));
}

/// The two M1 variants follow `AccountKeyEpoch` on the wire (appended; 0.54 drops them).
#[test]
fn sibling_sync_variants_are_appended() {
    let tag = |c: Content| postcard::to_stdvec(&c).unwrap()[0];
    let epoch = tag(Content::AccountKeyEpoch { epoch: 0, account_key: [0; 32] });
    assert_eq!(tag(Content::SiblingSync { devices: Vec::new(), tombstones: Vec::new(), epoch: 0, account_key: None }), epoch + 1);
    assert_eq!(tag(Content::SiblingSyncAck { digest: [0; 32] }), epoch + 2);
}

// ---- L2: a device's generation only goes up ----

#[test]
fn a_lower_generation_listed_later_is_ignored() {
    let mut me = engine("alice", "a1");
    assert!(!me.note_sibling_generation("a2", 2), "first sight: nothing rose");
    assert!(me.note_sibling_generation("a2", 3), "restored elsewhere");
    assert!(!me.note_sibling_generation("a2", 1), "the host lists an older generation again");
    assert_eq!(me.acct.device_generations.get("a2"), Some(&3), "what the old install signs stays refused");
    assert!(!me.note_peer_generation("bob", "b1", 5));
    assert!(!me.note_peer_generation("bob", "b1", 4));
    assert_eq!(me.acct.device_generations.get("bob|b1"), Some(&5));
}

// ---- L3: a device name is bound to the device it names ----

#[test]
fn a_device_name_cannot_be_moved_to_another_device() {
    let mut me = engine("alice", "a1");
    me.acct.account_key = Some([5u8; 32]);
    me.set_device_label("stolen laptop");
    let sealed = B64.decode(me.seal_device_name().unwrap()).unwrap();
    let keys = [[5u8; 32]];
    let mine = me.store.identity_key();
    let other = SignalStore::generate().identity_key();
    assert_eq!(Engine::open_device_name(&keys, Some(&mine), &sealed), Some(("stolen laptop".into(), true)));
    assert_eq!(Engine::open_device_name(&keys, Some(&other), &sealed), None, "shown on another device: refused");
    // A name put up the old way (0.54) still opens, as unbound (and its device re-seals it).
    let legacy = aead::seal(&keys[0], b"skwod/device-name", b"phone");
    assert_eq!(Engine::open_device_name(&keys, Some(&other), &legacy), Some(("phone".into(), false)));
}

/// L3, review: a name is verified only against a key THIS device holds; an old-form name is
/// unverified, never shown again once that device put up a bound one, and only within the
/// window; a host-listed key that is held for another device gets no name at all.
#[test]
fn a_device_name_is_verified_only_against_a_key_held_here() {
    let mut me = engine("alice", "a1");
    let key = [5u8; 32];
    me.acct.account_key = Some(key);
    let a2 = SignalStore::generate().identity_key();
    let a3 = SignalStore::generate().identity_key();
    me.siblings.insert("a2".into(), a2.clone());
    let bound = |id: &[u8], name: &str| aead::seal(&key, &[b"skwod/device-name-v2|".as_slice(), id].concat(), name.as_bytes());
    let legacy = |name: &str| aead::seal(&key, b"skwod/device-name", name.as_bytes());
    let b64 = |k: &[u8]| B64.encode(k);

    // A sibling's old-form name: shown, unverified, within the window.
    assert_eq!(me.device_name_for("a2", false, None, Some(&legacy("old phone")), true), (Some("old phone".into()), false));
    assert_eq!(me.device_name_for("a2", false, None, Some(&legacy("old phone")), false), (None, false), "past the window");
    // Bound to the key held for it: verified, and remembered.
    assert_eq!(me.device_name_for("a2", false, None, Some(&bound(&a2, "phone")), true), (Some("phone".into()), true));
    assert!(me.acct.names.bound.contains(&a2));
    // From then on an old-form name for it is never shown, even inside the window.
    assert_eq!(me.device_name_for("a2", false, None, Some(&legacy("stolen laptop")), true), (None, false));
    // A host-listed key cannot make a name verified on a row this device holds no key for…
    assert_eq!(me.device_name_for("x9", false, Some(&b64(&a3)), Some(&bound(&a3, "laptop")), true), (Some("laptop".into()), false));
    // …and a row listed under a key held for ANOTHER device (or this one) shows no name.
    assert_eq!(me.device_name_for("x9", false, Some(&b64(&a2)), Some(&bound(&a2, "phone")), true), (None, false));
    let mine = me.store.identity_key();
    assert_eq!(me.device_name_for("x9", false, Some(&b64(&mine)), Some(&bound(&mine, "me")), true), (None, false));
    // The listed key is never used for a row a key IS held for.
    assert_eq!(me.device_name_for("a2", false, Some(&b64(&a3)), Some(&bound(&a3, "moved")), true), (None, false));

    // The binding survives a reload of the state.
    let mut again = engine("alice", "a1");
    assert_ne!(again.load_state(&me.export_state()), LoadOutcome::Unreadable);
    assert!(again.acct.names.bound.contains(&a2));
}

/// L3: a state from before names were bound puts this device's name up again (bound) at the
/// next bind; a state that already has the binding section does not.
#[test]
fn a_state_from_before_bound_names_reseals_the_name() {
    let mut me = engine("alice", "a1");
    me.acct.account_key = Some([5u8; 32]);
    me.set_device_label("phone");
    me.acct.name_uploaded = true;
    me.acct.names.legacy_until_ms = Some(1_234_567_890_123);
    let state = me.export_state();
    let mut section = Vec::new();
    accounts::write_section(&mut section, accounts::SECTION_NAME_BINDING, &me.acct.names.export());
    let mut current = engine("alice", "a1");
    assert_ne!(current.load_state(&state), LoadOutcome::Unreadable);
    assert!(current.acct.name_uploaded, "already bound: nothing to do");
    let mut older = engine("alice", "a1");
    assert_ne!(older.load_state(&without(&state, &section)), LoadOutcome::Unreadable);
    assert!(!older.acct.name_uploaded, "put up again, bound");
}

// ---- L5: removing an unconfirmed restored sibling replaces the account key ----

#[tokio::test]
async fn removing_an_unconfirmed_restored_sibling_rotates_the_account_key() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let mut me = key_holder(&mock, "a1", [9u8; 32]);
    let restored = SignalStore::generate().identity_key();
    me.unconfirmed_siblings.insert("a3".into(), restored.clone());
    me.tombstone(restored.clone());
    assert!(me.own_tombstoned(&restored));
    assert!(!me.unconfirmed_siblings.contains_key("a3"));
    assert_eq!(me.acct.key_ring.epoch, 1, "the key it held from the backup is replaced");
    assert_ne!(me.acct.account_key, Some([9u8; 32]));
}
