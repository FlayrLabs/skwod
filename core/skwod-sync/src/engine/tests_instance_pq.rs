//! What devices tell each other about the server's pinned post-quantum key (`instance_pq.rs`).

use super::*;
use skwod_crypto::pq::PqSecret;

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

/// `a2` holds a pre-existing session with `a1` and has anchored `a1`'s PQ key from it
/// (`Session`), and has pinned `ed` / `pin` for its server.
async fn anchored_pair(mock: &Mock, ed: &[u8], pin: [u8; 32]) -> (Engine, Engine) {
    let mut a1 = key_holder(mock, "a1", [9u8; 32]);
    let mut a2 = key_holder(mock, "a2", [9u8; 32]);
    link_pair(&mut a1, &mut a2);
    let (l2, l1) = (a2.local().unwrap(), a1.local().unwrap());
    let bundle = bundle_of(&mut a1.store);
    a2.store.process_bundle(&l2, &l1, &bundle).unwrap();
    let _ = a2.pq_secret();
    let secret = a1.pq_secret().unwrap();
    let bind = a1.store.sign_pq_bind(&secret, "alice").unwrap();
    deliver(&mut a2, &l1, &Content::PqIdentity { pq_public: secret.public().as_bytes().to_vec(), bind, flags: 0 }).await;
    assert_eq!(a2.pq.anchors.anchors[&a1.store.identity_key()].source, pq::AnchorSource::Session);
    a2.pinned_instance_key = Some(ed.to_vec());
    a2.set_pinned_pq_instance(pin);
    (a1, a2)
}

fn endorse(from: &mut Engine, ed: &[u8], id: &[u8; 32]) -> Vec<u8> {
    let msg = skwod_crypto::instance::pq_endorsement_message(ed, id, from.user_id.as_deref().unwrap());
    from.pq_secret().unwrap().cosign(&msg, &from.store.identity_key())
}

#[test]
fn the_host_pq_variant_is_appended() {
    let tag = |c: Content| postcard::to_stdvec(&c).unwrap()[0];
    assert_eq!(tag(Content::HostPqKey { instance_key: vec![], pq_id: [0; 32], endorsement: vec![] }), tag(Content::PqAck { pq_id: [0; 32], flags: 0 }) + 1);
}

#[tokio::test]
async fn a_space_owners_endorsement_of_the_pinned_key_counts_only_when_its_signature_holds() {
    let mock = mock();
    let ed = skwod_crypto::instance::generate().1.to_vec();
    let pin = PqSecret::from_seed([1; 32]).public().id();
    let (mut a1, mut a2) = anchored_pair(&mock, &ed, pin).await;
    let from = a1.local().unwrap();
    let good = endorse(&mut a1, &ed, &pin);
    // Not an owner a2 pinned: nothing.
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: pin, endorsement: good.clone() }).await;
    assert_eq!(a2.host_pq_checks(), (false, None, None));
    // An owner only by the server's own word: nothing.
    a2.pin_owner("s1", "alice", trust::OwnerSource::InstanceSigned);
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: pin, endorsement: good.clone() }).await;
    assert_eq!(a2.host_pq_checks(), (false, None, None));
    a2.pin_owner("s1", "alice", trust::OwnerSource::Invite);
    // A signature over another key, or for another server: nothing.
    let other = PqSecret::from_seed([2; 32]).public().id();
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: pin, endorsement: endorse(&mut a1, &ed, &other) }).await;
    let other_ed = skwod_crypto::instance::generate().1.to_vec();
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: other_ed.clone(), pq_id: pin, endorsement: endorse(&mut a1, &other_ed, &pin) }).await;
    assert_eq!(a2.host_pq_checks(), (false, None, None));
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: pin, endorsement: good }).await;
    assert_eq!(a2.host_pq_checks(), (true, None, None));
    // It belongs to that pin: a new pin starts without it.
    a2.set_pinned_pq_instance(other);
    assert_eq!(a2.host_pq_checks(), (false, None, None));
}

#[tokio::test]
async fn another_key_reported_by_an_own_device_blocks_until_the_pin_changes() {
    let mock = mock();
    let ed = skwod_crypto::instance::generate().1.to_vec();
    let pin = PqSecret::from_seed([1; 32]).public().id();
    let other = PqSecret::from_seed([2; 32]).public().id();
    let (a1, mut a2) = anchored_pair(&mock, &ed, pin).await;
    let from = a1.local().unwrap();
    // About another server: ignored.
    let other_ed = skwod_crypto::instance::generate().1.to_vec();
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: other_ed, pq_id: other, endorsement: vec![] }).await;
    assert_eq!(a2.host_pq_checks(), (false, None, None));
    // The same key: fine.
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: pin, endorsement: vec![] }).await;
    assert_eq!(a2.host_pq_checks(), (false, None, None));
    // Another key: blocked, and nothing is accepted under the pin.
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement: vec![] }).await;
    assert_eq!(a2.host_pq_checks(), (false, Some(("alice".to_string(), other)), None), "one of our own devices: blocking");
    assert_eq!(a2.pinned_pq_instance(), Some(pin), "a report never pins anything");
    assert!(!a2.pq_cosign_ok(&ed, b"m", &serde_json::json!({})));
    assert!(a2.pq_instance_key().await.is_err());
    // It survives a restart.
    let state = a2.export_state();
    let mut back = mock.engine("alice", "a2");
    assert_eq!(back.load_state(&state), LoadOutcome::Restored);
    assert_eq!(back.host_pq_checks().1.map(|r| r.0).as_deref(), Some("alice"));
    // The person forgets the key (or pairs again with a new one): it goes.
    back.clear_pinned_pq_instance();
    assert_eq!(back.host_pq_checks(), (false, None, None));
    a2.set_pinned_pq_instance(other);
    assert_eq!(a2.host_pq_checks(), (false, None, None));
}

#[tokio::test]
async fn a_report_from_a_device_whose_pq_key_is_not_session_anchored_is_ignored() {
    let mock = mock();
    let ed = skwod_crypto::instance::generate().1.to_vec();
    let pin = PqSecret::from_seed([1; 32]).public().id();
    let mut a1 = key_holder(&mock, "a1", [9u8; 32]);
    let mut a2 = key_holder(&mock, "a2", [9u8; 32]);
    link_pair(&mut a1, &mut a2);
    let _ = a2.pq_secret();
    let (l2, l1) = (a2.local().unwrap(), a1.local().unwrap());
    let bundle = bundle_of(&mut a1.store);
    a2.store.process_bundle(&l2, &l1, &bundle).unwrap(); // newer than a2's PQ identity: Directory
    let secret = a1.pq_secret().unwrap();
    let bind = a1.store.sign_pq_bind(&secret, "alice").unwrap();
    deliver(&mut a2, &l1, &Content::PqIdentity { pq_public: secret.public().as_bytes().to_vec(), bind, flags: 0 }).await;
    a2.pinned_instance_key = Some(ed.clone());
    a2.set_pinned_pq_instance(pin);
    let other = PqSecret::from_seed([2; 32]).public().id();
    deliver(&mut a2, &l1, &Content::HostPqKey { instance_key: ed, pq_id: other, endorsement: vec![] }).await;
    assert_eq!(a2.host_pq_checks(), (false, None, None));
}

/// `me` holds a session with contact `bob` (device b1) and has anchored b1's PQ key from it,
/// and has pinned `ed` / `pin` for its server.
fn contact_pair(mock: &Mock, ed: &[u8], pin: [u8; 32]) -> (Engine, Engine) {
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    let mut bob = mock.engine("bob", "b1");
    let (lm, lb) = (me.local().unwrap(), bob.local().unwrap());
    super::pin(&mut me, &lb, &bob.store.identity_key());
    let bundle = bundle_of(&mut bob.store);
    me.store.process_bundle(&lm, &lb, &bundle).unwrap();
    let bob_pq = bob.pq_secret().unwrap().public();
    let _ = me.pq_anchor_key("bob", &bob.store.identity_key(), &bob_pq, pq::AnchorSource::Session, 0);
    me.pinned_instance_key = Some(ed.to_vec());
    me.set_pinned_pq_instance(pin);
    (me, bob)
}

#[tokio::test]
async fn another_key_reported_by_a_contact_is_only_a_warning_unless_an_owner_endorsed_it() {
    let mock = mock();
    let ed = skwod_crypto::instance::generate().1.to_vec();
    let pin = PqSecret::from_seed([1; 32]).public().id();
    let other = PqSecret::from_seed([2; 32]).public().id();
    let (mut me, mut bob) = contact_pair(&mock, &ed, pin);
    let from = bob.local().unwrap();
    deliver(&mut me, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement: vec![] }).await;
    assert_eq!(me.host_pq_checks(), (false, None, Some(("bob".to_string(), other))), "a contact: a warning");
    assert!(me.host_pq_checks.conflict.is_none());
    // An endorsement of that other key by a contact who is not an owner pinned here: still a warning.
    let endorsement = endorse(&mut bob, &ed, &other);
    deliver(&mut me, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement: endorsement.clone() }).await;
    assert!(me.host_pq_checks.conflict.is_none());
    // By a space owner pinned here independently, with a valid endorsement: blocking.
    me.pin_owner("s1", "bob", trust::OwnerSource::Invite);
    deliver(&mut me, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement }).await;
    assert_eq!(me.host_pq_checks().1.map(|r| r.0).as_deref(), Some("bob"), "owner-endorsed: blocking");
    assert!(!me.pq_cosign_ok(&ed, b"m", &serde_json::json!({})));
}

#[tokio::test]
async fn a_dismissed_warning_keeps_the_pin_and_is_bound_to_the_report_that_was_shown() {
    let mock = mock();
    let ed = skwod_crypto::instance::generate().1.to_vec();
    let pin = PqSecret::from_seed([1; 32]).public().id();
    let other = PqSecret::from_seed([2; 32]).public().id();
    let third = PqSecret::from_seed([3; 32]).public().id();
    let (mut me, mut bob) = contact_pair(&mock, &ed, pin);
    let from = bob.local().unwrap();
    deliver(&mut me, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement: vec![] }).await;
    // Not the report that was shown: refused.
    assert!(!me.dismiss_host_pq_warning("bob", third));
    assert!(!me.dismiss_host_pq_warning("mallory", other));
    assert!(me.host_pq_checks().2.is_some());
    assert!(me.dismiss_host_pq_warning("bob", other));
    assert_eq!(me.host_pq_checks(), (false, None, None));
    assert_eq!(me.pinned_pq_instance(), Some(pin), "the pin stays: no first use again");
    // Kept across a restart; the same warning again is not shown, another key is.
    let mut back = mock.engine("me", "m1");
    assert_eq!(back.load_state(&me.export_state()), LoadOutcome::Restored);
    assert_eq!(back.host_pq_checks.dismissed, vec![instance_pq::DismissedReport { pq_id: other, user_id: "bob".into(), class: instance_pq::REPORT_WARNING }]);
    deliver(&mut me, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement: vec![] }).await;
    assert_eq!(me.host_pq_checks(), (false, None, None));
    // A dismissed warning never suppresses a blocking report of the same key.
    let endorsement = endorse(&mut bob, &ed, &other);
    me.pin_owner("s1", "bob", trust::OwnerSource::Invite);
    deliver(&mut me, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement }).await;
    assert_eq!(me.host_pq_checks().1, Some(("bob".to_string(), other)), "owner-endorsed: blocking despite the dismissed warning");
    // A warning dismissal does not resolve a blocking report.
    assert!(!me.dismiss_host_pq_warning("bob", other));
    assert!(me.host_pq_checks().1.is_some());
}

#[tokio::test]
async fn a_blocking_report_is_resolved_only_for_the_report_shown_and_never_suppressed() {
    let mock = mock();
    let ed = skwod_crypto::instance::generate().1.to_vec();
    let pin = PqSecret::from_seed([1; 32]).public().id();
    let other = PqSecret::from_seed([2; 32]).public().id();
    let (a1, mut a2) = anchored_pair(&mock, &ed, pin).await;
    let from = a1.local().unwrap();
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement: vec![] }).await;
    assert!(!a2.keep_pin_after_host_pq_conflict("alice", pin), "not the report shown");
    assert!(!a2.dismiss_host_pq_warning("alice", other), "a warning dismissal never resolves it");
    assert!(a2.host_pq_checks().1.is_some());
    assert!(a2.keep_pin_after_host_pq_conflict("alice", other));
    assert_eq!(a2.host_pq_checks(), (false, None, None));
    assert_eq!(a2.pinned_pq_instance(), Some(pin), "the pin stays");
    assert!(a2.host_pq_checks.dismissed.is_empty(), "nothing recorded to suppress it");
    deliver(&mut a2, &from, &Content::HostPqKey { instance_key: ed, pq_id: other, endorsement: vec![] }).await;
    assert_eq!(a2.host_pq_checks().1, Some(("alice".to_string(), other)), "sent again, it blocks again");
}

/// A stored pin or checks section that does not read: the state still loads, the bytes are
/// written back as they were, and the host's post-quantum checks fail closed (never "no pin").
#[tokio::test]
async fn an_unreadable_pin_or_checks_section_is_kept_and_fails_closed() {
    let mock = mock();
    let ed = skwod_crypto::instance::generate().1.to_vec();
    let pin = PqSecret::from_seed([1; 32]).public().id();
    let other = PqSecret::from_seed([2; 32]).public().id();
    for pin_section in [true, false] {
        let (a1, mut a2) = anchored_pair(&mock, &ed, pin).await;
        let garbled = vec![9u8, 9, 9];
        if pin_section {
            a2.instance_pq = instance_pq::InstancePq::import(Some(&garbled));
        } else {
            a2.host_pq_checks = instance_pq::HostPqChecks::import(Some(&garbled));
        }
        let mut back = mock.engine("alice", "a2");
        assert_eq!(back.load_state(&a2.export_state()), LoadOutcome::Restored, "the device state still loads");
        assert!(back.host_pq_unreadable() && back.pq_status().unreadable);
        back.pinned_instance_key = Some(ed.clone());
        assert!(!back.pq_cosign_ok(&ed, b"m", &serde_json::json!({})), "fails closed");
        assert!(back.pq_instance_key().await.is_err());
        // Neither replaced nor cleared over it, and nothing a peer says is kept.
        back.set_pinned_pq_instance(other);
        back.clear_pinned_pq_instance();
        deliver(&mut back, &a1.local().unwrap(), &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement: vec![] }).await;
        assert_eq!(back.host_pq_checks(), (false, None, None));
        assert!(back.host_pq_unreadable());
        let mut again = mock.engine("alice", "a2");
        assert_eq!(again.load_state(&back.export_state()), LoadOutcome::Restored);
        assert!(again.host_pq_unreadable(), "written back byte for byte");
        // The user's confirmed repair sets it aside; a pin stays required until the app sets
        // its own stored pin again.
        again.pq_reset_unreadable();
        assert!(!again.host_pq_unreadable() && !again.pq_status().unreadable);
        assert_eq!(again.pinned_pq_instance(), None);
        assert!(!again.pq_cosign_ok(&ed, b"m", &serde_json::json!({})), "still requires a pin");
        assert!(again.pq_instance_key().await.is_err());
        let mut kept = mock.engine("alice", "a2");
        assert_eq!(kept.load_state(&again.export_state()), LoadOutcome::Restored);
        assert!(kept.pq_instance_key().await.is_err(), "across a restart too");
        again.set_pinned_pq_instance(pin);
        assert_eq!(again.pinned_pq_instance(), Some(pin));
    }
}

/// A report from a device whose PQ slot has a different key offered (awaiting the person's
/// decision) counts for nothing.
#[tokio::test]
async fn a_report_from_a_device_with_an_unsettled_pq_key_is_ignored() {
    let mock = mock();
    let ed = skwod_crypto::instance::generate().1.to_vec();
    let pin = PqSecret::from_seed([1; 32]).public().id();
    let other = PqSecret::from_seed([2; 32]).public().id();
    let (a1, mut a2) = anchored_pair(&mock, &ed, pin).await;
    let ik = a1.store.identity_key();
    a2.pq.anchors.anchors.get_mut(&ik).unwrap().conflict = Some(pq::PqConflict {
        user_id: "alice".into(),
        offered_id: other,
        at: 1,
        offered: vec![],
        source: pq::AnchorSource::Session,
        flags: 0,
    });
    deliver(&mut a2, &a1.local().unwrap(), &Content::HostPqKey { instance_key: ed.clone(), pq_id: other, endorsement: vec![] }).await;
    assert_eq!(a2.host_pq_checks(), (false, None, None));
}
