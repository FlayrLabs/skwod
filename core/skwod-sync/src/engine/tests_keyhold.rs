//! Build 55: a contact's key change holds traffic with the new key, both ways, until the user
//! of THIS device accepts (or verifies) — whether or not the contact was verified (`keyhold.rs`).

use super::*;

fn bob_row(device: &str, store: &SignalStore, link: Option<(&str, Vec<u8>)>) -> serde_json::Value {
    serde_json::json!({
        "user_id": "bob", "device_id": device, "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(store.identity_key()),
        "linked_by": link.as_ref().map(|(by, _)| by.to_string()), "link_sig": link.as_ref().map(|(_, sig)| B64.encode(sig)),
    })
}

type Listing = std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>;

/// A server whose directory lists `listing` for bob (and answers everything else with `{}`).
fn bob_server(listing: &Listing) -> Mock {
    let served = listing.clone();
    Mock::start(move |_, path| match path {
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "devices": served.lock().unwrap().clone() })),
        _ => (200, serde_json::json!({})),
    })
}

fn chat(id: &str, text: &str) -> Vec<u8> {
    Content::Chat { conversation_id: "conv".into(), message_id: id.into(), text: text.into(), sent_at: 1, sync_peer: None }.encode().unwrap()
}

fn texts(e: &mut Engine) -> Vec<String> {
    e.take_dms().into_iter().map(|m| m.text).collect()
}

/// An UNVERIFIED contact's key change — a reset (old phone gone, new key, no link) and a new key
/// next to the old phone — holds direct messages to them (not encrypted to anyone) and what the
/// new key sends (held, never a message). Before build 55 the second case sent to the old phone
/// and raised only a per-device notice.
#[tokio::test]
async fn an_unverified_contacts_key_change_holds_dms_both_ways() {
    let (b1, b2) = (SignalStore::generate(), SignalStore::generate());
    for reset in [false, true] {
        let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
        let mock = bob_server(&listing);
        let mut me = mock.engine("me", "m1");
        me.fetch_devices("bob").await.unwrap();
        assert!(!me.contact_held("bob") && !me.is_verified(&addr("bob", "b1")));
        me.take_security_notices();
        // Bob's account now lists a key this device never accepted, vouched for by nobody.
        *listing.lock().unwrap() = if reset { vec![bob_row("b2", &b2, None)] } else { vec![bob_row("b1", &b1, None), bob_row("b2", &b2, None)] };
        me.fetch_devices("bob").await.unwrap();
        assert!(me.contact_held("bob"), "reset={reset}");
        let (verified, held, _, new_keys) = me.contact_status("bob");
        assert!(!verified && held && new_keys == 1);
        assert!(me.take_security_notices().iter().any(|n| n.kind == "identity_changed" && n.user_id == "bob" && !n.was_verified), "the user is told");
        // SENDING: the DM is refused before anything is sealed (the outbox keeps it on hold).
        mock.take();
        let err = me.send_dm_as("conv", &["bob".to_string()], "m1", "hello?", None).await.unwrap_err();
        assert!(matches!(&err, EngineError::IdentityChanged(u) if u == "bob"), "reset={reset}: {err:?}");
        assert!(!mock.take().iter().any(|(_, p)| p.contains("prekey-bundle") || p.contains("sealed")), "nothing was sealed to anyone");
        // RECEIVING: what the new key sends is held, never delivered as bob's message.
        me.dm_participants.insert("conv".into(), vec!["me".into(), "bob".into()]);
        me.dir_refreshed.insert("bob".into(), Instant::now());
        let local = me.local().unwrap();
        me.store.accept_identity(&addr("bob", "b2"), &b2.identity_key()).unwrap();
        me.handle_content(&local, addr("bob", "b2"), &chat("x", "it's me, new phone"), now_ms() as i64).await;
        assert!(texts(&mut me).is_empty());
        assert_eq!((me.held_inbound.len(), me.held_message_count("bob")), (1, 1));
        if !reset {
            // The old phone is still bob's and is still read.
            me.store.accept_identity(&addr("bob", "b1"), &b1.identity_key()).unwrap();
            me.handle_content(&local, addr("bob", "b1"), &chat("y", "old phone"), now_ms() as i64).await;
            assert_eq!(texts(&mut me), ["old phone"]);
        }
    }
}

/// Accept delivers what was held, in the order it reached the mailbox, lifts the hold for
/// sends, and forgets nothing else that is still held for another contact.
#[tokio::test]
async fn accept_releases_held_messages_in_order() {
    let (b1, b2) = (SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    let (b2a, local) = (addr("bob", "b2"), me.local().unwrap());
    // Held as they arrived — the mailbox handed them over out of order.
    me.hold_inbound(b2a.clone(), &chat("3", "third"), now_ms() as i64 - 1_000);
    me.hold_inbound(b2a.clone(), &chat("1", "first"), now_ms() as i64 - 3_000);
    me.hold_inbound(b2a.clone(), &chat("2", "second"), now_ms() as i64 - 2_000);
    me.hold_inbound(addr("carol", "c9"), &chat("c", "someone else's"), now_ms() as i64);
    assert_eq!(me.held_message_count("bob"), 3);
    me.dm_participants.insert("conv".into(), vec!["me".into(), "bob".into()]);
    let shown = me.accept_fingerprint("bob");
    me.accept_identity_change(&addr("bob", ""), &shown).await.unwrap();
    assert_eq!(texts(&mut me), ["first", "second", "third"]);
    assert!(!me.contact_held("bob") && me.contact_device_trusted(&b2a));
    assert_eq!(me.held_inbound.len(), 1, "carol's stays held");
    let _ = local;
}

/// "Block this key": what was held is discarded, the key's later messages are dropped unread
/// (not held), it is not asked about again, and nothing is sent to it. Undo holds it again.
#[tokio::test]
async fn blocking_a_key_discards_what_it_sent_and_drops_what_it_sends() {
    let ca = CertAuthority::generate().unwrap();
    let (b1, mut b2) = (SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.trust_root = Some(ca.trust_root_public.clone());
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    let b2a = addr("bob", "b2");
    me.hold_inbound(b2a.clone(), &chat("1", "one"), now_ms() as i64);
    me.hold_inbound(b2a.clone(), &chat("2", "two"), now_ms() as i64);
    let shown = me.accept_fingerprint("bob");
    // A stale banner blocks nothing.
    assert!(matches!(me.reject_identity_change("bob", "stale").await, Err(EngineError::IdentityChanged(_))));
    assert_eq!(me.held_inbound.len(), 2);
    me.reject_identity_change("bob", &shown).await.unwrap();
    assert!(me.held_inbound.is_empty(), "discarded");
    assert!(!me.contact_held("bob") && me.contact_key_blocked("bob"));
    assert_eq!(me.contact_status("bob"), (false, false, 0, 0));
    // What that key sends now is dropped unread.
    me.dir_refreshed.insert("bob".into(), Instant::now());
    let envelope = seal_first(&ca, &mut b2, &b2a, &mut me, &Content::decode(&chat("3", "three")).unwrap());
    assert!(receive(&mut me, &envelope).await.is_none());
    assert!(me.held_inbound.is_empty() && me.store.known_identity(&b2a).is_none());
    me.hold_inbound(b2a.clone(), &chat("4", "four"), now_ms() as i64);
    me.store.accept_identity(&b2a, &b2.identity_key()).unwrap();
    let local = me.local().unwrap();
    me.handle_content(&local, b2a.clone(), &chat("5", "five"), 0).await;
    assert!(me.held_inbound.is_empty() && texts(&mut me).is_empty());
    // Nothing goes to it, and a DM is not "on hold" for it either (the outbox fails it).
    assert!(matches!(me.send_dm_as("conv", &["bob".to_string()], "m1", "hi", None).await, Err(EngineError::IdentityChanged(_))));
    assert!(!me.contact_held("bob"));
    // A listing change does not ask about the blocked key again.
    me.take_security_notices();
    me.fetch_devices("bob").await.unwrap();
    assert!(!me.take_security_notices().iter().any(|n| n.kind == "identity_changed"));
    // Undo: held again.
    me.unblock_identity_change("bob");
    assert!(me.contact_held("bob") && !me.contact_key_blocked("bob"));
}

/// Channels: sender keys and the sealed fan-out skip ONLY the held device. Bob's trusted phone
/// and everyone else stay recipients; with the held contact the only other member, the send
/// still goes ahead (to nobody) rather than failing.
#[tokio::test]
async fn a_channel_skips_the_held_device_only() {
    let (b1, b2, c1) = (SignalStore::generate(), SignalStore::generate(), SignalStore::generate());
    let carol = serde_json::json!({ "user_id": "carol", "device_id": "c1", "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(c1.identity_key()) });
    let mut me = engine("me", "m1");
    let members = |rows: Vec<serde_json::Value>| serde_json::Value::Array(rows);
    me.ingest_devices(None, &members(vec![bob_row("b1", &b1, None), carol.clone()]));
    let targets = me.ingest_devices(None, &members(vec![bob_row("b1", &b1, None), bob_row("b2", &b2, None), carol.clone()]));
    let targets: Vec<DeviceAddress> = targets.into_iter().map(|(d, _)| d).collect();
    assert_eq!(targets, [addr("bob", "b1"), addr("carol", "c1")], "bob's held device is no key holder; the others are");
    assert!(me.contact_held("bob") && !me.contact_held("carol"));
    // The last gate before encryption refuses it, whatever path gets there.
    let skdm = Content::SenderKey { channel_id: "ch".into(), skdm: vec![1, 2, 3] };
    assert!(matches!(me.send_content(&[addr("bob", "b2")], &skdm).await, Err(EngineError::IdentityChanged(_))));
    // The channel key round: the held device is not among those that need our key.
    let mut roster = trust::Roster::default();
    roster.members.extend(["me".to_string(), "bob".to_string(), "carol".to_string()]);
    me.rosters.insert("srv".into(), roster);
    let cleared = me.clear_devices("srv", "channel:ch", targets.clone());
    assert_eq!(cleared, targets);
    // Bob reset (only the new key left): the channel goes on with carol.
    let targets = me.ingest_devices(None, &members(vec![bob_row("b2", &b2, None), carol]));
    assert_eq!(targets.into_iter().map(|(d, _)| d).collect::<Vec<_>>(), [addr("carol", "c1")]);
    // And a GROUP direct message skips only the held member.
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b2", &b2, None)]));
    let served = listing.clone();
    let c1_key = c1.identity_key();
    let mock = Mock::start(move |_, path| match path {
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "devices": served.lock().unwrap().clone() })),
        "/api/e2ee/users/carol/devices" => (200, serde_json::json!({ "devices": [{ "user_id": "carol", "device_id": "c1", "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(&c1_key) }] })),
        _ => (200, serde_json::json!({})),
    });
    let mut me = mock.engine("me", "m1");
    *listing.lock().unwrap() = vec![bob_row("b1", &b1, None)];
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    let local = me.local().unwrap();
    let (bob, carol) = ("bob".to_string(), "carol".to_string());
    let resolved = me.resolve_dm_targets(&local, &[&bob, &carol]).await.unwrap();
    assert_eq!(resolved, [vec![addr("carol", "c1")]], "the group goes on without the held member");
    assert!(matches!(me.resolve_dm_targets(&local, &[&bob]).await, Err(EngineError::IdentityChanged(_))), "a 1:1 waits");
}

/// A device LINKED by a device of theirs this device trusts is not a key change: no hold, a
/// "new device" notice, and it gets messages. Nor is a first contact (trust on first use).
#[tokio::test]
async fn a_linked_and_vouched_device_and_a_first_contact_are_not_held() {
    let (b1, b2, b3) = (SignalStore::generate(), SignalStore::generate(), SignalStore::generate());
    let mut me = engine("me", "m1");
    // First sight, two devices: pinned as they are, nothing held, nothing to say.
    let out = me.ingest_devices(Some("bob"), &serde_json::json!([bob_row("b1", &b1, None), bob_row("b3", &b3, None)]));
    assert_eq!(out.len(), 2);
    assert!(!me.contact_held("bob") && me.take_security_notices().is_empty());
    // b1 links b2.
    let link = b1.sign_link("bob", &b2.identity_key()).unwrap();
    let out = me.ingest_devices(Some("bob"), &serde_json::json!([bob_row("b1", &b1, None), bob_row("b3", &b3, None), bob_row("b2", &b2, Some(("b1", link)))]));
    assert_eq!(out.len(), 3);
    assert!(!me.contact_held("bob"));
    let kinds: Vec<String> = me.take_security_notices().into_iter().map(|n| n.kind).collect();
    assert_eq!(kinds, ["new_device"]);
    assert_eq!(me.contact_status("bob"), (false, false, 3, 0));
}

/// One of OUR OWN devices accepted bob's new key: this device takes on exactly that set (and
/// delivers what it held) — at once when it sees the same listing, or once it does. Never
/// from anyone else, never a set other than the one accepted there, and never over a Block
/// made here afterwards.
#[tokio::test]
async fn a_siblings_accept_takes_effect_here_and_only_for_that_set() {
    let (b1, b2, b3) = (SignalStore::generate(), SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    let m2 = add_sibling(&mut me, "m2");
    let local = me.local().unwrap();
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    me.hold_inbound(addr("bob", "b2"), &chat("1", "held one"), now_ms() as i64);
    me.dm_participants.insert("conv".into(), vec!["me".into(), "bob".into()]);
    let fingerprint = me.accept_fingerprint("bob");
    let keys = vec![("b2".to_string(), b2.identity_key())];
    let decision = |fingerprint: &str, accept: bool, at: i64| {
        Content::KeyDecision { user: "bob".into(), fingerprint: fingerprint.into(), keys: keys.clone(), accept, at }.encode().unwrap()
    };
    // From someone who is not one of our own devices: nothing.
    me.store.accept_identity(&addr("bob", "b1"), &b1.identity_key()).unwrap();
    me.handle_content(&local, addr("bob", "b1"), &decision(&fingerprint, true, 1), 0).await;
    me.release_sibling_accepts().await;
    assert!(me.contact_held("bob"));
    // From our sibling, for a DIFFERENT set (it saw b3 too): waits, accepts nothing.
    let theirs = {
        let mut c = trust::ContactTrust::default();
        c.unvouched.insert("b2".into(), b2.identity_key());
        c.unvouched.insert("b3".into(), b3.identity_key());
        c.accept_fingerprint()
    };
    me.handle_content(&local, addr("me", "m2"), &decision(&theirs, true, now_ms() as i64), 0).await;
    me.release_sibling_accepts().await;
    assert!(me.contact_held("bob") && me.keyhold.pending_accepts.contains_key("bob"));
    // The same set as here: taken on, and what was held is delivered.
    me.handle_content(&local, addr("me", "m2"), &decision(&fingerprint, true, now_ms() as i64), 0).await;
    me.release_sibling_accepts().await;
    assert!(!me.contact_held("bob") && me.contact_device_trusted(&addr("bob", "b2")));
    assert_eq!(texts(&mut me), ["held one"]);
    assert!(me.take_security_notices().iter().any(|n| n.kind == "key_accepted_elsewhere"));

    // The waiting case: the sibling accepted {b2, b3}; this device sees that listing later.
    let mut late = mock.engine("me", "m1");
    late.last_sibling_check = Some(Instant::now());
    late.siblings.insert("m2".into(), m2.identity.clone());
    late.store.accept_identity(&addr("me", "m2"), &m2.identity).unwrap();
    *listing.lock().unwrap() = vec![bob_row("b1", &b1, None)];
    late.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    late.fetch_devices("bob").await.unwrap();
    let local = late.local().unwrap();
    let keys3 = vec![("b2".to_string(), b2.identity_key()), ("b3".to_string(), b3.identity_key())];
    let at = now_ms() as i64;
    let d = Content::KeyDecision { user: "bob".into(), fingerprint: theirs.clone(), keys: keys3, accept: true, at }.encode().unwrap();
    late.handle_content(&local, addr("me", "m2"), &d, 0).await;
    assert!(late.contact_held("bob"));
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None), bob_row("b3", &b3, None)];
    late.fetch_devices("bob").await.unwrap();
    assert!(!late.contact_held("bob"), "the listing the sibling accepted, now here too");
    assert!(late.releasable.contains("bob"));

    // A Block here AFTER the sibling's accept wins over it.
    let mut blocker = mock.engine("me", "m1");
    blocker.last_sibling_check = Some(Instant::now());
    blocker.siblings.insert("m2".into(), m2.identity.clone());
    blocker.store.accept_identity(&addr("me", "m2"), &m2.identity).unwrap();
    *listing.lock().unwrap() = vec![bob_row("b1", &b1, None)];
    blocker.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    blocker.fetch_devices("bob").await.unwrap();
    let fp = blocker.accept_fingerprint("bob");
    let old = now_ms() as i64 - 60_000;
    blocker.reject_identity_change("bob", &fp).await.unwrap();
    let local = blocker.local().unwrap();
    for at in [old, now_ms() as i64 + 1_000] {
        // Made before the Block, or (by its clock) after it: an accept never lifts a Block.
        let d = Content::KeyDecision { user: "bob".into(), fingerprint: fp.clone(), keys: keys.clone(), accept: true, at }.encode().unwrap();
        blocker.handle_content(&local, addr("me", "m2"), &d, 0).await;
        assert!(blocker.contact_key_blocked("bob") && !blocker.contact_device_trusted(&addr("bob", "b2")));
    }
}

/// Accept takes on exactly the keys the banner showed — never a key the user blocked (a host
/// re-presenting a blocked key next to a genuine new one gets it nowhere), and never one listed
/// after the banner was drawn. Only the user's unblock lifts a Block.
#[tokio::test]
async fn accept_never_unblocks_and_takes_only_what_the_banner_showed() {
    let (b1, b2, b3, b4) = (SignalStore::generate(), SignalStore::generate(), SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    let fp = me.accept_fingerprint("bob");
    me.reject_identity_change("bob", &fp).await.unwrap();
    // The host lists the blocked key again, next to a new one.
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None), bob_row("b3", &b3, None)];
    me.fetch_devices("bob").await.unwrap();
    assert_eq!(me.contact_status("bob").3, 1, "only b3 is asked about");
    let shown = me.accept_fingerprint("bob");
    // A key listed after the banner was drawn: nothing is accepted, b4 stays held.
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None), bob_row("b3", &b3, None), bob_row("b4", &b4, None)];
    assert!(matches!(me.accept_identity_change(&addr("bob", ""), &shown).await, Err(EngineError::IdentityChanged(_))));
    assert!(!me.contact_device_trusted(&addr("bob", "b3")) && !me.contact_device_trusted(&addr("bob", "b4")));
    // Back to what was shown: b3 is taken on; the blocked b2 is not, and stays blocked.
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None), bob_row("b3", &b3, None)];
    me.accept_identity_change(&addr("bob", ""), &shown).await.unwrap();
    assert!(me.contact_device_trusted(&addr("bob", "b3")));
    assert!(!me.contact_device_trusted(&addr("bob", "b2")) && me.contact_key_blocked("bob") && !me.contact_held("bob"));
    assert!(me.key_rejected("bob", &b2.identity_key()));
    // Only an explicit unblock lifts it: b2 is asked about again (held), not trusted.
    me.unblock_identity_change("bob");
    assert!(me.contact_held("bob") && !me.contact_device_trusted(&addr("bob", "b2")));
}

/// The new message is appended after every older one, so a build that does not know it drops
/// it (and keeps holding) instead of reading it as something else.
#[test]
fn the_key_decision_is_a_new_wire_tag() {
    let tag = |c: Content| postcard::to_stdvec(&c).unwrap()[0];
    let decision = Content::KeyDecision { user: String::new(), fingerprint: String::new(), keys: Vec::new(), accept: true, at: 0 };
    assert_eq!(tag(decision), tag(Content::SiblingStateRequest) + 1);
}

/// Holds and decisions survive a reload; the decisions (not what was held) travel in the key
/// backup; and a state without the new section — what a 0.54 build keeps — still holds.
#[tokio::test]
async fn holds_and_decisions_survive_a_reload_and_travel_in_the_backup() {
    let (b1, b2, b3) = (SignalStore::generate(), SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    let fp = me.accept_fingerprint("bob");
    me.reject_identity_change("bob", &fp).await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None), bob_row("b3", &b3, None)];
    me.fetch_devices("bob").await.unwrap();
    me.hold_inbound(addr("bob", "b3"), &chat("1", "held"), now_ms() as i64);
    assert!(me.contact_held("bob") && me.contact_key_blocked("bob"));

    let state = me.export_state();
    let mut again = mock.engine("me", "m1");
    assert_eq!(again.load_state(&state), LoadOutcome::Restored);
    assert!(again.contact_held("bob") && again.contact_key_blocked("bob"));
    assert_eq!(again.held_message_count("bob"), 1);
    assert_eq!(again.keyhold, me.keyhold);

    // Without the section (a 0.54 build skips it): the hold is still there — only the Block is
    // forgotten, so the blocked key is asked about again. Nothing is let through.
    let mut section = Vec::new();
    accounts::write_section(&mut section, keyhold::SECTION_KEYHOLD, &me.keyhold_export());
    let at = state.windows(section.len()).position(|w| w == section.as_slice()).expect("the section is in the state");
    let mut old = state.clone();
    old.drain(at..at + section.len());
    let mut older = mock.engine("me", "m1");
    assert_eq!(older.load_state(&old), LoadOutcome::Restored);
    assert!(older.contact_held("bob") && !older.contact_key_blocked("bob"));
    assert_eq!(older.contact_status("bob").3, 2);

    // The backup carries the Block (as it carries the verified marks), never what was held.
    let tail = me.backup_ext();
    let mut restored = mock.engine("me", "m1");
    restored.apply_backup_ext(&tail);
    assert!(restored.contact_key_blocked("bob") && restored.held_inbound.is_empty());
    assert!(restored.keyhold.notified.is_empty() && restored.keyhold.pending_accepts.is_empty());
}

/// The held store is bounded: per contact, in all, and by age. Only messages count as
/// "messages held", and a notification is raised once per key change, naming nothing held.
#[test]
fn the_held_store_is_bounded_by_count_and_age() {
    let mut me = engine("me", "m1");
    let b1 = SignalStore::generate();
    let now = now_ms() as i64;
    let mut ghosts = Vec::new();
    for u in 0..6 {
        let user = format!("u{u}");
        let ghost = SignalStore::generate();
        me.ingest_devices(Some(&user), &serde_json::json!([{ "user_id": user, "device_id": "d1", "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(b1.identity_key()) }]));
        me.ingest_devices(Some(&user), &serde_json::json!([
            { "user_id": user, "device_id": "d1", "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(b1.identity_key()) },
            { "user_id": user, "device_id": "new", "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(ghost.identity_key()) },
        ]));
        ghosts.push(ghost);
    }
    me.take_held_arrivals();
    // Per contact: at most 50, the oldest go first.
    for i in 0..60 {
        me.hold_inbound(addr("u0", "new"), &chat(&i.to_string(), &format!("m{i}")), now);
    }
    assert_eq!(me.held_message_count("u0"), 50);
    assert!(me.held_inbound.iter().all(|h| h.plaintext != chat("0", "m0")));
    // In all: at most 200.
    for u in 1..6 {
        for i in 0..50 {
            me.hold_inbound(addr(&format!("u{u}"), "new"), &chat(&i.to_string(), "x"), now);
        }
    }
    assert_eq!(me.held_inbound.len(), 200);
    // By age: older than 30 days is not held, and what grew old is dropped at the next hold.
    let mut fresh = engine("me", "m1");
    fresh.ingest_devices(Some("u0"), &serde_json::json!([{ "user_id": "u0", "device_id": "d1", "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(b1.identity_key()) }]));
    fresh.ingest_devices(Some("u0"), &serde_json::json!([
        { "user_id": "u0", "device_id": "d1", "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(b1.identity_key()) },
        { "user_id": "u0", "device_id": "new", "delivery_key": B64.encode([5u8; 32]), "identity_key": B64.encode(ghosts[0].identity_key()) },
    ]));
    let month = keyhold::MAX_HELD_AGE_MS;
    fresh.hold_inbound(addr("u0", "new"), &chat("old", "too old"), now - month - 1);
    assert!(fresh.held_inbound.is_empty());
    fresh.hold_inbound(addr("u0", "new"), &chat("aging", "will age"), now - month + 60_000);
    fresh.held_inbound[0].received_at = now - month - 10; // time passes
    fresh.hold_inbound(addr("u0", "new"), &chat("new", "fresh"), now);
    assert_eq!(fresh.held_inbound.len(), 1);
    assert_eq!(fresh.held_message_count("u0"), 1);
    // Keys and other control traffic are held but are not "messages".
    let skdm = Content::SenderKey { channel_id: "ch".into(), skdm: vec![1] }.encode().unwrap();
    fresh.hold_inbound(addr("u0", "new"), &skdm, now);
    assert_eq!((fresh.held_inbound.len(), fresh.held_message_count("u0")), (2, 1));
    // A notification once per key change.
    assert_eq!(fresh.take_held_arrivals(), ["u0"]);
    fresh.hold_inbound(addr("u0", "new"), &chat("more", "more"), now);
    assert!(fresh.take_held_arrivals().is_empty(), "not once per message");
    let state = fresh.export_state();
    let mut reloaded = engine("me", "m1");
    assert_eq!(reloaded.load_state(&state), LoadOutcome::Restored);
    reloaded.hold_inbound(addr("u0", "new"), &chat("again", "after a reload"), now);
    assert!(reloaded.take_held_arrivals().is_empty(), "nor once per launch");
}

/// A contact who reinstalls again and again before anyone accepts (a developer testing builds):
/// each new key supersedes the last unaccepted one in the SAME hold — one per-device notice, one
/// notification; what a superseded key sent is dropped; Accept takes on only the latest. Each
/// replacement is said again as `identity_changed` (review 0.54 L2): the banner is redrawn, and
/// an Accept drawn for the replaced key is refused.
#[tokio::test]
async fn repeated_reinstalls_make_one_hold_that_the_latest_key_supersedes() {
    let keys: Vec<SignalStore> = (0..4).map(|_| SignalStore::generate()).collect();
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b0", &keys[0], None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    me.take_security_notices();
    let mut notices = 0;
    let mut arrivals = 0;
    let mut prev_banner = String::new();
    for (i, k) in keys.iter().enumerate().skip(1) {
        let device = format!("b{i}");
        *listing.lock().unwrap() = vec![bob_row(&device, k, None)];
        me.fetch_devices("bob").await.unwrap();
        me.hold_inbound(addr("bob", &device), &chat(&device, &format!("from {device}")), now_ms() as i64);
        // (The first key change raises the hold's `identity_changed` with the per-device flag
        // beside it, which the app layer folds into it; each replacement raises
        // `identity_changed` again, and no per-device flag.)
        let banner_before = me.accept_fingerprint("bob");
        let batch = me.take_security_notices();
        notices += usize::from(batch.iter().any(|n| n.kind == "unverified_contact_device"));
        assert!(batch.iter().any(|n| n.kind == "identity_changed" && n.user_id == "bob"), "{i}");
        if i > 1 {
            let stale = prev_banner.clone();
            assert_ne!(stale, banner_before, "the replaced key's banner is not the one shown now");
            assert!(matches!(me.accept_identity_change(&addr("bob", ""), &stale).await, Err(EngineError::IdentityChanged(_))), "{i}");
        }
        prev_banner = banner_before;
        arrivals += me.take_held_arrivals().len();
        let st = me.contact_status("bob");
        assert!(st.1 && st.3 == 1, "one held key at a time: {st:?}");
        assert_eq!(me.held_message_count("bob"), 1, "only what the latest key sent");
    }
    assert_eq!((notices, arrivals), (1, 1), "one per-device notice and one notification for the whole hold");
    let shown = me.accept_fingerprint("bob");
    me.accept_identity_change(&addr("bob", ""), &shown).await.unwrap();
    assert!(me.contact_device_trusted(&addr("bob", "b3")) && !me.contact_held("bob"));
    assert!(!me.contact_device_trusted(&addr("bob", "b1")) && !me.contact_device_trusted(&addr("bob", "b2")));
    // The next key change after a decision is a new hold, announced again.
    *listing.lock().unwrap() = vec![bob_row("b9", &SignalStore::generate(), None)];
    me.fetch_devices("bob").await.unwrap();
    me.hold_inbound(addr("bob", "b9"), &chat("9", "nine"), now_ms() as i64);
    assert_eq!(me.take_held_arrivals(), ["bob"]);
}

/// While a hold is open, a device that appears BESIDE the held one (the held key still listed)
/// is not a reinstall: it is said again, the banner's fingerprint changes, and an Accept drawn
/// for the old set takes on nothing — the extra device stays held until a fresh Accept.
#[tokio::test]
async fn an_extra_device_beside_a_held_one_is_said_again_and_needs_a_fresh_accept() {
    let (b1, b2, b3) = (SignalStore::generate(), SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    me.hold_inbound(addr("bob", "b2"), &chat("1", "one"), now_ms() as i64);
    assert_eq!(me.take_held_arrivals(), ["bob"]);
    assert!(me.take_security_notices().iter().any(|n| n.kind == "identity_changed"));
    let old_banner = me.accept_fingerprint("bob");
    // The host adds b3 next to the pending b2.
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None), bob_row("b3", &b3, None)];
    me.fetch_devices("bob").await.unwrap();
    let again = me.take_security_notices();
    assert!(again.iter().any(|n| n.kind == "identity_changed" && n.user_id == "bob" && n.device_id.is_empty()), "said again: {:?}", again.iter().map(|n| &n.kind).collect::<Vec<_>>());
    assert_eq!(me.contact_status("bob").3, 2);
    assert_ne!(me.accept_fingerprint("bob"), old_banner, "the banner is drawn again");
    me.hold_inbound(addr("bob", "b3"), &chat("2", "two"), now_ms() as i64);
    assert_eq!(me.take_held_arrivals(), ["bob"], "and notified again");
    // The Accept the user gave the old banner: refused, nothing trusted.
    assert!(matches!(me.accept_identity_change(&addr("bob", ""), &old_banner).await, Err(EngineError::IdentityChanged(_))));
    assert!(!me.contact_device_trusted(&addr("bob", "b2")) && !me.contact_device_trusted(&addr("bob", "b3")));
    // A fresh Accept for what is shown now takes on both.
    let now_banner = me.accept_fingerprint("bob");
    me.accept_identity_change(&addr("bob", ""), &now_banner).await.unwrap();
    assert!(me.contact_device_trusted(&addr("bob", "b2")) && me.contact_device_trusted(&addr("bob", "b3")));
}

/// Verify is the other way out of a hold: after a reset, the safety number on this screen is the
/// one on the contact's NEW phone (it covers the held key), and a match takes that key on and
/// delivers what it sent — the same as Accept, and the contact is verified.
#[tokio::test]
async fn verifying_the_new_number_releases_a_hold() {
    let (b1, b2) = (SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    me.hold_inbound(addr("bob", "b2"), &chat("1", "it's me"), now_ms() as i64);
    me.dm_participants.insert("conv".into(), vec!["me".into(), "bob".into()]);
    assert!(me.contact_held("bob"));
    // What Bob's new phone shows: his one device, and mine.
    let (theirs, ours) = skwod_crypto::link::account_fingerprints("bob", &[b2.identity_key()], "me", &[me.store.identity_key()]).unwrap();
    let on_bobs_screen = if ours <= theirs { format!("{ours}{theirs}") } else { format!("{theirs}{ours}") };
    let here = me.safety_number("me", &addr("bob", "")).await.unwrap();
    assert_eq!(here, on_bobs_screen);
    me.verify_contact("bob", &here).await.unwrap();
    assert!(!me.contact_held("bob") && me.is_verified(&addr("bob", "")) && me.contact_device_trusted(&addr("bob", "b2")));
    assert_eq!(texts(&mut me), ["it's me"]);
}

/// A VERIFIED contact: a ghost listed beside a held state that came only from a changed device
/// set (nothing unvouched before) is said — it is not a quiet "supersede". And blocking a ghost
/// lets the verified contact go on: a key the user refused neither holds them nor un-verifies
/// them, and they can be verified again with it still listed.
#[tokio::test]
async fn a_verified_contact_with_a_blocked_ghost_is_not_held_forever() {
    let (b1, b2, g) = (SignalStore::generate(), SignalStore::generate(), SignalStore::generate());
    let sig = b1.sign_link("bob", &b2.identity_key()).unwrap();
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None), bob_row("b2", &b2, Some(("b1", sig)))]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    me.set_verified(&addr("bob", ""), true).unwrap();
    assert!(me.is_verified(&addr("bob", "")) && !me.contact_held("bob"));
    // b2 leaves: the verified set changed — held, nothing unvouched.
    *listing.lock().unwrap() = vec![bob_row("b1", &b1, None)];
    me.fetch_devices("bob").await.unwrap();
    assert!(me.contact_held("bob") && me.contact_status("bob").3 == 0);
    me.take_security_notices();
    // A ghost appears: said, not folded in quietly.
    *listing.lock().unwrap() = vec![bob_row("b1", &b1, None), bob_row("g", &g, None)];
    me.fetch_devices("bob").await.unwrap();
    assert!(me.take_security_notices().iter().any(|n| n.user_id == "bob" && n.kind == "identity_changed"));
    // Verify again (the number covers b1 and the held ghost — compare, it matches): then a
    // fresh case — the user blocks the ghost instead.
    let fp = me.accept_fingerprint("bob");
    me.reject_identity_change("bob", &fp).await.unwrap();
    assert!(me.contact_key_blocked("bob"));
    // Only b2's departure is left to decide; verifying covers b1 alone — the ghost is not in it.
    let n = me.safety_number("me", &addr("bob", "")).await.unwrap();
    me.verify_contact("bob", &n).await.unwrap();
    assert!(me.is_verified(&addr("bob", "")), "a blocked ghost does not un-verify them");
    assert!(!me.contact_held("bob"), "nor hold them");
    assert!(!me.contact_device_trusted(&addr("bob", "g")) && me.contact_key_blocked("bob"));
    let st = me.contact_status("bob");
    assert!(st.0 && !st.1, "{st:?}");
}

/// A channel row this device could not read, from a contact's new key: held for a re-read while
/// the key is undecided; dropped quietly once the user BLOCKED it (never held, never a
/// "couldn't decrypt" placeholder, never asked for), and what was already held from it is
/// forgotten. Unblocking holds again.
#[tokio::test]
async fn a_channel_row_from_a_blocked_key_is_dropped_not_held() {
    let (b1, b2) = (SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    let b2a = addr("bob", "b2");
    let now = now_ms() as i64;
    me.acct.first_key_at.insert("channel:c1|bob".into(), 0);
    // Undecided: held, not asked for.
    assert!(me.holds_channel_row_from(&b2a));
    assert!(!me.should_ask_again("channel:c1", &b2a, now));
    me.hold_channel_row("c1", "m1", &b2a, now - 5);
    me.hold_channel_row("c2", "m2", &b2a, now - 4);
    // Blocked: dropped quietly, and what was held is forgotten.
    let shown = me.accept_fingerprint("bob");
    me.reject_identity_change("bob", &shown).await.unwrap();
    assert!(me.contact_key_blocked("bob"));
    assert!(!me.holds_channel_row_from(&b2a), "a row from a blocked key is not held");
    assert!(!me.should_ask_again("channel:c1", &b2a, now), "nor shown as couldn't-decrypt and asked for");
    assert!(!me.acct.retry_asked.keys().any(|k| k.starts_with("held:")), "{:?}", me.acct.retry_asked.keys().collect::<Vec<_>>());
    assert_eq!((me.channel_rewind("c1"), me.channel_rewind("c2")), (None, None));
    assert!(me.channels_to_reread().is_empty());
    // A refused ask an earlier build left for that key is not turned into a held row either.
    me.acct.retry_asked.insert("ch:c3:m9".into(), accounts::RetryAsk { device: b2a.clone(), at_ms: now, scope: Some("channel:c3".into()) });
    let mut loaded = mock.engine("me", "m1");
    assert_eq!(loaded.load_state(&me.export_state()), LoadOutcome::Restored);
    assert!(!loaded.acct.retry_asked.keys().any(|k| k.starts_with("held:")), "{:?}", loaded.acct.retry_asked.keys().collect::<Vec<_>>());
    // Undo the Block: held (and asked about) again.
    me.unblock_identity_change("bob");
    assert!(me.holds_channel_row_from(&b2a));
}

/// Rows held from a contact's new key are read again on EVERY device of the account once the
/// key is accepted: here (accept), and on a sibling when its `KeyDecision` arrives — the
/// channel is listed for a re-read (`channels_to_reread`) after the held sender key was
/// released, not only when it is next opened.
#[tokio::test]
async fn an_accept_here_or_on_a_sibling_lists_the_channel_for_a_reread() {
    let (b1, b2) = (SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let b2a = addr("bob", "b2");
    let now = now_ms() as i64;
    // This device accepts.
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    me.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    me.hold_channel_row("c1", "m1", &b2a, now - 9);
    assert!(me.channels_to_reread().is_empty(), "not while undecided");
    let shown = me.accept_fingerprint("bob");
    me.accept_identity_change(&b2a, &shown).await.unwrap();
    assert_eq!(me.channels_to_reread(), ["c1"]);
    assert_eq!(me.channel_rewind("c1"), Some(now - 9));
    me.channel_reread("c1");
    assert!(me.channels_to_reread().is_empty());

    // A sibling accepts; this device only receives the decision.
    *listing.lock().unwrap() = vec![bob_row("b1", &b1, None)];
    let mut sib = mock.engine("me", "m1");
    sib.last_sibling_check = Some(Instant::now());
    add_sibling(&mut sib, "m2");
    sib.fetch_devices("bob").await.unwrap();
    *listing.lock().unwrap() = vec![bob_row("b2", &b2, None)];
    sib.fetch_devices("bob").await.unwrap();
    sib.hold_channel_row("c1", "m1", &b2a, now - 9);
    sib.hold_channel_row("c2", "m2", &b2a, now - 3);
    let fingerprint = sib.accept_fingerprint("bob");
    let keys = vec![("b2".to_string(), b2.identity_key())];
    let d = Content::KeyDecision { user: "bob".into(), fingerprint, keys, accept: true, at: now }.encode().unwrap();
    let local = sib.local().unwrap();
    sib.handle_content(&local, addr("me", "m2"), &d, 0).await;
    sib.release_sibling_accepts().await;
    assert_eq!(sib.channels_to_reread(), ["c1", "c2"]);
}

fn big_chat(id: usize) -> Vec<u8> {
    Content::Chat { conversation_id: "conv".into(), message_id: format!("m{id}"), text: "x".repeat(250_000), sent_at: 1, sync_peer: None }.encode().unwrap()
}

fn held_bytes(e: &Engine, user: Option<&str>) -> usize {
    e.held_inbound.iter().filter(|h| user.is_none_or(|u| h.sender.user_id == u)).map(|h| h.plaintext.len()).sum()
}

/// Review 0.54 M3: the held store is bounded by BYTES as well as by count (per contact and in
/// all, oldest first), and its age bound does not trust the host's `created_at`: a payload
/// stamped ten years ahead is kept as received now, so it ages out like any other. Before, four
/// contacts × 50 × 250 KB stamped in the future made a 50 MB state that never shrank.
#[test]
fn held_store_is_bounded_by_bytes_and_a_future_created_at_still_ages_out() {
    let mut e = engine("me", "m1");
    let future = now_ms() as i64 + 10 * 365 * 24 * 3_600_000; // host-stamped ten years ahead
    for u in 0..4 {
        for i in 0..50 {
            e.hold_inbound(DeviceAddress::new(format!("user{u}"), "d2"), &big_chat(u * 1000 + i), future);
        }
    }
    let now = now_ms() as i64;
    assert!(e.held_inbound.iter().all(|h| h.received_at <= now), "received_at is never later than now");
    for u in 0..4 {
        let user = format!("user{u}");
        assert!(held_bytes(&e, Some(&user)) <= trust::MAX_HELD_BYTES_PER_USER);
        // The newest of each contact is what is kept.
        assert!(e.held_inbound.iter().any(|h| h.sender.user_id == user && h.plaintext == big_chat(u * 1000 + 49)));
        assert!(!e.held_inbound.iter().any(|h| h.sender.user_id == user && h.plaintext == big_chat(u * 1000)));
    }
    assert!(held_bytes(&e, None) <= trust::MAX_HELD_BYTES);
    // Time passes: what was stamped in the future ages out after the usual month.
    for h in &mut e.held_inbound {
        h.received_at -= keyhold::MAX_HELD_AGE_MS + 1;
    }
    let blob = e.export_state();
    assert!(blob.len() < 3_000_000, "state blob is {} bytes", blob.len());
    e.prune_held();
    assert!(e.held_inbound.is_empty(), "a future-dated hold ages out");
}

/// …and a state written by an earlier build (over budget, stamped in the future) is brought
/// within the bounds when it is loaded.
#[test]
fn held_store_is_pruned_on_load() {
    let mut e = engine("me", "m1");
    let future = now_ms() as i64 + 10 * 365 * 24 * 3_600_000;
    for i in 0..20 {
        e.held_inbound.push(trust::HeldInbound { sender: DeviceAddress::new("user0", "d2"), plaintext: big_chat(i), received_at: future });
    }
    let blob = e.export_state();
    let mut reloaded = engine("me", "m1");
    assert_eq!(reloaded.load_state(&blob), LoadOutcome::Restored);
    assert!(held_bytes(&reloaded, None) <= trust::MAX_HELD_BYTES_PER_USER && !reloaded.held_inbound.is_empty());
    let now = now_ms() as i64;
    assert!(reloaded.held_inbound.iter().all(|h| h.received_at <= now));
    assert!(reloaded.export_state().len() < 1_000_000);
}

/// Review 0.54 L1: a sibling's Block of a key this device has not seen listed yet (its directory
/// read is behind) is not dropped: it waits, survives a restart, and takes effect when the key
/// shows up here — blocked at once, never held or asked about again.
#[tokio::test]
async fn a_siblings_block_of_an_unseen_key_applies_when_the_key_shows_up() {
    let (b1, b2) = (SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    let _m2 = add_sibling(&mut me, "m2");
    let local = me.local().unwrap();
    me.fetch_devices("bob").await.unwrap();
    me.take_security_notices();
    // m2 saw b2 listed and blocked it; this device has only seen b1.
    let d = Content::KeyDecision { user: "bob".into(), fingerprint: "theirs".into(), keys: vec![("b2".into(), b2.identity_key())], accept: false, at: now_ms() as i64 }
        .encode()
        .unwrap();
    me.handle_content(&local, addr("me", "m2"), &d, 0).await;
    assert!(me.keyhold.pending_blocks.contains_key("bob"), "the Block waits");
    assert!(!me.key_rejected("bob", &b2.identity_key()), "not applied to a key this device has not seen");
    // Kept across a restart.
    let state = me.export_state();
    let mut me = {
        let mut e = mock.engine("me", "m1");
        assert_eq!(e.load_state(&state), LoadOutcome::Restored);
        e.last_sibling_check = Some(Instant::now());
        e
    };
    assert!(me.keyhold.pending_blocks.contains_key("bob"));
    // The key shows up here: blocked at once, not held, nothing asked.
    *listing.lock().unwrap() = vec![bob_row("b1", &b1, None), bob_row("b2", &b2, None)];
    me.fetch_devices("bob").await.unwrap();
    assert!(me.key_rejected("bob", &b2.identity_key()) && me.contact_key_blocked("bob"));
    assert!(!me.contact_held("bob") && me.keyhold.pending_blocks.is_empty());
    let notices = me.take_security_notices();
    assert!(!notices.iter().any(|n| n.kind == "unverified_contact_device" && n.device_id == "b2"), "{:?}", notices.iter().map(|n| &n.kind).collect::<Vec<_>>());
    me.hold_inbound(addr("bob", "b2"), &chat("1", "from the blocked key"), now_ms() as i64);
    assert!(me.held_inbound.is_empty() && me.take_held_arrivals().is_empty());
}

/// …also when this device has never looked at the contact before: the first listing is trust on
/// first use for every key EXCEPT one our own device already blocked. And the section a 0.54
/// build reads (`KeyHoldState` alone) still parses with the waiting Blocks written after it.
#[tokio::test]
async fn a_siblings_block_survives_first_sight_of_the_contact() {
    let (b1, b2) = (SignalStore::generate(), SignalStore::generate());
    let listing: Listing = std::sync::Arc::new(std::sync::Mutex::new(vec![bob_row("b1", &b1, None), bob_row("b2", &b2, None)]));
    let mock = bob_server(&listing);
    let mut me = mock.engine("me", "m1");
    me.last_sibling_check = Some(Instant::now());
    let _m2 = add_sibling(&mut me, "m2");
    let local = me.local().unwrap();
    let d = Content::KeyDecision { user: "bob".into(), fingerprint: "theirs".into(), keys: vec![("b2".into(), b2.identity_key())], accept: false, at: now_ms() as i64 }
        .encode()
        .unwrap();
    me.handle_content(&local, addr("me", "m2"), &d, 0).await;
    assert!(me.keyhold.pending_blocks.contains_key("bob"));
    let old_reader: keyhold::KeyHoldState = postcard::from_bytes(&me.keyhold_export()).expect("a 0.54 build still reads the section");
    assert!(old_reader.pending_blocks.is_empty() && old_reader.rejected == me.keyhold.rejected);
    me.fetch_devices("bob").await.unwrap();
    assert!(me.contact_device_trusted(&addr("bob", "b1")), "trust on first use for the rest");
    assert!(!me.contact_device_trusted(&addr("bob", "b2")) && me.key_rejected("bob", &b2.identity_key()));
    assert!(!me.contact_held("bob") && me.keyhold.pending_blocks.is_empty());
}

/// Review 0.54 L3: a backoff persisted (or set) while the clock was far ahead never outlasts its
/// longest hold once the clock is back: clamped on load and on every check.
#[test]
fn pacing_holds_are_clamped_after_a_clock_jump() {
    let mut e = engine("me", "m1");
    let now = now_ms() as i64;
    let far = now + 10 * 365 * 24 * 3_600_000;
    e.pacing.bundle_holds.insert("bob".into(), pacing::Backoff { strikes: 3, until_ms: far });
    e.pacing.repairs.insert("bob.b1".into(), pacing::Backoff { strikes: 3, until_ms: far });
    // On load.
    let state = e.export_state();
    let mut reloaded = engine("me", "m1");
    assert_eq!(reloaded.load_state(&state), LoadOutcome::Restored);
    let now = now_ms() as i64;
    assert!(reloaded.pacing.bundle_holds["bob"].until_ms <= now + pacing::BUNDLE_HOLD_MAX_MS);
    assert!(reloaded.pacing.repairs["bob.b1"].until_ms <= now + pacing::REPAIR_MAX_MS);
    // On check (the jump happens while running): the first check after it clamps, and the
    // hold then ends on time.
    let hold = e.pacing.bundle_hold("bob", now).unwrap();
    assert!(hold.until_ms <= now + pacing::BUNDLE_HOLD_MAX_MS);
    assert!(e.pacing.repair_held("bob.b1", now));
    assert!(!e.pacing.repair_held("bob.b1", now + pacing::REPAIR_MAX_MS + 1_000));
    assert!(e.pacing.bundle_hold("bob", now + pacing::BUNDLE_HOLD_MAX_MS + 1_000).is_none());
}
