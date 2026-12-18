//! 0.57: the bot gates (docs/BOTS.md "Who hands a channel key to a bot"), without a server:
//! each gate failing alone withholds the key; the host's word alone never keys a bot and never
//! keeps a member out; approvals are never replayed; what a bot's rows and reactions need.

use super::*;
use crate::engine::bots::VerifiedApproval;
use skwod_crypto::bot::{self as cbot, BotApproval};

const SRV: &str = "srv";
const CH: &str = "c-general";
const OTHER: &str = "c-secret";

/// Alice's device, with Bob (the bot's creator) on her roster and pinned, a bot whose device key
/// is pinned, a verified approval for `CH`, and the owner's statement on.
struct Setup {
    alice: Engine,
    bob: SignalStore,
    bot_dev: DeviceAddress,
    bot_key: Vec<u8>,
}

fn setup() -> Setup {
    let mut alice = engine("alice", "a1");
    let bob = SignalStore::generate();
    pin(&mut alice, &addr("bob", "b1"), &bob.identity_key());
    alice.rosters.entry(SRV.into()).or_default().members.extend(["alice".to_string(), "bob".to_string()]);
    let bot_key = SignalStore::generate().identity_key();
    let bot_dev = addr("bot", "d1");
    pin(&mut alice, &bot_dev, &bot_key);
    alice.bots.approvals.insert(
        "bot".into(),
        VerifiedApproval {
            server_id: SRV.into(),
            creator_id: "bob".into(),
            creator_device: "b1".into(),
            bot_identity_key: bot_key.clone(),
            channels: vec![CH.into()],
            permissions: cbot::BOT_READ | cbot::BOT_SEND,
            seq: 5,
        },
    );
    alice.bots.note_seq(SRV, "bot", 5);
    alice.bots.statements.insert(SRV.into(), (1, true));
    alice.channel_servers.insert(CH.into(), SRV.into());
    alice.channel_servers.insert(OTHER.into(), SRV.into());
    Setup { alice, bob, bot_dev, bot_key }
}

fn readers(users: &[&str]) -> BTreeSet<String> {
    users.iter().map(|u| u.to_string()).collect()
}

#[test]
fn a_bot_is_keyed_only_while_every_gate_holds() {
    let s = setup();
    let r = readers(&["bob", "bot"]);
    assert!(s.alice.bot_gate(SRV, CH, &s.bot_dev, &r));
    // A channel not in the signed list, even if the host lists the bot as its reader.
    assert!(!s.alice.bot_gate(SRV, OTHER, &s.bot_dev, &r));
    // The creator is not a reader of the channel now.
    assert!(!s.alice.bot_gate(SRV, CH, &s.bot_dev, &readers(&["bot"])));
    // The maker's own app, on their only device: the list of other devices does not name them.
    let mut own = setup();
    own.alice.bots.approvals.get_mut("bot").unwrap().creator_id = "alice".into();
    assert!(own.alice.bot_gate(SRV, CH, &own.bot_dev, &readers(&["bot"])));
    // The owner's statement is off.
    let mut off = setup();
    off.alice.bots.statements.insert(SRV.into(), (2, false));
    assert!(!off.alice.bot_gate(SRV, CH, &off.bot_dev, &r));
    // No statement at all.
    let mut none = setup();
    none.alice.bots.statements.clear();
    assert!(!none.alice.bot_gate(SRV, CH, &none.bot_dev, &r));
    // The creator is not on this device's roster (left, banned, never accepted).
    let mut gone = setup();
    gone.alice.rosters.get_mut(SRV).unwrap().members.remove("bob");
    assert!(!gone.alice.bot_gate(SRV, CH, &gone.bot_dev, &r));
    // The device's pinned key is not the approved one (a key the host swapped in).
    let mut swapped = setup();
    pin(&mut swapped.alice, &addr("bot", "d2"), &SignalStore::generate().identity_key());
    assert!(!swapped.alice.bot_gate(SRV, CH, &addr("bot", "d2"), &r));
    // No approval for this bot.
    let mut unapproved = setup();
    unapproved.alice.bots.approvals.clear();
    assert!(!unapproved.alice.bot_gate(SRV, CH, &unapproved.bot_dev, &r));
    // An approval for another skwod.
    assert!(!s.alice.bot_gate("other-srv", CH, &s.bot_dev, &r));
}

#[test]
fn clear_devices_keys_a_bot_after_the_notice_and_only_in_its_channels() {
    let mut s = setup();
    s.alice.bots.known.entry(SRV.into()).or_default().insert("bot".into());
    let bob_dev = addr("bob", "b1");
    // First keying of the scope: Bob is the baseline; the bot gets a "bot_added" notice first.
    let out = s.alice.clear_devices(SRV, &format!("channel:{CH}"), vec![bob_dev.clone(), s.bot_dev.clone()]);
    assert!(out.contains(&bob_dev) && out.contains(&s.bot_dev), "{out:?}");
    let events = s.alice.take_system_events();
    assert!(events.iter().any(|e| e.kind == crate::engine::BOT_ADDED_EVENT && e.user_id == "bot" && e.by_user_id.as_deref() == Some("bob")), "{events:?}");
    // The host lists the bot as a reader of a channel outside its approval: no key, and no
    // member-held notice either (it is a proven bot, held by its own rules).
    let out = s.alice.clear_devices(SRV, &format!("channel:{OTHER}"), vec![bob_dev.clone(), s.bot_dev.clone()]);
    assert!(!out.contains(&s.bot_dev), "{out:?}");
    assert!(s.alice.take_system_events().iter().all(|e| e.user_id != "bot"));
    // The bot never joins the roster through any of this.
    assert!(!s.alice.rosters[SRV].members.contains("bot"));
}

#[test]
fn a_holder_that_stops_passing_forces_a_rotation() {
    let mut s = setup();
    let scope = format!("channel:{CH}");
    s.alice.ensure_send_key(&scope).unwrap();
    s.alice.send_keys.get_mut(&scope).unwrap().holders.insert(s.bot_dev.clone());
    let r = readers(&["bob", "bot"]);
    assert!(!s.alice.bot_holder_revoked(SRV, CH, &scope, &r));
    // The creator lost the channel (no longer listed as a reader), though the host still lists
    // the bot.
    assert!(s.alice.bot_holder_revoked(SRV, CH, &scope, &readers(&["bot"])));
    // The owner turned bots off.
    s.alice.bots.statements.insert(SRV.into(), (2, false));
    assert!(s.alice.bot_holder_revoked(SRV, CH, &scope, &r));
}

#[test]
fn only_a_bot_gives_out_fresh_keys_and_every_channel_rotates() {
    let mut s = setup();
    let scope = format!("channel:{CH}");
    s.alice.ensure_send_key(&scope).unwrap();
    // A person's device: nothing changes.
    s.alice.bot_fresh_keys();
    assert!(!s.alice.group_key_stale(&scope));
    s.alice.bots.me = Some(crate::engine::BotSelf { server_id: SRV.into(), bot_id: "alice".into(), creator_id: "bob".into(), creator_device: "b1".into(), creator_identity_key: s.bob.identity_key() });
    // A device that dropped the key still counts as a holder; the rotation asks no holder list.
    let devices: BTreeSet<DeviceAddress> = [addr("bob", "b1")].into();
    s.alice.send_keys.get_mut(&scope).unwrap().holders.extend(devices.clone());
    assert!(!s.alice.membership_rotation_needed(&scope, &devices));
    s.alice.bot_fresh_keys();
    assert!(s.alice.membership_rotation_needed(&scope, &devices));
    s.alice.create_group_session(&scope).unwrap();
    assert!(s.alice.send_keys[&scope].holders.is_empty() && !s.alice.group_key_stale(&scope));
}

#[test]
fn a_bots_rows_need_send_and_its_key_and_its_reactions_need_react() {
    let s = setup();
    // Send granted, from the approved device: shown.
    assert!(s.alice.accepted_row_author(SRV, CH, "bot", Some("d1")));
    // From another device of the account (a key nobody approved), or with no device named.
    assert!(!s.alice.accepted_row_author(SRV, CH, "bot", Some("d2")));
    assert!(!s.alice.accepted_row_author(SRV, CH, "bot", None));
    // Outside its channels.
    assert!(!s.alice.accepted_row_author(SRV, OTHER, "bot", Some("d1")));
    // Reactions need Add Reactions, which this approval does not grant.
    assert!(!s.alice.accepted_reactor(SRV, CH, "bot"));
    // A read-only bot's rows are not shown; with React its reactions are.
    let mut ro = setup();
    ro.alice.bots.approvals.get_mut("bot").unwrap().permissions = cbot::BOT_READ | cbot::BOT_REACT;
    assert!(!ro.alice.accepted_row_author(SRV, CH, "bot", Some("d1")));
    assert!(ro.alice.accepted_reactor(SRV, CH, "bot"));
    // Members are unaffected.
    assert!(s.alice.accepted_row_author(SRV, CH, "bob", None) && s.alice.accepted_reactor(SRV, CH, "bob"));
}

#[test]
fn clear_and_delete_notices_skip_bots_outside_their_channels() {
    let mut s = setup();
    s.alice.bots.known.entry(SRV.into()).or_default().insert("bot".into());
    let all = vec![addr("bob", "b1"), s.bot_dev.clone()];
    assert_eq!(s.alice.without_unscoped_bots(SRV, CH, all.clone()).len(), 2);
    assert_eq!(s.alice.without_unscoped_bots(SRV, OTHER, all), vec![addr("bob", "b1")]);
}

fn approval_json(a: &BotApproval, signer: &SignalStore) -> serde_json::Value {
    serde_json::json!({
        "v": a.v, "device_id": a.device_id, "bot_identity_key": B64.encode(&a.bot_identity_key), "channel_ids": a.channel_ids,
        "permissions": a.permissions, "seq": a.seq, "at": a.at, "signature": B64.encode(signer.sign_bot_approval(a).unwrap()),
    })
}

#[test]
fn approvals_verify_under_the_creator_and_are_never_replayed() {
    let mut s = setup();
    let wide = BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: SRV.into(),
        bot_user_id: "bot".into(),
        creator_user_id: "bob".into(),
        bot_identity_key: s.bot_key.clone(),
        channel_ids: cbot::canonical_channels(vec![CH.into(), OTHER.into()]),
        permissions: cbot::BOT_READ | cbot::BOT_SEND,
        seq: 4,
        at: 1000,
        device_id: "b1".into(),
    };
    // An older (wider) approval the host kept: never taken over the newer one.
    s.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&wide, &s.bob));
    assert_eq!(s.alice.bots.approvals["bot"].channels, vec![CH.to_string()]);
    // Signed by someone else's key: refused.
    let newer = BotApproval { seq: 9, ..wide.clone() };
    s.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&newer, &SignalStore::generate()));
    assert_eq!(s.alice.bots.approvals["bot"].seq, 5);
    // A newer one by Bob's device: taken.
    s.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&newer, &s.bob));
    assert_eq!(s.alice.bots.approvals["bot"].seq, 9);
    // A creator who is not on the roster cannot approve a bot.
    let mut off_roster = setup();
    off_roster.alice.rosters.get_mut(SRV).unwrap().members.remove("bob");
    off_roster.alice.bots.approvals.clear();
    off_roster.alice.bots.max_seq.clear();
    off_roster.alice.bots.bounds = Default::default();
    off_roster.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&newer, &s.bob));
    assert!(off_roster.alice.bots.approvals.is_empty());
}

#[test]
fn the_hosts_flag_alone_never_keeps_a_member_out() {
    let mut e = engine("alice", "a1");
    let owner = SignalStore::generate();
    pin(&mut e, &addr("owner", "o1"), &owner.identity_key());
    e.pin_owner(SRV, "owner", trust::OwnerSource::Created);
    e.rosters.entry(SRV.into()).or_default().members.extend(["alice".to_string(), "owner".to_string()]);
    // The host flags Carol, a real member, as a bot.
    e.note_flagged_bot(Some(SRV), "carol");
    assert!(e.is_known_bot(SRV, "carol") && !e.is_proven_bot(SRV, "carol"));
    // Unapproved, she is held WITH the notice (not silently dropped)…
    pin(&mut e, &addr("carol", "c1"), &SignalStore::generate().identity_key());
    let out = e.clear_devices(SRV, &format!("channel:{CH}"), vec![addr("carol", "c1")]);
    assert!(out.is_empty());
    assert!(e.take_system_events().iter().any(|ev| ev.kind == "member_held" && ev.user_id == "carol"));
    // …and the owner's member approval admits her, flag or not.
    let ts = now_ms() as i64;
    let sig = owner.sign_member_approval(SRV, "carol", "owner", ts).unwrap();
    let approvals = serde_json::json!([{ "user_id": "carol", "approver_user_id": "owner", "approver_device_id": "o1", "ts": ts, "signature": B64.encode(sig) }]);
    e.apply_approvals(SRV, &approvals);
    assert!(e.rosters[SRV].members.contains("carol"));
    // A PROVEN bot is never admitted by a member approval.
    let mut s = setup();
    let owner2 = SignalStore::generate();
    pin(&mut s.alice, &addr("owner", "o1"), &owner2.identity_key());
    s.alice.pin_owner(SRV, "owner", trust::OwnerSource::Created);
    let sig = owner2.sign_member_approval(SRV, "bot", "owner", ts).unwrap();
    let approvals = serde_json::json!([{ "user_id": "bot", "approver_user_id": "owner", "approver_device_id": "o1", "ts": ts, "signature": B64.encode(sig) }]);
    s.alice.apply_approvals(SRV, &approvals);
    assert!(!s.alice.rosters[SRV].members.contains("bot"));
}

#[test]
fn the_hint_set_follows_the_hosts_latest_listing_and_is_bounded() {
    let mut s = setup();
    let listed: BTreeSet<String> = (0..1000).map(|i| format!("b{i}")).collect();
    s.alice.rebuild_known(SRV, &listed);
    assert!(s.alice.bots.known[SRV].len() <= 256);
    assert!(s.alice.bots.known[SRV].contains("bot"), "verified bots stay known");
    s.alice.rebuild_known(SRV, &BTreeSet::new());
    assert_eq!(s.alice.bots.known[SRV].iter().collect::<Vec<_>>(), vec!["bot"], "no longer listed: dropped");
}

#[test]
fn the_fingerprint_is_of_the_approved_key_and_the_hosts_claim_is_marked_unverified() {
    let s = setup();
    let host_key = SignalStore::generate().identity_key();
    let (fp, verified) = s.alice.bot_fingerprint_of("bot", Some(host_key.clone()));
    assert!(verified);
    assert_eq!(fp, Some(cbot::bot_fingerprint(&s.bot_key)), "never the host's claim once approved");
    let (fp, verified) = s.alice.bot_fingerprint_of("unapproved", Some(host_key.clone()));
    assert!(!verified);
    assert_eq!(fp, Some(cbot::bot_fingerprint(&host_key)));
}

#[test]
fn bot_state_survives_a_restart() {
    let s = setup();
    let bytes = s.alice.export_state();
    let mut back = engine("alice", "a1");
    let _ = back.load_state(&bytes);
    assert_eq!(back.bots.approvals, s.alice.bots.approvals);
    assert_eq!(back.bots.max_seq.get("bot"), Some(&5));
    assert!(back.bots_enabled_here(SRV));
}

#[test]
fn an_approval_never_turns_an_accepted_member_into_a_bot() {
    let mut s = setup();
    // Carol is a real member on the roster, with her device pinned.
    let carol_key = SignalStore::generate().identity_key();
    pin(&mut s.alice, &addr("carol", "c1"), &carol_key);
    s.alice.rosters.get_mut(SRV).unwrap().members.insert("carol".into());
    // Bob (any member) signs an approval naming Carol as his "bot", even with her real key.
    let forged = BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: SRV.into(),
        bot_user_id: "carol".into(),
        creator_user_id: "bob".into(),
        bot_identity_key: carol_key.clone(),
        channel_ids: vec![CH.into()],
        permissions: cbot::BOT_READ,
        seq: 9,
        at: 1000,
        device_id: "b1".into(),
    };
    s.alice.verify_listed_approval(SRV, "carol", "bob", &approval_json(&forged, &s.bob));
    assert!(!s.alice.is_proven_bot(SRV, "carol"));
    assert!(s.alice.rosters[SRV].members.contains("carol") && s.alice.accepted_member(SRV, "carol"));
    // She keeps getting keys as a member, in every channel.
    let out = s.alice.clear_devices(SRV, &format!("channel:{OTHER}"), vec![addr("carol", "c1")]);
    assert_eq!(out, vec![addr("carol", "c1")]);
    // Nor can anyone make the owner or this account a bot.
    s.alice.verify_listed_approval(SRV, "alice", "bob", &approval_json(&BotApproval { bot_user_id: "alice".into(), ..forged.clone() }, &s.bob));
    assert!(!s.alice.is_proven_bot(SRV, "alice"));
    // An approval for a key that is not the account's pinned device key is refused too.
    let mut fresh = setup();
    fresh.alice.bots.approvals.clear();
    fresh.alice.bots.max_seq.clear();
    fresh.alice.bots.bounds = Default::default();
    let wrong_key = BotApproval { bot_user_id: "bot".into(), bot_identity_key: SignalStore::generate().identity_key(), ..forged.clone() };
    fresh.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&wrong_key, &fresh.bob));
    assert!(fresh.alice.bots.approvals.is_empty());
    // The real bot flow still works: the approved key is the bot device's.
    let right = BotApproval { bot_user_id: "bot".into(), bot_identity_key: fresh.bot_key.clone(), ..forged };
    fresh.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&right, &fresh.bob));
    assert!(fresh.alice.is_proven_bot(SRV, "bot"));
}

#[test]
fn a_removed_bots_last_approval_cannot_be_listed_again() {
    let mut s = setup();
    let same = BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: SRV.into(),
        bot_user_id: "bot".into(),
        creator_user_id: "bob".into(),
        bot_identity_key: s.bot_key.clone(),
        channel_ids: vec![CH.into()],
        permissions: cbot::BOT_READ | cbot::BOT_SEND,
        seq: 5,
        at: 1000,
        device_id: "b1".into(),
    };
    // The host stops listing the bot (removed): its approval goes, its seq is remembered.
    s.alice.bots.approvals.clear();
    s.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&same, &s.bob));
    assert!(s.alice.bots.approvals.is_empty(), "the same approval listed again is not taken back");
}

#[test]
fn an_owner_removal_survives_the_host_listing_the_bot_again() {
    let mut s = setup();
    let owner = SignalStore::generate();
    pin(&mut s.alice, &addr("owner", "o1"), &owner.identity_key());
    s.alice.pin_owner(SRV, "owner", trust::OwnerSource::Created);
    s.alice.rosters.get_mut(SRV).unwrap().members.insert("owner".into());
    let st = skwod_crypto::link::OwnerStatement {
        v: skwod_crypto::link::OWNER_STATEMENT_V1,
        kind: cbot::STATEMENT_BOT_REMOVED.into(),
        server_id: SRV.into(),
        object: "bot".into(),
        body: cbot::bot_removed_body(5),
        seq: 100,
        at: 1000,
        device_id: "o1".into(),
    };
    let row = |st: &skwod_crypto::link::OwnerStatement, signer: &SignalStore| {
        serde_json::json!({ "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
            "seq": st.seq, "at": st.at, "device_id": st.device_id, "signature": B64.encode(signer.sign_owner_statement(st).unwrap()) })
    };
    // Not the owner's: ignored.
    s.alice.apply_bots_statements(SRV, &[row(&st, &s.bob)]);
    assert!(s.alice.is_proven_bot(SRV, "bot"));
    // The owner's: the bot's approval goes and keys rotate.
    s.alice.apply_bots_statements(SRV, &[row(&st, &owner)]);
    assert!(!s.alice.is_proven_bot(SRV, "bot"));
    // Since the statement's own time, on the owner's word.
    assert_eq!(s.alice.bots.gone.floor(SRV, "bot"), (Some(1000), true));
    assert!(!s.alice.bot_gate(SRV, CH, &s.bot_dev, &readers(&["bob", "bot"])));
    // The host lists the bot again, even with a newer approval by its maker: refused.
    let newer = BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: SRV.into(),
        bot_user_id: "bot".into(),
        creator_user_id: "bob".into(),
        bot_identity_key: s.bot_key.clone(),
        channel_ids: vec![CH.into()],
        permissions: cbot::BOT_READ | cbot::BOT_SEND,
        seq: 50,
        at: 1000,
        device_id: "b1".into(),
    };
    s.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&newer, &s.bob));
    assert!(!s.alice.is_proven_bot(SRV, "bot"));
    // It survives a restart.
    let bytes = s.alice.export_state();
    let mut back = engine("alice", "a1");
    let _ = back.load_state(&bytes);
    assert!(back.bots.removed.contains_key(&(SRV.to_string(), "bot".to_string())));
    assert_eq!(back.bots.gone, s.alice.bots.gone);
}

#[test]
fn a_removal_in_one_skwod_does_not_touch_a_bot_with_that_id_in_another() {
    let mut s = setup();
    s.alice.note_bot_removed("other-srv", "bot", 99, 1000);
    assert!(s.alice.is_proven_bot(SRV, "bot"));
    assert!(s.alice.bot_gate(SRV, CH, &s.bot_dev, &readers(&["bob", "bot"])));
    // In its own skwod it is refused.
    s.alice.note_bot_removed(SRV, "bot", 5, 1000);
    assert!(!s.alice.bot_gate(SRV, CH, &s.bot_dev, &readers(&["bob", "bot"])));
}

/// The `0xAA` layout as builds before the removal section wrote it.
#[derive(serde::Serialize)]
struct OldBotsState {
    approvals: BTreeMap<String, VerifiedApproval>,
    max_seq: BTreeMap<String, u64>,
    statements: BTreeMap<String, (u64, bool)>,
    known: BTreeMap<String, BTreeSet<String>>,
    pending: BTreeMap<String, crate::engine::bots::PendingSetup>,
    me: Option<crate::engine::BotSelf>,
}

#[test]
fn the_old_bots_layout_still_reads_and_a_damaged_one_fails_closed() {
    let s = setup();
    let old = OldBotsState {
        approvals: s.alice.bots.approvals.clone(),
        max_seq: s.alice.bots.max_seq.clone(),
        statements: s.alice.bots.statements.clone(),
        known: BTreeMap::new(),
        pending: BTreeMap::new(),
        me: None,
    };
    let bytes = postcard::to_stdvec(&old).unwrap();
    let back = crate::engine::bots::BotsState::import(Some(&bytes), None, None, None);
    assert!(!back.locked());
    assert_eq!(back.approvals, s.alice.bots.approvals);
    assert_eq!(back.max_seq.get("bot"), Some(&5));
    assert!(back.removed.is_empty());
    // A section that does not decode: nothing is forgotten (written back as it was) and no bot
    // is trusted meanwhile.
    let mut e = setup();
    e.alice.bots = crate::engine::bots::BotsState::import(Some(&[0xff, 0xff, 0xff]), None, None, None);
    assert!(e.alice.bots.locked());
    assert!(e.alice.bots.export().contains(&(crate::engine::bots::SECTION_BOTS, vec![0xff, 0xff, 0xff])));
    assert!(!e.alice.bot_gate(SRV, CH, &e.bot_dev, &readers(&["bob", "bot"])));
}

/// A pinned owner for `SRV` on Alice's device: its store, to sign approvals with.
fn pinned_owner(alice: &mut Engine) -> SignalStore {
    let owner = SignalStore::generate();
    pin(alice, &addr("owner", "o1"), &owner.identity_key());
    alice.pin_owner(SRV, "owner", trust::OwnerSource::Created);
    owner
}

/// A mock host that lists no bots in `SRV`.
fn host_listing_no_bots() -> Mock {
    Mock::start(|_, path| {
        if path.starts_with("/api/servers/srv/bots") {
            (200, serde_json::json!({ "bots": [] }))
        } else {
            (404, serde_json::json!({}))
        }
    })
}

/// What every other member's device does when the host stops listing a bot it had verified:
/// its approval goes and every key it held rotates. Its place on the roster is left alone — the
/// host and one member (any member can sign a bot approval) must not be able to take anyone out
/// of "Waiting to join" — and it gets no `removed_at`: it was never a member. But the time is
/// kept: a member approval signed before then never lets that id in.
#[tokio::test]
async fn a_bot_the_host_stops_listing_loses_its_keys_and_no_old_approval_lets_it_in() {
    let mock = host_listing_no_bots();
    let mut s = setup();
    s.alice.api = ApiClient::new(mock.base.clone());
    let owner = pinned_owner(&mut s.alice);
    let scope = format!("channel:{CH}");
    {
        let roster = s.alice.rosters.get_mut(SRV).unwrap();
        roster.held.insert("bot".into());
        roster.cleared.entry(scope.clone()).or_default().insert(s.bot_dev.clone());
        roster.approved_by.insert("bot".into(), "bob".into());
    }
    s.alice.ensure_send_key(&scope).unwrap();
    s.alice.send_keys.get_mut(&scope).unwrap().holders.insert(s.bot_dev.clone());
    assert!(s.alice.is_proven_bot(SRV, "bot"));
    // An approval the owner signed before (refused while it was a proven bot).
    let old = approval(&owner, SRV, "bot", "owner", "o1", now_ms() as i64 - 60_000);

    s.alice.sync_bots(SRV, true).await.unwrap();
    assert!(!s.alice.is_proven_bot(SRV, "bot"));
    assert!(s.alice.stale_scopes.contains(&scope), "keys a removed bot held do not rotate");
    assert_eq!(s.alice.held_members(SRV), ["bot"]);
    assert!(!s.alice.rosters[SRV].removed_at.contains_key("bot"));
    // None of its devices is cleared for a key, and nobody is on record as having let it in.
    assert!(s.alice.rosters[SRV].cleared.values().all(|d| !d.contains(&s.bot_dev)), "a delisted bot stayed cleared for a key");
    assert!(!s.alice.rosters[SRV].approved_by.contains_key("bot"));
    let (Some(at), false) = s.alice.bots.gone.floor(SRV, "bot") else { panic!("no time kept for a delisted bot") };
    s.alice.apply_approvals(SRV, &serde_json::json!([old]));
    assert!(!s.alice.accepted_member(SRV, "bot"), "an approval from before the bot went let it in");
    // One signed after it went does (the host's word alone locks no one out for good), and
    // that admission is shown again before the id gets a key.
    let later = approval(&owner, SRV, "bot", "owner", "o1", at + 1);
    s.alice.apply_approvals(SRV, &serde_json::json!([later]));
    assert!(s.alice.accepted_member(SRV, "bot"));
    assert!(s.alice.accepted_member(SRV, "bob"));
    let _ = s.alice.take_system_events();
    assert_eq!(s.alice.clear_devices(SRV, &scope, vec![s.bot_dev.clone()]), [s.bot_dev.clone()]);
    assert!(s.alice.take_system_events().iter().any(|e| e.kind == "member_joined" && e.user_id == "bot"), "let in again without a visible member_joined");
}

/// THE ATTACK: Carol is a real person waiting to be let in. The host and Bob (a member) list her
/// as Bob's "bot", with an approval Bob signed over her real device key. That verifies — any
/// member may sign a bot approval — but it must not make her disappear from "Waiting to join",
/// nor strike her off when the host then stops listing her as a bot; and a member's approval
/// signed after that still lets her in.
#[tokio::test]
async fn a_member_signed_bot_claim_never_takes_a_real_person_out_of_waiting() {
    let mock = host_listing_no_bots();
    let mut s = setup();
    s.alice.api = ApiClient::new(mock.base.clone());
    let carol_key = SignalStore::generate().identity_key();
    pin(&mut s.alice, &addr("carol", "c1"), &carol_key);
    // Carol is listed by the host and held: waiting to be let in, with the notice.
    s.alice.note_flagged_bot(Some(SRV), "carol");
    assert!(s.alice.clear_devices(SRV, &format!("channel:{CH}"), vec![addr("carol", "c1")]).is_empty());
    assert_eq!(s.alice.held_members(SRV), ["carol"]);
    let claim = BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: SRV.into(),
        bot_user_id: "carol".into(),
        creator_user_id: "bob".into(),
        bot_identity_key: carol_key.clone(),
        channel_ids: vec![CH.into()],
        permissions: cbot::BOT_READ,
        seq: 1,
        at: 1000,
        device_id: "b1".into(),
    };
    s.alice.verify_listed_approval(SRV, "carol", "bob", &approval_json(&claim, &s.bob));
    assert!(s.alice.is_proven_bot(SRV, "carol"), "(the claim verifies: Bob signed it over her pinned key)");
    assert_eq!(s.alice.held_members(SRV), ["carol"], "a member's bot claim took a real person out of waiting");
    // The host stops listing her as a bot: still waiting, never struck off.
    s.alice.sync_bots(SRV, true).await.unwrap();
    assert_eq!(s.alice.held_members(SRV), ["carol"]);
    assert!(!s.alice.rosters[SRV].removed_at.contains_key("carol"));
    // And a member approval signed from then on still lets her in.
    let at = s.alice.bots.gone.floor(SRV, "carol").0.unwrap();
    s.alice.apply_approvals(SRV, &serde_json::json!([approval(&s.bob, SRV, "carol", "bob", "b1", at + 1)]));
    assert!(s.alice.accepted_member(SRV, "carol"));
}

/// The skwod owner's signed removal is proof enough: the bot is no longer waiting and cleared
/// for no key, and gets no `removed_at` (never a member). From then on only the owner lets that
/// id in, and only by an approval signed after the removal — never a lockout for good. A person
/// on the roster is never struck off on a bot's account.
#[test]
fn an_owner_removal_takes_the_bot_out_of_waiting_until_the_owner_lets_it_in_again() {
    let mut s = setup();
    let owner = pinned_owner(&mut s.alice);
    let scope = format!("channel:{CH}");
    s.alice.rosters.get_mut(SRV).unwrap().held.insert("bot".into());
    s.alice.rosters.get_mut(SRV).unwrap().cleared.entry(scope.clone()).or_default().insert(s.bot_dev.clone());
    let at = now_ms() as i64 - 60_000;
    s.alice.note_bot_removed(SRV, "bot", 5, at);
    assert!(s.alice.held_members(SRV).is_empty());
    assert!(s.alice.rosters[SRV].cleared.values().all(|d| !d.contains(&s.bot_dev)));
    assert!(!s.alice.rosters[SRV].removed_at.contains_key("bot"), "an id that was only held got a removed member's mark");
    // Not the owner's from before the removal, not a member's from after it.
    s.alice.apply_approvals(SRV, &serde_json::json!([approval(&owner, SRV, "bot", "owner", "o1", at - 1)]));
    assert!(!s.alice.accepted_member(SRV, "bot"), "an approval from before the removal let the bot back in");
    s.alice.apply_approvals(SRV, &serde_json::json!([approval(&s.bob, SRV, "bot", "bob", "b1", at + 1)]));
    assert!(!s.alice.accepted_member(SRV, "bot"), "a member let back in what the owner removed");
    // The owner's from after it does.
    s.alice.apply_approvals(SRV, &serde_json::json!([approval(&owner, SRV, "bot", "owner", "o1", at + 1)]));
    assert!(s.alice.accepted_member(SRV, "bot"));
    s.alice.note_bot_removed(SRV, "bob", 1, at);
    assert!(s.alice.accepted_member(SRV, "bob"), "a bot statement struck a member off");
    // Removed as a member later, Bob comes back by the owner's approval signed after both —
    // never locked out for good.
    s.alice.roster_remove(SRV, "bob");
    s.alice.apply_approvals(SRV, &serde_json::json!([approval(&owner, SRV, "bob", "owner", "o1", now_ms() as i64 + 1)]));
    assert!(s.alice.accepted_member(SRV, "bob"));
}

/// A gone section that does not decode: nothing is forgotten (written back as it was) and no
/// member approval from before this load is taken for anyone not yet a member.
#[test]
fn a_damaged_gone_section_fails_closed() {
    let mut s = setup();
    let owner = pinned_owner(&mut s.alice);
    let main = s.alice.bots.export().into_iter().find(|(t, _)| *t == crate::engine::bots::SECTION_BOTS).unwrap().1;
    let old = approval(&owner, SRV, "carol", "owner", "o1", now_ms() as i64 - 60_000);
    s.alice.bots = crate::engine::bots::BotsState::import(Some(&main), None, Some(&[0xff, 0xff, 0xff]), None);
    assert!(s.alice.bots.export().contains(&(crate::engine::bots::SECTION_BOTS_GONE, vec![0xff, 0xff, 0xff])));
    s.alice.apply_approvals(SRV, &serde_json::json!([old]));
    assert!(!s.alice.accepted_member(SRV, "carol"));
    assert!(s.alice.accepted_member(SRV, "bob"), "(members stay members)");
}

/// A removal stored before build 77 has no time: the first load on 77 sets its floor to then,
/// and stores it. An approval from before — the owner's included, replayed — is never taken; the
/// owner's from after is, a member's never.
#[test]
fn a_removal_from_before_build_77_gets_a_floor_when_first_loaded() {
    let mut s = setup();
    let owner = pinned_owner(&mut s.alice);
    s.alice.bots.approvals.remove("bot");
    let old = approval(&owner, SRV, "bot", "owner", "o1", now_ms() as i64 - 60_000);
    let removed = postcard::to_stdvec(&BTreeMap::from([((SRV.to_string(), "bot".to_string()), 5u64)])).unwrap();
    let main = s.alice.bots.export().into_iter().find(|(t, _)| *t == crate::engine::bots::SECTION_BOTS).unwrap().1;
    let before = now_ms() as i64;
    s.alice.bots = crate::engine::bots::BotsState::import(Some(&main), Some(&removed), None, None);
    let (Some(floor), true) = s.alice.bots.gone.floor(SRV, "bot") else { panic!("a pre-77 removal got no floor") };
    assert!(floor >= before);
    // Stored: the next load keeps that floor, it does not move it.
    let again = s.alice.bots.export();
    let section = |t: u8| again.iter().find(|(x, _)| *x == t).map(|(_, b)| b.as_slice());
    let back = crate::engine::bots::BotsState::import(section(crate::engine::bots::SECTION_BOTS), section(crate::engine::bots::SECTION_BOTS_REMOVED), section(crate::engine::bots::SECTION_BOTS_GONE), section(crate::engine::bots::SECTION_BOTS_BOUNDS));
    assert_eq!(back.gone.floor(SRV, "bot"), (Some(floor), true));
    s.alice.apply_approvals(SRV, &serde_json::json!([old]));
    assert!(!s.alice.accepted_member(SRV, "bot"), "a replayed approval from before the floor let it in");
    s.alice.apply_approvals(SRV, &serde_json::json!([approval(&s.bob, SRV, "bot", "bob", "b1", floor + 1)]));
    assert!(!s.alice.accepted_member(SRV, "bot"));
    s.alice.apply_approvals(SRV, &serde_json::json!([approval(&owner, SRV, "bot", "owner", "o1", floor + 1)]));
    assert!(s.alice.accepted_member(SRV, "bot"));
}

/// Owner removals are never evicted, and host-driven records are bounded per skwod: churn in
/// one skwod never pushes out another's, and a record dropped to stay in bounds still refuses
/// approvals from before it (the skwod's floor).
#[test]
fn gone_records_are_never_pushed_out_by_another_skwod_and_a_dropped_one_fails_closed() {
    let mut s = setup();
    let owner = pinned_owner(&mut s.alice);
    s.alice.bots.approvals.remove("bot");
    s.alice.note_bot_removed(SRV, "bot", 5, 1000);
    s.alice.bots.gone.note_host(SRV, "gone-a", 2000);
    for i in 0..3000 {
        s.alice.note_bot_removed("churn", &format!("b{i:05}"), 1, 5000);
        s.alice.bots.gone.note_host("churn", &format!("h{i:05}"), 5000 + i as i64);
    }
    assert_eq!(s.alice.bots.gone.floor(SRV, "bot"), (Some(1000), true));
    assert_eq!(s.alice.bots.gone.floor(SRV, "gone-a"), (Some(2000), false));
    assert!(s.alice.bots.removed.contains_key(&(SRV.to_string(), "bot".to_string())));
    assert_eq!(s.alice.bots.gone.owner["churn"].len(), 3000, "an owner removal was evicted");
    assert!(s.alice.bots.gone.host["churn"].len() <= 2048);
    // In the churned skwod the dropped records' times are its floor.
    let (Some(f), false) = s.alice.bots.gone.floor("churn", "h00000") else { panic!("a dropped record left no floor") };
    assert!(f >= 5000);
    assert!(s.alice.bots.gone.floor("churn", "someone-new").0.is_some_and(|x| x == f));
    // And in SRV the owner's removal still only yields to the owner's later approval.
    s.alice.apply_approvals(SRV, &serde_json::json!([approval(&owner, SRV, "bot", "owner", "o1", 999)]));
    assert!(!s.alice.accepted_member(SRV, "bot"));
}

/// No way round the gate: a bot known gone is never part of a first roster's baseline (it is
/// held, with the notice), and after the owner's removal only the owner lets it in locally too.
#[tokio::test]
async fn a_gone_bot_is_neither_baselined_nor_let_in_by_a_member() {
    let mock = Mock::start(|_, path| match path {
        "/api/e2ee/member-devices?server_id=srv" => (200, serde_json::json!({ "devices": [
            { "user_id": "bob", "device_id": "b1", "identity_key": B64.encode(SignalStore::generate().identity_key()), "delivery_key": B64.encode([7u8; 32]) },
            { "user_id": "gone", "device_id": "g1", "identity_key": B64.encode(SignalStore::generate().identity_key()), "delivery_key": B64.encode([7u8; 32]) },
        ] })),
        _ => (404, serde_json::json!({})),
    });
    let mut alice = mock.engine("alice", "a1");
    alice.bots.gone.note_host(SRV, "gone", 1000);
    alice.ensure_roster(SRV).await.unwrap();
    assert!(alice.rosters[SRV].members.contains("bob"));
    assert!(!alice.rosters[SRV].members.contains("gone"), "a gone bot was taken into a baseline");
    // Owner-removed: a member's "Let in" is refused; the owner's is not.
    let mut s = setup();
    s.alice.api = ApiClient::new(mock.base.clone());
    let _owner = pinned_owner(&mut s.alice);
    s.alice.bots.approvals.remove("bot");
    s.alice.note_bot_removed(SRV, "bot", 5, 1000);
    assert!(s.alice.approve_member(SRV, "bot").await.is_err());
    assert!(!s.alice.accepted_member(SRV, "bot"));
    s.alice.pin_owner(SRV, "alice", trust::OwnerSource::Created);
    s.alice.approve_member(SRV, "bot").await.unwrap();
    assert!(s.alice.accepted_member(SRV, "bot"));
}

/// Build 78: replay records are kept per (skwod, bot). Churn in one skwod never pushes out
/// another's (before, every skwod shared one cap and the alphabetically first id went), and a
/// record dropped to stay in bounds leaves its seq as that skwod's floor (fail closed).
#[test]
fn replay_records_are_bounded_per_skwod_and_churn_elsewhere_never_drops_them() {
    let mut s = setup();
    // In SRV: a live bot (seq 5) and one whose approval is gone but whose record must still
    // stop replays.
    s.alice.bots.note_seq(SRV, "a-gone", 7);
    for i in 0..3000u64 {
        s.alice.bots.note_seq("churn", &format!("b{i:05}"), 100 + i);
        s.alice.bots.note_known("churn", &format!("k{i:05}"));
    }
    assert_eq!(s.alice.bots.seq_of(SRV, "bot"), Some(5));
    assert_eq!(s.alice.bots.seq_of(SRV, "a-gone"), Some(7), "another skwod's churn dropped a replay record");
    assert!(!s.alice.bots.bounds.seq_floor.contains_key(SRV));
    assert!(!s.alice.bots.seq_is_new(SRV, "a-gone", 7));
    assert!(s.alice.bots.seq_is_new(SRV, "a-gone", 8));
    // The churned skwod holds at most the cap; the lowest seqs went and left the floor.
    let churned = s.alice.bots.bounds.seqs.keys().filter(|(sv, _)| sv == "churn").count();
    assert_eq!(churned, 2048);
    let floor = 100 + (3000 - 2048 - 1);
    assert_eq!(s.alice.bots.bounds.seq_floor.get("churn"), Some(&floor));
    assert!(!s.alice.bots.max_seq.contains_key("b00000"), "the mirror keeps a dropped record");
    assert_eq!(s.alice.bots.max_seq.get("a-gone"), Some(&7));
    assert!(!s.alice.bots.seq_is_new("churn", "b00000", floor), "a dropped record's replay was taken");
    assert!(!s.alice.bots.seq_is_new("churn", "brand-new", 1), "the floor holds for every bot without a record");
    assert!(s.alice.bots.seq_is_new("churn", "brand-new", floor + 1));
    assert!(s.alice.bots.known["churn"].len() <= 256);
    // The listed-approval path honors the floor.
    s.alice.bots.approvals.clear();
    s.alice.bots.bounds = Default::default();
    s.alice.bots.max_seq.clear();
    s.alice.bots.bounds.seq_floor.insert(SRV.into(), 50);
    let a = BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: SRV.into(),
        bot_user_id: "bot".into(),
        creator_user_id: "bob".into(),
        bot_identity_key: s.bot_key.clone(),
        channel_ids: vec![CH.into()],
        permissions: cbot::BOT_READ,
        seq: 50,
        at: 1000,
        device_id: "b1".into(),
    };
    s.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&a, &s.bob));
    assert!(s.alice.bots.approvals.is_empty(), "an approval at the skwod's floor was taken");
    s.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&BotApproval { seq: 51, ..a }, &s.bob));
    assert_eq!(s.alice.bots.approvals["bot"].seq, 51);
    assert_eq!(s.alice.bots.seq_of(SRV, "bot"), Some(51));
}

/// Security review (build 78): a host that names one skwod's bot under ANOTHER skwod (where a
/// member signs for it) never moves, lowers or drops the first skwod's record: records are keyed
/// by (skwod, bot), and churn in the other skwod only ever touches its own.
#[test]
fn a_bot_named_under_another_skwod_never_moves_or_drops_its_record() {
    let mut s = setup();
    s.alice.bots.note_seq(SRV, "victim", 40);
    // The other skwod: the same bot id, a lower seq, then enough churn to drop it there.
    s.alice.bots.note_seq("evil", "victim", 1);
    for i in 0..3000u64 {
        s.alice.bots.note_seq("evil", &format!("e{i:05}"), 1000 + i);
    }
    assert!(!s.alice.bots.bounds.seqs.contains_key(&("evil".to_string(), "victim".to_string())));
    assert_eq!(s.alice.bots.seq_of(SRV, "victim"), Some(40), "the first skwod's record moved or went");
    assert!(!s.alice.bots.seq_is_new(SRV, "victim", 40), "a replay in the first skwod was taken");
    assert_eq!(s.alice.bots.max_seq.get("victim"), Some(&40), "the mirror lost the first skwod's record");
    // Its record in SRV never drops below what was seen.
    s.alice.bots.note_seq(SRV, "victim", 3);
    assert_eq!(s.alice.bots.seq_of(SRV, "victim"), Some(40));
}

/// Records that anchor trust are never dropped to stay in bounds: a bot with a live verified
/// approval, one the pinned owner removed, one the host stopped listing that is still on record
/// as gone, and this device's own bot. Approvals over the cap go lowest seq first (fail
/// closed), and only then may their records go.
#[test]
fn anchored_and_owner_signed_replay_records_are_never_dropped() {
    let mut s = setup();
    s.alice.note_bot_removed("x", "removed-bot", 3, 1000);
    s.alice.bots.note_seq("x", "removed-bot", 3);
    s.alice.bots.gone.note_host("x", "host-gone", 1000);
    s.alice.bots.note_seq("x", "host-gone", 4);
    s.alice.bots.me = Some(crate::engine::BotSelf {
        server_id: "x".into(),
        bot_id: "me-bot".into(),
        creator_id: "bob".into(),
        creator_device: "b1".into(),
        creator_identity_key: vec![1],
    });
    s.alice.bots.note_seq("x", "me-bot", 1);
    for i in 0..2100u64 {
        let bot = format!("live{i:05}");
        s.alice.bots.approvals.insert(bot.clone(), VerifiedApproval { server_id: "x".into(), seq: 10 + i, ..s.alice.bots.approvals["bot"].clone() });
        s.alice.bots.note_seq("x", &bot, 10 + i);
    }
    let live = s.alice.bots.approvals.values().filter(|a| a.server_id == "x").count();
    assert_eq!(live, 2048, "approvals are bounded per skwod");
    assert!(!s.alice.bots.approvals.contains_key("live00000") && s.alice.bots.approvals.contains_key("live02099"));
    assert!(s.alice.bots.approvals.contains_key("bot"), "another skwod's approval went");
    assert_eq!(s.alice.bots.seq_of("x", "removed-bot"), Some(3), "an owner-removed bot's record went");
    assert_eq!(s.alice.bots.seq_of("x", "host-gone"), Some(4), "a host-gone bot's record went");
    assert_eq!(s.alice.bots.seq_of("x", "me-bot"), Some(1), "this device's own bot's record went");
    for i in 2100 - 2048..2100u64 {
        assert!(s.alice.bots.seq_of("x", &format!("live{i:05}")).is_some(), "a live bot's record went");
    }
    // Only records whose approval was dropped went, and they left the floor.
    assert!(s.alice.bots.bounds.seq_floor.get("x").is_some_and(|f| *f >= 10));
    assert_eq!(s.alice.bots.seq_of(SRV, "bot"), Some(5));
}

/// Security review (build 78): the floor never goes below a dropped seq. A record beyond this
/// device's clock is never dropped (dropping it would leave a floor below it), and a listed
/// approval with such a seq is refused in the first place.
#[test]
fn a_far_future_seq_is_never_dropped_below_its_floor_nor_taken() {
    let mut s = setup();
    let future = now_ms() + 60 * 60 * 1000;
    s.alice.bots.note_seq("p", "far", future);
    for i in 0..2100u64 {
        s.alice.bots.note_seq("p", &format!("b{i:05}"), 10 + i);
    }
    assert_eq!(s.alice.bots.seq_of("p", "far"), Some(future), "a far-future record was dropped");
    assert!(!s.alice.bots.seq_is_new("p", "far", future));
    let floor = s.alice.bots.bounds.seq_floor["p"];
    assert!(floor >= 10 && floor < future);
    // Every dropped seq is at or below the floor (it never went backward or got clamped).
    for i in 0..2100u64 {
        let b = format!("b{i:05}");
        if s.alice.bots.seq_of("p", &b).is_none() {
            assert!(10 + i <= floor, "{b} was dropped above the floor");
        }
    }
    // A listed approval with a seq beyond this device's clock is refused.
    let mut f = setup();
    f.alice.bots.approvals.clear();
    f.alice.bots.bounds = Default::default();
    let a = BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: SRV.into(),
        bot_user_id: "bot".into(),
        creator_user_id: "bob".into(),
        bot_identity_key: f.bot_key.clone(),
        channel_ids: vec![CH.into()],
        permissions: cbot::BOT_READ,
        seq: future,
        at: 1000,
        device_id: "b1".into(),
    };
    f.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&a, &f.bob));
    assert!(f.alice.bots.approvals.is_empty(), "a far-future seq was taken");
}

/// A state from before build 78 (no bounds section) loads with nothing lost: every record is
/// kept, put under the skwod the rest of the state names for it, and one nothing names stays
/// unattributed (counted in every skwod, never dropped). The frozen `0xAA` bytes are written
/// back unchanged, and the new section survives a restart. A damaged bounds section fails closed.
/// A value an older build raised after an upgrade and downgrade is kept too.
#[test]
fn a_state_from_before_build_78_migrates_without_losing_a_record() {
    let s = setup();
    let mut max_seq = s.alice.bots.max_seq.clone();
    for (b, q) in [("orphan", 11u64), ("pend", 12), ("hint", 13), ("rem", 14), ("host-gone", 15)] {
        max_seq.insert(b.into(), q);
    }
    let pending: BTreeMap<String, crate::engine::bots::PendingSetup> =
        [("pend".to_string(), crate::engine::bots::PendingSetup { server_id: "s2".into(), code: "C".into(), channels: vec![], permissions: cbot::BOT_READ })].into();
    let known: BTreeMap<String, BTreeSet<String>> = [("s3".to_string(), ["hint".to_string()].into())].into();
    let old = OldBotsState { approvals: s.alice.bots.approvals.clone(), max_seq: max_seq.clone(), statements: s.alice.bots.statements.clone(), known, pending, me: None };
    let main = postcard::to_stdvec(&old).unwrap();
    let removed: BTreeMap<(String, String), u64> = [(("s4".to_string(), "rem".to_string()), 14u64)].into();
    let removed = postcard::to_stdvec(&removed).unwrap();
    let mut gone = crate::engine::bots::GoneBots::default();
    gone.note_host("s5", "host-gone", 1000);
    let gone = postcard::to_stdvec(&gone).unwrap();
    let mut back = crate::engine::bots::BotsState::import(Some(&main), Some(&removed), Some(&gone), None);
    assert!(!back.locked());
    assert_eq!(back.max_seq, max_seq, "a record was lost in the migration");
    // Every legacy value is kept unattributed: no guess about its skwod (the host's hint under
    // s3 included), and it counts in every skwod.
    assert!(back.bounds.seqs.is_empty(), "a legacy record was attributed");
    for (bot, q) in [("bot", 5u64), ("orphan", 11), ("pend", 12), ("hint", 13), ("rem", 14), ("host-gone", 15)] {
        assert_eq!(back.bounds.orphans.get(bot), Some(&q), "{bot}");
        for server in [SRV, "s2", "s3", "elsewhere"] {
            assert!(!back.seq_is_new(server, bot, q), "{bot}'s record does not count in {server}");
        }
    }
    assert!(back.bounds.seq_floor.is_empty());
    // The frozen layout: the same bytes go back out.
    let out = back.export();
    assert!(out.contains(&(crate::engine::bots::SECTION_BOTS, main.clone())), "the 0xAA layout changed");
    // Churn anywhere never drops the unattributed record, nor another skwod's.
    for i in 0..3000u64 {
        back.note_seq(SRV, &format!("c{i:05}"), 1_000 + i);
    }
    for b in ["orphan", "pend", "hint", "rem", "host-gone", "bot"] {
        assert!(back.max_seq.contains_key(b), "{b} was dropped by another skwod's churn");
    }
    // The new section survives a restart, floors included.
    assert!(!back.bounds.seq_floor.is_empty());
    let out = back.export();
    let section = |t: u8| out.iter().find(|(tag, _)| *tag == t).map(|(_, b)| b.as_slice());
    let again = crate::engine::bots::BotsState::import(
        section(crate::engine::bots::SECTION_BOTS),
        section(crate::engine::bots::SECTION_BOTS_REMOVED),
        section(crate::engine::bots::SECTION_BOTS_GONE),
        section(crate::engine::bots::SECTION_BOTS_BOUNDS),
    );
    assert_eq!(again.bounds, back.bounds);
    assert_eq!(again.max_seq, back.max_seq);
    // An older build raised a mirror value after this state was written: kept, counted everywhere.
    let mut raised: crate::engine::bots::BotsState = postcard::from_bytes(section(crate::engine::bots::SECTION_BOTS).unwrap()).unwrap();
    raised.max_seq.insert("bot".into(), 99);
    let raised = postcard::to_stdvec(&raised).unwrap();
    let again = crate::engine::bots::BotsState::import(Some(&raised), None, None, section(crate::engine::bots::SECTION_BOTS_BOUNDS));
    assert_eq!(again.bounds.orphans.get("bot"), Some(&99));
    assert!(!again.seq_is_new("fresh", "bot", 99) && again.seq_is_new("fresh", "bot", 100));
    assert_eq!(again.bound_of(SRV, "bot"), 99.max(again.bounds.seq_floor[SRV]), "the floor still counts");
    // A bounds section that does not decode: kept as it was, and no bot is trusted meanwhile.
    let mut e = setup();
    e.alice.bots = crate::engine::bots::BotsState::import(Some(&main), None, None, Some(&[0xff, 0xff, 0xff]));
    assert!(e.alice.bots.locked());
    assert!(e.alice.bots.export().contains(&(crate::engine::bots::SECTION_BOTS_BOUNDS, vec![0xff, 0xff, 0xff])));
    assert!(!e.alice.bot_gate(SRV, CH, &e.bot_dev, &readers(&["bob", "bot"])));
}

/// Security review (build 78): a migration never guesses a record's skwod, so a host's hint
/// cannot choose it. Every legacy record counts in every skwod, and churn in the hinted skwod
/// never drops it.
#[test]
fn a_hosts_hint_never_places_a_migrated_replay_record() {
    let s = setup();
    let mut max_seq = s.alice.bots.max_seq.clone();
    max_seq.insert("hinted".into(), 31);
    let known: BTreeMap<String, BTreeSet<String>> = [("evil".to_string(), ["bot".to_string(), "hinted".to_string()].into())].into();
    let old = OldBotsState { approvals: s.alice.bots.approvals.clone(), max_seq, statements: BTreeMap::new(), known, pending: BTreeMap::new(), me: None };
    let main = postcard::to_stdvec(&old).unwrap();
    let mut back = crate::engine::bots::BotsState::import(Some(&main), None, None, None);
    assert!(!back.bounds.seqs.keys().any(|(sv, _)| sv == "evil"), "the host's hint placed a record");
    for i in 0..3000u64 {
        back.note_seq("evil", &format!("e{i:05}"), 100 + i);
    }
    for (server, bot, q) in [(SRV, "bot", 5u64), ("evil", "bot", 5), (SRV, "hinted", 31), ("evil", "hinted", 31)] {
        assert!(!back.seq_is_new(server, bot, q), "{bot} in {server}: a replay was taken after churn in the hinted skwod");
    }
    assert_eq!(back.max_seq.get("hinted"), Some(&31));
}

/// Security review (build 78): every replay check uses the max of every bound that applies. A
/// bot with an unattributed record below the skwod's floor and no record there is held to the
/// floor (before, the low record let anything above it through), in the listed-approval path,
/// and the bot's own path never takes an approval older than its record.
#[test]
fn every_replay_check_takes_the_highest_bound() {
    let mut s = setup();
    s.alice.bots.approvals.clear();
    s.alice.bots.bounds = Default::default();
    s.alice.bots.max_seq.clear();
    s.alice.bots.bounds.orphans.insert("bot".into(), 3);
    s.alice.bots.bounds.seq_floor.insert(SRV.into(), 50);
    assert_eq!(s.alice.bots.bound_of(SRV, "bot"), 50);
    assert!(!s.alice.bots.seq_is_new(SRV, "bot", 10), "an unattributed low record bypassed the floor");
    let a = BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: SRV.into(),
        bot_user_id: "bot".into(),
        creator_user_id: "bob".into(),
        bot_identity_key: s.bot_key.clone(),
        channel_ids: vec![CH.into()],
        permissions: cbot::BOT_READ,
        seq: 10,
        at: 1000,
        device_id: "b1".into(),
    };
    s.alice.verify_listed_approval(SRV, "bot", "bob", &approval_json(&a, &s.bob));
    assert!(s.alice.bots.approvals.is_empty(), "an approval below the floor was taken");
    // An unattributed record above the floor and a record there: the higher of them.
    s.alice.bots.bounds.orphans.insert("bot".into(), 70);
    assert_eq!(s.alice.bots.bound_of(SRV, "bot"), 70);
    s.alice.bots.note_seq(SRV, "bot", 60);
    assert_eq!(s.alice.bots.bound_of(SRV, "bot"), 70);
    s.alice.bots.note_seq(SRV, "bot", 80);
    assert_eq!(s.alice.bots.bound_of(SRV, "bot"), 80);
    assert!(!s.alice.bots.seq_is_new(SRV, "bot", 80) && s.alice.bots.seq_is_new(SRV, "bot", 81));
    // A record elsewhere never lowers or raises this skwod's bound.
    s.alice.bots.note_seq("other", "bot", 1_000);
    assert_eq!(s.alice.bots.bound_of(SRV, "bot"), 80);
    assert_eq!(s.alice.bots.bound_of("other", "bot"), 1_000);
}
