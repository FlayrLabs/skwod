//! Channel authorship integrity (`chanchain.rs`; uses the helpers in `tests.rs`).

use super::chanchain::{checkpoint_payload, AuthorView, ChainPersist, ChainState, ChainStore, ChainWrite, Entry, Integrity, Ledger, Op, Seen, CHECKPOINT_EVERY};
use std::sync::{Arc, Mutex};
use super::*;

/// Alice (author, with a PQ identity) and Bob (reader) in channel `c`; with `anchored`, Bob holds
/// Alice's PQ key for her device.
async fn pair(anchored: bool) -> (Engine, Engine) {
    let (mut alice, mut bob) = (engine("alice", "a1"), engine("bob", "b1"));
    let key = alice.pq_public().expect("a PQ identity");
    hand_key(&mut alice, &mut bob, "c").await;
    if anchored {
        let ik = alice.store.identity_key();
        bob.pq_note_linking("alice", &ik);
        let _ = bob.pq_anchor_key("alice", &ik, &key, pq::AnchorSource::Verified, 0);
        assert!(bob.pq_anchor(&ik).is_some());
    }
    (alice, bob)
}

/// Alice seals `text` under `id` (`record`: and the server took it, so it is in her ledger).
fn post(alice: &mut Engine, id: &str, text: &str, record: bool) -> Vec<u8> {
    let w = B64.decode(alice.channel_ciphertext("c", id, None, false, text).unwrap()).unwrap();
    if record {
        alice.cc_record("c", Op::Post, id);
    } else {
        // Not hers: what someone else made under her sender key (it is not in her ledger).
        alice.cc.p.own.get_mut("c").unwrap().pending.pop();
    }
    w
}

/// Alice's due checkpoint, sealed as the channel message it travels as.
fn checkpoint(alice: &mut Engine) -> Vec<u8> {
    let (text, next) = alice.cc_checkpoint_due("c", true).expect("a checkpoint is due");
    assert!(checkpoint_payload(&text).is_some());
    alice.cc.p.own.insert("c".into(), next);
    let id = skwod_crypto::new_distribution_id().to_string();
    B64.decode(alice.channel_ciphertext("c", &id, None, false, &text).unwrap()).unwrap()
}

/// Bob opens `w` from alice's device, served as the row its body names.
fn read(bob: &mut Engine, w: &[u8]) {
    let a = addr("alice", "a1");
    let pt = bob.open_channel_message("channel:c", &a, w).unwrap();
    if let Some((id, _, _)) = pt.meta {
        bob.cc_commit_read("c", &id, &a);
    }
}

fn kinds(e: &mut Engine) -> Vec<String> {
    e.take_security_notices().into_iter().map(|n| n.kind).collect()
}

#[tokio::test]
async fn a_checkpoint_confirms_what_was_read() {
    let (mut alice, mut bob) = pair(true).await;
    let ws: Vec<Vec<u8>> = (0..3).map(|i| post(&mut alice, &format!("m{i}"), &format!("hello {i}"), true)).collect();
    for w in &ws {
        read(&mut bob, w);
    }
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Unconfirmed);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    for i in 0..3 {
        assert_eq!(bob.channel_message_integrity("c", &format!("m{i}")), Integrity::Confirmed);
    }
    assert!(kinds(&mut bob).is_empty());
    // Read after the checkpoint: confirmed too.
    let (mut alice2, mut bob2) = pair(true).await;
    let w = post(&mut alice2, "x", "late", true);
    let cp = checkpoint(&mut alice2);
    read(&mut bob2, &cp);
    read(&mut bob2, &w);
    assert_eq!(bob2.channel_message_integrity("c", "x"), Integrity::Confirmed);
}

#[tokio::test]
async fn an_author_without_a_pq_key_reads_as_before() {
    let (mut alice, mut bob) = pair(false).await;
    let w = post(&mut alice, "m0", "hi", true);
    read(&mut bob, &w);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Classical);
    assert!(kinds(&mut bob).is_empty());
}

#[tokio::test]
async fn an_altered_or_inserted_message_is_a_mismatch() {
    let (mut alice, mut bob) = pair(true).await;
    // Altered: what Bob is served under m0 is not what Alice listed for m0 at that position.
    let real = post(&mut alice, "m0", "pay Bob", true);
    let _ = real;
    let forged = post(&mut alice, "m0", "pay Mallory", false);
    // Inserted: a message Alice never listed, at a position her checkpoint covers.
    let inserted = post(&mut alice, "m9", "I never wrote this", false);
    let fine = post(&mut alice, "m1", "ok", true);
    read(&mut bob, &forged);
    read(&mut bob, &inserted);
    read(&mut bob, &fine);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Mismatch);
    assert_eq!(bob.channel_message_integrity("c", "m9"), Integrity::Mismatch);
    assert_eq!(bob.channel_message_integrity("c", "m1"), Integrity::Confirmed);
    // Told once, about the author, in the channel.
    let n = bob.take_security_notices();
    assert_eq!(n.len(), 1);
    assert_eq!((n[0].kind.as_str(), n[0].user_id.as_str(), n[0].device_id.as_str()), ("channel_unconfirmed", "alice", "c"));
}

#[tokio::test]
async fn a_checkpoint_not_signed_by_the_author_is_ignored() {
    let (mut alice, mut bob) = pair(true).await;
    let w = post(&mut alice, "m0", "hi", true);
    read(&mut bob, &w);
    // Signed under another PQ key (a member forging Alice's checkpoint).
    let mut mallory = engine("mallory", "x1");
    let _ = mallory.pq_public();
    alice.pq.id.seed = mallory.pq.id.seed;
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Unconfirmed);
    assert!(kinds(&mut bob).is_empty());
}

#[tokio::test]
async fn a_withheld_checkpoint_breaks_the_chain() {
    let (mut alice, mut bob) = pair(true).await;
    post(&mut alice, "m0", "a", true);
    let cp1 = checkpoint(&mut alice);
    post(&mut alice, "m1", "b", true);
    let _cp2 = checkpoint(&mut alice); // the host never serves it
    post(&mut alice, "m2", "c", true);
    let cp3 = checkpoint(&mut alice);
    read(&mut bob, &cp1);
    assert!(kinds(&mut bob).is_empty());
    read(&mut bob, &cp3);
    assert_eq!(kinds(&mut bob), ["channel_unconfirmed"]);
}

#[tokio::test]
async fn after_a_reset_the_next_checkpoint_is_taken_afresh() {
    let (mut alice, mut bob) = pair(true).await;
    let w0 = post(&mut alice, "m0", "a", true);
    let cp1 = checkpoint(&mut alice);
    post(&mut alice, "m1", "b", true);
    let _cp2 = checkpoint(&mut alice); // the host never serves it
    let w2 = post(&mut alice, "m2", "c", true);
    // A forgery under her sender key, flagged by the checkpoint that covers its position.
    let f = post(&mut alice, "fx", "forged", false);
    let w2b = post(&mut alice, "m2b", "c2", true);
    let cp3 = checkpoint(&mut alice);
    read(&mut bob, &w0);
    read(&mut bob, &cp1);
    read(&mut bob, &w2);
    read(&mut bob, &f);
    read(&mut bob, &w2b);
    read(&mut bob, &cp3);
    assert_eq!(kinds(&mut bob), ["channel_unconfirmed"]);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Confirmed);
    assert_eq!(bob.channel_message_integrity("c", "fx"), Integrity::Mismatch);
    let flags_before = (bob.cc.p.flagged.get("c").cloned(), bob.cc.p.flagged_place.get("c").cloned());

    let w3 = post(&mut alice, "m3", "d", true);
    read(&mut bob, &w3);
    bob.reset_channel_integrity("c");
    // Every mark stays; the place in the chain and what it listed are gone, and the view is
    // unsure: nothing from her device here confirms until a full checkpoint is taken.
    assert_eq!((bob.cc.p.flagged.get("c").cloned(), bob.cc.p.flagged_place.get("c").cloned()), flags_before);
    assert_eq!(bob.channel_message_integrity("c", "fx"), Integrity::Mismatch, "a mark already shown stays");
    let v = &bob.cc.p.views["c|alice:a1"];
    assert!(v.unsure && v.listed.is_empty() && v.ranges.is_empty() && v.incarnation == 0 && v.seq == 0);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Unconfirmed);
    assert_eq!(bob.channel_message_integrity("c", "m3"), Integrity::Unconfirmed);
    // Survives a restart as it is.
    let st = bob.export_state();
    let mut again = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(again.load_state(&st), LoadOutcome::Restored);
    again.load_channel_chains();
    assert!(again.cc.p.views["c|alice:a1"].unsure);

    // The next checkpoint is taken afresh: no break against the place before the reset.
    let cp4 = checkpoint(&mut alice);
    read(&mut bob, &cp4);
    assert!(kinds(&mut bob).is_empty());
    assert!(!bob.cc.p.views["c|alice:a1"].unsure);
    assert_eq!(bob.channel_message_integrity("c", "m3"), Integrity::Confirmed);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Unconfirmed, "listed only by checkpoints before the reset");
    assert_eq!(bob.channel_message_integrity("c", "fx"), Integrity::Mismatch);
    // From there on the chain is followed as before: a gap is a break again, and told again.
    post(&mut alice, "m4", "e", true);
    let _cp5 = checkpoint(&mut alice);
    post(&mut alice, "m5", "f", true);
    let cp6 = checkpoint(&mut alice);
    read(&mut bob, &cp6);
    assert_eq!(kinds(&mut bob), ["channel_unconfirmed"]);
}

#[tokio::test]
async fn a_removed_or_reordered_post_is_a_mismatch() {
    let (mut alice, mut bob) = pair(true).await;
    let ws: Vec<Vec<u8>> = (0..4).map(|i| post(&mut alice, &format!("m{i}"), &format!("{i}"), true)).collect();
    let cp = checkpoint(&mut alice);
    for w in &ws {
        read(&mut bob, w);
    }
    read(&mut bob, &cp);
    // Rows bob already opened (not opened again): attributed by what he read under each id.
    let ids = |v: &[&str]| v.iter().map(|s| (s.to_string(), None)).collect::<Vec<_>>();
    // As written, a tombstone included: nothing to say.
    bob.cc_check_page("c", &ids(&["m0", "m1", "m2", "m3"]));
    assert!(kinds(&mut bob).is_empty());
    // A page that ends early (paging) is not a removal either.
    bob.cc_check_page("c", &ids(&["m0", "m1"]));
    assert!(kinds(&mut bob).is_empty());
    // m1 left out between m0 and m2: removed.
    bob.cc_check_page("c", &ids(&["m0", "m2", "m3"]));
    assert_eq!(bob.channel_message_integrity("c", "m1"), Integrity::Mismatch);
    assert_eq!(kinds(&mut bob), ["channel_unconfirmed"]);
    // m3 served before m2: reordered (told once per author and channel).
    bob.cc_check_page("c", &ids(&["m0", "m1", "m3", "m2"]));
    assert!([bob.channel_message_integrity("c", "m2"), bob.channel_message_integrity("c", "m3")].contains(&Integrity::Mismatch));
    assert!(kinds(&mut bob).is_empty());
}

#[tokio::test]
async fn a_checkpoint_is_due_after_enough_posts() {
    let (mut alice, _bob) = pair(true).await;
    for i in 0..CHECKPOINT_EVERY - 1 {
        post(&mut alice, &format!("m{i}"), "x", true);
    }
    assert!(alice.cc_checkpoint_due("c", false).is_none());
    post(&mut alice, "last", "x", true);
    assert!(alice.cc_checkpoint_due("c", false).is_some());
    // Off (an older build): nothing recorded, nothing sent.
    let (mut old, _) = pair(true).await;
    old.set_channel_checkpoints_off_for_test(true);
    post(&mut old, "m", "x", true);
    assert!(old.cc_checkpoint_due("c", true).is_none());
}

#[tokio::test]
async fn the_section_round_trips_and_fails_closed() {
    let (mut alice, mut bob) = pair(true).await;
    let w = post(&mut alice, "m0", "hi", true);
    read(&mut bob, &w);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    let mut again = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(again.load_state(&bob.export_state()), LoadOutcome::Restored);
    assert_eq!(again.channel_message_integrity("c", "m0"), Integrity::Confirmed);
    // A section that does not decode is kept as it is, reported, and confirms nothing.
    let bad = ChainState::import(Some(b"SKCC\x01\xff\xff\xff"));
    assert!(bad.raw.is_some());
    assert_eq!(bad.export(true), b"SKCC\x01\xff\xff\xff");
    again.cc = bad;
    assert!(again.pq_status().unreadable);
    assert_eq!(again.channel_message_integrity("c", "m0"), Integrity::Unconfirmed);
    again.pq_reset_unreadable();
    assert!(!again.cc_unreadable());
    // No section (an older state): empty, readable.
    assert!(ChainState::import(None).raw.is_none());
}

#[tokio::test]
async fn a_forged_body_at_a_listed_position_is_a_mismatch_even_after_an_edit() {
    let (mut alice, mut bob) = pair(true).await;
    let w = post(&mut alice, "m0", "first", true);
    read(&mut bob, &w);
    let e = B64.decode(alice.channel_ciphertext("c", "m0", None, true, "edited").unwrap()).unwrap();
    alice.cc_record("c", Op::Edit, "m0");
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Confirmed, "the first version, as written");
    read(&mut bob, &e);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Confirmed, "the edit, as written");
    // Another body at the position the first version was listed at.
    let at = bob.cc.p.seen["c"]["m0|alice:a1"].clone();
    let listed = bob.cc.p.views.values().next().unwrap().listed.keys().next().copied().unwrap();
    bob.cc.p.seen.get_mut("c").unwrap().insert("m0|alice:a1".into(), Seen { body_hash: [9; 32], dist: listed.0, iteration: listed.1, ..at });
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Mismatch);
}

#[tokio::test]
async fn a_retried_send_is_confirmed_at_the_position_the_server_kept() {
    let (mut alice, mut bob) = pair(true).await;
    // The first try reached the server but its answer was lost; the retry seals again.
    let first = B64.decode(alice.channel_ciphertext("c", "m0", None, false, "hello").unwrap()).unwrap();
    let _second = post(&mut alice, "m0", "hello", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &first);
    read(&mut bob, &cp);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Confirmed);
    assert!(kinds(&mut bob).is_empty());
}

#[test]
fn positions_below_what_a_reader_keeps_are_not_judged() {
    let mut v = AuthorView::default();
    let d = [1u8; 16];
    let entries: Vec<Entry> = (0..600u32).map(|i| Entry { op: Op::Post, message_id: format!("m{i}"), body_hash: [0; 32], dist: d, iteration: i }).collect();
    for (n, chunk) in entries.chunks(60).enumerate() {
        v.list(1 + (n * 60) as u64, chunk);
    }
    assert!(v.listed.len() <= super::chanchain::MAX_LISTED_PER_AUTHOR);
    // The oldest entries were dropped: their positions are no longer judged (not "inserted").
    assert!(!v.covers(&d, 0) && !v.covers(&d, 400));
    assert!(v.covers(&d, 599) && v.listed.contains_key(&(d, 599)));
}

#[tokio::test]
async fn a_ledger_that_starts_over_is_a_new_chain_not_a_break() {
    let (mut alice, mut bob) = pair(true).await;
    post(&mut alice, "m0", "a", true);
    let cp1 = checkpoint(&mut alice);
    read(&mut bob, &cp1);
    // Alice's ledger is lost (a repair, a restore): she starts again.
    alice.cc.p.own.clear();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let w = post(&mut alice, "m1", "b", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &w);
    read(&mut bob, &cp);
    assert!(kinds(&mut bob).is_empty());
    assert_eq!(bob.channel_message_integrity("c", "m1"), Integrity::Confirmed);
}

#[tokio::test]
async fn a_failed_checkpoint_backs_off_and_is_dropped_in_the_end() {
    let mock = Mock::start(|_, _| (403, serde_json::json!({ "error": "no" })));
    let mut alice = mock.engine("alice", "a1");
    let _ = alice.pq_public();
    let mut bob = engine("bob", "b1");
    hand_key(&mut alice, &mut bob, "c").await;
    post(&mut alice, "m0", "a", true);
    alice.cc_send_due("c", true).await;
    let l = &alice.cc.p.own["c"];
    assert_eq!(l.fails, 1);
    assert!(l.retry_at > now_ms() as i64);
    assert!(alice.cc_checkpoint_due("c", false).is_none(), "not again before the retry time");
    for _ in 0..8 {
        alice.cc_send_due("c", true).await;
    }
    assert!(!alice.cc.p.own.contains_key("c"), "dropped after too many failures");
}

#[tokio::test]
async fn only_records_this_device_holds_as_its_own_are_co_signed() {
    let mock = Mock::start(|_, _| (200, serde_json::json!({ "updated": true })));
    let mut me = mock.engine("me", "m1");
    let _ = me.pq_public();
    let enrolled = me.pq.id.created_at;
    let before = enrolled - 1000;
    let mut roster = trust::Roster::default();
    roster.members.insert("bob".into());
    roster.approved_by.insert("bob".into(), "me".into());
    me.rosters.insert("s".into(), roster);
    let listed = |user: &str, ts: i64| serde_json::json!([{ "user_id": user, "approver_user_id": "me", "approver_device_id": "m1", "ts": ts, "signature": "AA==" }]);
    // Someone this device never let in (the host made the record up): not co-signed.
    me.pq_cosign_own_approvals("s", &listed("mallory", before)).await;
    // Dated after this device's PQ key existed (it would have been co-signed then): not either.
    me.pq_cosign_own_approvals("s", &listed("bob", enrolled + 1000)).await;
    assert!(mock.take().iter().all(|(_, p)| p != "/api/pq/cosign-record"));
    // What this device itself did, before it had a PQ key: co-signed once.
    me.pq_cosign_own_approvals("s", &listed("bob", before)).await;
    me.pq_cosign_own_approvals("s", &listed("bob", before)).await;
    assert_eq!(mock.take().iter().filter(|(_, p)| p == "/api/pq/cosign-record").count(), 1);
}

/// Property (seeded, many cases): the chain is the same however a ledger is cut into
/// checkpoints, and any change to what it lists (an entry altered, dropped, added or two swapped)
/// changes the head a checkpoint signs.
#[test]
fn the_chain_head_binds_every_entry_and_their_order_however_it_is_cut() {
    use super::chanchain::fold;
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n.max(1)
    };
    for case in 0..200 {
        let n = 2 + rnd(40) as usize;
        let entries: Vec<Entry> = (0..n)
            .map(|i| Entry {
                op: [Op::Attempt, Op::Post, Op::Edit][rnd(3) as usize],
                message_id: format!("m{}", rnd(10)),
                body_hash: [rnd(256) as u8; 32],
                dist: [rnd(3) as u8; 16],
                iteration: i as u32,
            })
            .collect();
        let chain = b"chain".to_vec();
        let whole = fold("c", &chain, 1, [0; 32], &entries);
        // Cut anywhere, in pieces: the same head.
        let mut head = [0; 32];
        let mut at = 0;
        while at < n {
            let take = 1 + rnd((n - at) as u64) as usize;
            head = fold("c", &chain, 1 + at as u64, head, &entries[at..at + take]);
            at += take;
        }
        assert_eq!(head, whole, "case {case}");
        // Any change to the list: another head.
        let i = rnd(n as u64) as usize;
        let mut altered = entries.clone();
        altered[i].body_hash[0] ^= 1;
        let mut dropped = entries.clone();
        dropped.remove(i);
        let mut added = entries.clone();
        added.insert(i, Entry { message_id: "extra".into(), ..entries[i].clone() });
        let mut swapped = entries.clone();
        let j = (i + 1) % n;
        swapped.swap(i, j);
        for (what, list) in [("altered", altered), ("dropped", dropped), ("added", added), ("swapped", swapped)] {
            if list != entries {
                assert_ne!(fold("c", &chain, 1, [0; 32], &list), whole, "case {case}: {what}");
            }
        }
        // Another channel or chain: another head.
        assert_ne!(fold("c2", &chain, 1, [0; 32], &entries), whole);
        assert_ne!(fold("c", b"other", 1, [0; 32], &entries), whole);
    }
}

#[tokio::test]
async fn a_read_is_recorded_only_under_the_row_its_body_names_and_per_author() {
    let (mut alice, mut bob) = pair(true).await;
    let w = post(&mut alice, "m0", "hi", true);
    let a = addr("alice", "a1");
    // Served as another row: not recorded.
    bob.open_channel_message("channel:c", &a, &w).unwrap();
    bob.cc_commit_read("c", "other-row", &a);
    assert!(bob.cc.p.seen.get("c").is_none_or(|s| s.is_empty()));
    // Served as its own row: recorded. Another device's read under the same row id is kept
    // beside it, never in its place.
    let w = post(&mut alice, "m1", "hi again", true);
    read(&mut bob, &w);
    bob.cc.p.seen.get_mut("c").unwrap().insert("m1|mallory:x1".into(), Seen { author: "mallory:x1".into(), body_hash: [0; 32], dist: [0; 16], iteration: 0, at: 0 });
    assert!(bob.cc.p.seen["c"].contains_key("m1|alice:a1"));
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    assert_eq!(bob.channel_message_integrity("c", "m1"), Integrity::Confirmed);
}

#[tokio::test]
async fn a_flag_outlives_what_is_evicted_from_the_reads() {
    let (mut alice, mut bob) = pair(true).await;
    let fine = post(&mut alice, "m0", "ok", true);
    read(&mut bob, &fine);
    let forged = post(&mut alice, "bad", "not hers", false);
    read(&mut bob, &forged);
    let also = post(&mut alice, "m00", "ok", true);
    read(&mut bob, &also);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    assert_eq!(bob.channel_message_integrity("c", "bad"), Integrity::Mismatch);
    // Far more reads than are kept.
    for i in 0..300 {
        let w = post(&mut alice, &format!("n{i}"), "x", true);
        read(&mut bob, &w);
    }
    assert!(bob.cc.p.seen["c"].len() <= 256);
    assert!(!bob.cc.p.seen["c"].contains_key("m0|alice:a1"), "the oldest read went first");
    assert!(!bob.cc.p.seen["c"].contains_key("bad|alice:a1"), "reads go oldest first, flagged or not");
    assert!(bob.cc.p.seen["c"].contains_key("n299|alice:a1"), "the newest read is always recorded");
    assert_eq!(bob.channel_message_integrity("c", "bad"), Integrity::Mismatch);
}

#[tokio::test]
async fn an_older_incarnation_is_never_gone_back_to_and_a_new_one_starts_from_the_start() {
    let (mut alice, mut bob) = pair(true).await;
    let old_msg = post(&mut alice, "m0", "a", true);
    let old_cp = checkpoint(&mut alice);
    // A new incarnation (the ledger began again); bob sees it first.
    alice.cc.p.own.clear();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let w = post(&mut alice, "m1", "b", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &w);
    read(&mut bob, &cp);
    // The superseded incarnation's checkpoint is not taken: m0 stays unconfirmed.
    read(&mut bob, &old_msg);
    read(&mut bob, &old_cp);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Unconfirmed);
    assert!(kinds(&mut bob).is_empty());
    // A newer incarnation that does not start from the start: a break.
    let later = alice.cc.p.own["c"].incarnation + 10;
    alice.cc.p.own.insert("c".into(), super::chanchain::Ledger { incarnation: later, seq: 4, head: [1; 32], ..Default::default() });
    post(&mut alice, "m2", "c", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    assert_eq!(kinds(&mut bob), ["channel_unconfirmed"]);
}

#[tokio::test]
async fn a_listed_post_served_as_another_devices_row_is_altered_and_host_labels_count_for_nothing() {
    let (mut alice, mut bob) = pair(true).await;
    let ws: Vec<Vec<u8>> = (0..3).map(|i| post(&mut alice, &format!("m{i}"), &format!("{i}"), true)).collect();
    let cp = checkpoint(&mut alice);
    for w in &ws {
        read(&mut bob, w);
    }
    read(&mut bob, &cp);
    // Rows bob opened before, with no author at all (whatever the host's fields said): served.
    let none = |v: &[&str]| v.iter().map(|s| (s.to_string(), None)).collect::<Vec<(String, Option<DeviceAddress>)>>();
    bob.cc_check_page("c", &none(&["m0", "m1", "m2"]));
    assert!(kinds(&mut bob).is_empty());
    // Rows nobody is known to have written (another author's, tombstones, no author fields) are
    // positions too: m1 between them is still served, in order.
    bob.cc_check_page("c", &none(&["x", "m0", "y", "m1", "z", "m2"]));
    assert!(kinds(&mut bob).is_empty());
    // m1 is served only as a row decryption says mallory's device wrote: altered, flagged under
    // the device it was read from, not a removal.
    let mallory = addr("mallory", "x1");
    bob.cc.p.seen.get_mut("c").unwrap().insert("m1|mallory:x1".into(), Seen { author: "mallory:x1".into(), body_hash: [0; 32], dist: [0; 16], iteration: 0, at: u64::MAX });
    let rows = vec![("m0".to_string(), None), ("m1".to_string(), Some(mallory)), ("m2".to_string(), None)];
    bob.cc_check_page("c", &rows);
    assert!(bob.cc.p.flagged["c"].contains(&"m1|mallory:x1".to_string()));
    assert!(bob.cc.p.flagged_place.get("c").is_none_or(|f| f.is_empty()), "served (as someone else's): not removed");
    assert_eq!(bob.channel_message_integrity("c", "m1"), Integrity::Mismatch);
    assert_eq!(bob.channel_message_integrity("c", "m0"), Integrity::Confirmed);
    assert_eq!(kinds(&mut bob), ["channel_unconfirmed"]);
}

#[tokio::test]
async fn past_the_flag_bound_the_author_is_marked_whole_and_the_kinds_never_crowd_each_other_out() {
    use super::chanchain::MAX_FLAGGED_PER_CHANNEL;
    let (mut alice, mut bob) = pair(true).await;
    let first = post(&mut alice, "first", "a", true);
    read(&mut bob, &first);
    // Far more forgeries at positions her next checkpoint covers than flags are kept.
    for i in 0..MAX_FLAGGED_PER_CHANNEL + 8 {
        let w = post(&mut alice, &format!("f{i}"), "forged", false);
        read(&mut bob, &w);
    }
    let ws: Vec<Vec<u8>> = (0..3).map(|i| post(&mut alice, &format!("m{i}"), "b", true)).collect();
    for w in &ws {
        read(&mut bob, w);
    }
    let cp = checkpoint(&mut alice);
    read(&mut bob, &cp);
    assert_eq!(bob.cc.p.flagged["c"].len(), MAX_FLAGGED_PER_CHANNEL, "never more than the bound, none dropped for later ones");
    assert!(bob.cc.p.flagged["c"].contains(&"f0|alice:a1".to_string()), "the oldest flag stays");
    assert!(bob.cc.p.views["c|alice:a1"].tainted);
    // Every message read from her device here is now a mismatch, the confirmed ones too, and
    // the last forgeries (not flagged one by one).
    assert_eq!(bob.channel_message_integrity("c", "first"), Integrity::Mismatch);
    assert_eq!(bob.channel_message_integrity("c", &format!("f{}", MAX_FLAGGED_PER_CHANNEL + 7)), Integrity::Mismatch);
    // A full set of content flags leaves room for place flags: m1 removed is still flagged.
    bob.cc_check_page("c", &[("m0".to_string(), None), ("m2".to_string(), None)]);
    assert!(bob.cc.p.flagged_place["c"].contains(&"m1|alice:a1".to_string()));
    assert_eq!(kinds(&mut bob), ["channel_unconfirmed"]);
    // Survives a restart.
    let st = bob.export_state();
    let mut again = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(again.load_state(&st), LoadOutcome::Restored);
    again.load_channel_chains();
    assert!(again.cc.p.views["c|alice:a1"].tainted);
    // A reset of the channel's chain checks keeps every mark already raised.
    bob.reset_channel_integrity("c");
    assert!(bob.cc.p.views["c|alice:a1"].tainted);
    assert_eq!(bob.cc.p.flagged["c"].len(), MAX_FLAGGED_PER_CHANNEL);
    assert!(bob.cc.p.flagged_place["c"].contains(&"m1|alice:a1".to_string()));
    assert_eq!(bob.channel_message_integrity("c", "f0"), Integrity::Mismatch);
    assert_eq!(bob.channel_message_integrity("c", "first"), Integrity::Mismatch);
}

// ---- the row store, the notification extension, and what a save costs ----

/// The application's row store, in memory.
#[derive(Clone, Default)]
struct MemStore(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);

impl ChainStore for MemStore {
    fn load(&self) -> Result<Vec<(String, Vec<u8>)>, String> {
        Ok(self.0.lock().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    }
}

impl MemStore {
    fn apply(&self, writes: &[ChainWrite]) {
        let mut m = self.0.lock().unwrap();
        for (k, v) in writes {
            match (k.as_str(), v) {
                ("*", _) => m.clear(),
                (_, Some(v)) => {
                    m.insert(k.clone(), v.clone());
                }
                (_, None) => {
                    m.remove(k);
                }
            }
        }
    }
}

fn written(writes: &[ChainWrite]) -> usize {
    writes.iter().map(|(k, v)| k.len() + v.as_ref().map_or(0, Vec::len)).sum()
}

/// Save as the application does: the state and the changed rows together. Returns the state and
/// the chain bytes that save wrote (section + rows).
fn save(e: &mut Engine, store: &MemStore) -> (Vec<u8>, usize) {
    let state = e.export_state();
    let writes = e.chain_writes();
    store.apply(&writes);
    e.chain_written();
    let n = e.cc_export().len() + written(&writes);
    (state, n)
}

/// The same install opened again on `state` (`passive`: as the notification extension).
fn reopen(state: &[u8], store: &MemStore, passive: bool) -> Engine {
    let mut e = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(e.load_state(state), LoadOutcome::Restored);
    e.set_chain_store(Box::new(store.clone()));
    if passive {
        e.set_passive();
    }
    e
}

/// Bob with a row store, after a first save.
async fn pair_with_store() -> (Engine, Engine, MemStore) {
    let (alice, mut bob) = pair(true).await;
    let store = MemStore::default();
    bob.set_chain_store(Box::new(store.clone()));
    save(&mut bob, &store);
    (alice, bob, store)
}

#[tokio::test]
async fn rows_are_written_when_they_change_and_read_back_once() {
    let (mut alice, mut bob, store) = pair_with_store().await;
    let ws: Vec<Vec<u8>> = (0..3).map(|i| post(&mut alice, &format!("m{i}"), &format!("{i}"), true)).collect();
    let cp = checkpoint(&mut alice);
    for w in &ws {
        read(&mut bob, w);
    }
    read(&mut bob, &cp);
    let (state, _) = save(&mut bob, &store);
    assert_eq!(store.0.lock().unwrap().len(), 4, "three reads and one view");
    assert!(store.0.lock().unwrap().keys().all(|k| super::chanchain::key_parts(k).is_some()));
    // Nothing changed: nothing written but the small section.
    let writes = bob.chain_writes();
    assert!(writes.is_empty());
    assert!(bob.cc_export().len() < 64, "{}", bob.cc_export().len());
    // One more read: that read's row only.
    let w = post(&mut alice, "m3", "3", true);
    read(&mut bob, &w);
    let writes = bob.chain_writes();
    assert_eq!(writes.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), [super::chanchain::row_key('s', &["c", "m3", "alice:a1"])]);
    // Opened again: read from the store when first needed.
    let mut again = reopen(&state, &store, false);
    assert!(!again.cc.loaded);
    assert_eq!(again.channel_message_integrity("c", "m1"), Integrity::Confirmed);
    assert!(!again.pq_status().unreadable);
}

#[tokio::test]
async fn missing_or_unreadable_rows_judge_nothing_and_are_kept_until_the_repair() {
    let (mut alice, mut bob, store) = pair_with_store().await;
    let w = post(&mut alice, "m0", "0", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &w);
    read(&mut bob, &cp);
    let (state, _) = save(&mut bob, &store);
    // A row gone: not "nothing known about her", but unknown.
    let vkey = super::chanchain::row_key('v', &["c", "alice:a1"]);
    let view = store.0.lock().unwrap().remove(&vkey).unwrap();
    let mut again = reopen(&state, &store, false);
    assert_eq!(again.channel_message_integrity("c", "m0"), Integrity::Unconfirmed);
    assert!(again.pq_status().unreadable);
    assert!(again.chain_writes().is_empty(), "nothing is written over them");
    // A row that does not decode: the same, and it is kept as it was.
    store.0.lock().unwrap().insert(vkey.clone(), b"SKCR\x09junk".to_vec());
    let mut again = reopen(&state, &store, false);
    again.load_channel_chains();
    assert!(again.pq_status().unreadable);
    let (state2, _) = save(&mut again, &store);
    assert_eq!(store.0.lock().unwrap()[&vkey], b"SKCR\x09junk".to_vec());
    // Until the user's repair: everything starts over.
    let mut again = reopen(&state2, &store, false);
    again.load_channel_chains();
    again.pq_reset_unreadable();
    save(&mut again, &store);
    assert!(store.0.lock().unwrap().is_empty());
    assert!(!again.pq_status().unreadable);
    drop(view);
}

#[tokio::test]
async fn an_older_build_that_dropped_the_section_leaves_the_rows_as_they_are() {
    let (mut alice, mut bob, store) = pair_with_store().await;
    let w = post(&mut alice, "m0", "0", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &w);
    read(&mut bob, &cp);
    save(&mut bob, &store);
    bob.cc = super::chanchain::ChainState::default();
    let state = bob.export_state();
    let mut again = reopen(&state, &store, false);
    again.cc.had_header = false;
    again.cc.h = Default::default();
    assert_eq!(again.channel_message_integrity("c", "m0"), Integrity::Confirmed);
}

#[tokio::test]
async fn the_notification_extension_loads_no_rows_and_the_app_takes_in_what_it_saw() {
    let (mut alice, mut bob, store) = pair_with_store().await;
    let first = post(&mut alice, "m0", "0", true);
    let cp1 = checkpoint(&mut alice);
    read(&mut bob, &first);
    read(&mut bob, &cp1);
    let (state, _) = save(&mut bob, &store);
    let rows_before = store.0.lock().unwrap().clone();
    // The extension opens two posts and the checkpoint that covers them (once only: a channel
    // body cannot be opened twice).
    let mut nse = reopen(&state, &store, true);
    let ws: Vec<Vec<u8>> = (1..3).map(|i| post(&mut alice, &format!("m{i}"), &format!("{i}"), true)).collect();
    let cp2 = checkpoint(&mut alice);
    for w in &ws {
        read(&mut nse, w);
    }
    read(&mut nse, &cp2);
    assert!(!nse.cc.loaded, "the extension never loads the rows");
    assert_eq!(nse.cc.h.checkpoints["c|alice:a1"].len(), 1);
    assert_eq!(nse.cc.h.reads["c"].len(), 2);
    nse.cc_maintain().await;
    let (state, n) = save(&mut nse, &store);
    assert_eq!(*store.0.lock().unwrap(), rows_before, "…and writes none");
    assert!(n < 16 * 1024, "{n}");
    // The app takes it in: the reads are judged, and the checkpoint the extension opened counts.
    let mut app = reopen(&state, &store, false);
    assert_eq!(app.channel_message_integrity("c", "m1"), Integrity::Confirmed);
    assert_eq!(app.channel_message_integrity("c", "m2"), Integrity::Confirmed);
    assert!(app.cc.h.checkpoints.is_empty() && app.cc.h.reads.is_empty());
    // Her next checkpoint continues the one only the extension saw: no break.
    let w = post(&mut alice, "m3", "3", true);
    let cp3 = checkpoint(&mut alice);
    read(&mut app, &w);
    read(&mut app, &cp3);
    assert!(kinds(&mut app).is_empty());
    assert_eq!(app.channel_message_integrity("c", "m3"), Integrity::Confirmed);
}

/// The extension opens `k` of alice's checkpoints, each after `per` posts of hers; returns the
/// state it saved.
async fn extension_reads(alice: &mut Engine, state: &[u8], store: &MemStore, k: usize, per: usize, tag: &str) -> Vec<u8> {
    let mut nse = reopen(state, store, true);
    for j in 0..k {
        for i in 0..per {
            let w = post(alice, &format!("{tag}{j}-{i}"), "x", true);
            read(&mut nse, &w);
        }
        let cp = checkpoint(alice);
        read(&mut nse, &cp);
    }
    save(&mut nse, store).0
}

async fn bob_after_one_checkpoint() -> (Engine, Engine, MemStore, Vec<u8>) {
    let (mut alice, mut bob, store) = pair_with_store().await;
    let first = post(&mut alice, "m0", "0", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &first);
    read(&mut bob, &cp);
    let (state, _) = save(&mut bob, &store);
    (alice, bob, store, state)
}

fn summary(incarnation: u64, seq_from: u64, seq_to: u64, prev: u8, head: u8) -> super::chanchain::Summary {
    super::chanchain::Summary { incarnation, seq_from, seq_to, prev: [prev; 32], head: [head; 32] }
}

#[tokio::test]
async fn the_extension_keeps_only_verified_checkpoints_each_device_in_its_own_share() {
    use super::chanchain::{ReadFact, MAX_AUTHOR_BYTES, MAX_JOURNAL_AUTHORS, MAX_JOURNAL_CHECKPOINTS, MAX_JOURNAL_READS};
    let (mut alice, _bob, store, state) = bob_after_one_checkpoint().await;
    let mut nse = reopen(&state, &store, true);
    // Something that only looks like her checkpoint takes no room and leaves no summary.
    let fake = B64.decode(alice.channel_ciphertext("c", "fake", None, false, &format!("{}AAAA", super::chanchain::CHECKPOINT_PREFIX)).unwrap()).unwrap();
    nse.open_channel_message("channel:c", &addr("alice", "a1"), &fake).unwrap();
    assert!(nse.cc.h.checkpoints.is_empty());
    // Reads have their own budget, per channel; another channel is not crowded out.
    let fact = |i: usize| ReadFact { row_id: format!("r{i}"), author: "alice:a1".into(), body_hash: [0; 32], dist: [0; 16], iteration: i as u32 };
    for i in 0..MAX_JOURNAL_READS + 5 {
        nse.cc_journal_read("busy", fact(i));
    }
    nse.cc_journal_read("quiet", fact(0));
    assert_eq!(nse.cc.h.reads["busy"].len(), MAX_JOURNAL_READS);
    assert_eq!(nse.cc.h.reads["quiet"].len(), 1);
    // One device fills its share: past it, summaries (merged while they continue each other).
    let text = "x".repeat(MAX_AUTHOR_BYTES / MAX_JOURNAL_CHECKPOINTS);
    for i in 0..MAX_JOURNAL_CHECKPOINTS as u8 + 3 {
        nse.cc_journal_checkpoint("busy", "mallory:m1", &text, summary(1, i as u64 + 1, i as u64 + 1, i, i + 1));
    }
    let m = &nse.cc.h.checkpoints["busy|mallory:m1"];
    assert_eq!(m.iter().filter(|k| k.payload.is_some()).count(), MAX_JOURNAL_CHECKPOINTS);
    assert_eq!(m.iter().filter(|k| k.payload.is_none()).count(), 1, "contiguous summaries merge");
    assert_eq!(m.last().unwrap().summary, summary(1, 5, 7, 4, 7));
    // A summary that does not continue the last one stays apart.
    nse.cc_journal_checkpoint("busy", "mallory:m1", &text, summary(1, 20, 20, 9, 9));
    assert_eq!(nse.cc.h.checkpoints["busy|mallory:m1"].len(), MAX_JOURNAL_CHECKPOINTS + 2);
    // Another device's checkpoint is kept in full whatever mallory's device sends.
    nse.cc_journal_checkpoint("busy", "alice:a1", &text, summary(1, 2, 2, 0, 1));
    assert!(nse.cc.h.checkpoints["busy|alice:a1"][0].payload.is_some());
    // (Devices with texts are bounded; past that, a device's checkpoints are kept as summaries.)
    for a in 0..MAX_JOURNAL_AUTHORS {
        nse.cc_journal_checkpoint("busy", &format!("u{a}:d"), "t", summary(1, 1, 1, 0, 1));
    }
    let with_text = nse.cc.h.checkpoints.values().filter(|v| v.iter().any(|k| k.payload.is_some())).count();
    assert_eq!(with_text, MAX_JOURNAL_AUTHORS);
}

#[tokio::test]
async fn a_checkpoint_kept_only_as_a_summary_is_followed_exactly_and_told() {
    let (mut alice, _bob, store, state) = bob_after_one_checkpoint().await;
    // More of her checkpoints than her share holds in full: the rest as summaries.
    let state = extension_reads(&mut alice, &state, &store, 5, 3, "n").await;
    let mut app = reopen(&state, &store, false);
    // Told, visibly, about her device in this channel; until her next full checkpoint, nothing
    // of hers confirms.
    assert_eq!(app.channel_message_integrity("c", "m0"), Integrity::Unconfirmed);
    let told = app.take_security_notices();
    assert_eq!(told.iter().map(|n| (n.kind.as_str(), n.user_id.as_str(), n.device_id.as_str())).collect::<Vec<_>>(), [("channel_unsure", "alice", "c")]);
    let view = &app.cc.p.views["c|alice:a1"];
    assert!(view.unsure);
    assert_eq!(view.seq, 16, "the chain followed through the summaries to her last checkpoint");
    // Her next one continues it exactly: no break; the mark goes.
    let w = post(&mut alice, "later", "y", true);
    let next = checkpoint(&mut alice);
    read(&mut app, &w);
    read(&mut app, &next);
    assert!(kinds(&mut app).is_empty());
    assert_eq!(app.channel_message_integrity("c", "later"), Integrity::Confirmed);
    assert_eq!(app.channel_message_integrity("c", "m0"), Integrity::Confirmed);
    assert!(!app.cc.p.views["c|alice:a1"].unsure);
    // Withheld after that: a break.
    post(&mut alice, "w", "z", true);
    let _withheld = checkpoint(&mut alice);
    let w = post(&mut alice, "after", "y", true);
    let cp = checkpoint(&mut alice);
    read(&mut app, &w);
    read(&mut app, &cp);
    assert_eq!(kinds(&mut app), ["channel_unconfirmed"]);
}

#[tokio::test]
async fn a_gap_beyond_what_the_extension_summarized_is_a_break() {
    let (mut alice, _bob, store, state) = bob_after_one_checkpoint().await;
    let state = extension_reads(&mut alice, &state, &store, 5, 3, "n").await;
    let mut app = reopen(&state, &store, false);
    app.load_channel_chains();
    kinds(&mut app);
    // The host withholds one more: the next does not continue the last summary.
    post(&mut alice, "w", "z", true);
    let _withheld = checkpoint(&mut alice);
    let w = post(&mut alice, "later", "y", true);
    let next = checkpoint(&mut alice);
    read(&mut app, &w);
    read(&mut app, &next);
    assert_eq!(kinds(&mut app), ["channel_unconfirmed"]);
}

#[tokio::test]
async fn a_summary_never_carries_across_incarnations() {
    let (mut alice, mut bob) = pair(true).await;
    let w = post(&mut alice, "m0", "a", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &w);
    read(&mut bob, &cp);
    let inc = bob.cc.p.views["c|alice:a1"].incarnation;
    // A summary from an older incarnation: ignored, no mark, nothing told.
    assert!(!bob.cc_take_summary("c", &addr("alice", "a1"), &summary(inc - 1, 2, 9, 1, 2)));
    assert!(!bob.cc.p.views["c|alice:a1"].unsure);
    // One of this incarnation that does not continue it: a break, not an excuse.
    assert!(bob.cc_take_summary("c", &addr("alice", "a1"), &summary(inc, 3, 9, 1, 2)));
    assert_eq!(kinds(&mut bob), ["channel_unconfirmed"]);
}

#[test]
fn row_keys_are_unambiguous_and_ids_with_the_separator_are_refused() {
    use super::chanchain::{key_parts, plain, row_key};
    for parts in [vec!["c", "a:b"], vec!["c:1", "2"], vec!["", "x"], vec!["9:zz", "ü:ß"]] {
        let k = row_key('v', &parts);
        assert_eq!(key_parts(&k), Some(('v', parts.clone())), "{k}");
    }
    assert_ne!(row_key('s', &["a", "b:c"]), row_key('s', &["a:b", "c"]));
    for bad in ["v3:ab", "vx:a", "v1", "v99999999:a"] {
        assert!(key_parts(bad).is_none() || key_parts(bad).unwrap().1.len() != 1, "{bad}");
    }
    assert!(!plain("a|b") && !plain("") && plain("abc"));
    let mut p = ChainPersist::default();
    assert!(!p.take_row(&row_key('v', &["c|x", "alice:a1"]), &[]), "a part with the separator is no row");
    assert!(!p.take_row("v|c|alice:a1", &[]), "the old form is no row");
}

#[tokio::test]
async fn an_id_with_the_separator_is_never_recorded() {
    let (mut alice, mut bob) = pair(true).await;
    let w = post(&mut alice, "m|1", "x", true);
    read(&mut bob, &w);
    assert!(bob.cc.p.seen.get("c").is_none_or(|s| s.is_empty()));
    assert!(alice.cc.p.own.get("c").is_none_or(|l| l.pending.is_empty()), "nor listed by its author");
}

#[tokio::test]
async fn past_the_flag_bound_the_device_read_from_is_marked_and_unknown_rows_there_mismatch() {
    use super::chanchain::MAX_FLAGGED_PER_CHANNEL;
    let (mut alice, mut bob) = pair(true).await;
    let ws: Vec<Vec<u8>> = (0..MAX_FLAGGED_PER_CHANNEL + 4).map(|i| post(&mut alice, &format!("m{i}"), "x", true)).collect();
    let cp = checkpoint(&mut alice);
    for w in &ws {
        read(&mut bob, w);
    }
    read(&mut bob, &cp);
    // Each of her posts served only as a row mallory's device wrote (by decryption).
    let mallory = addr("mallory", "x1");
    let rows: Vec<(String, Option<DeviceAddress>)> = (0..MAX_FLAGGED_PER_CHANNEL + 4).map(|i| (format!("m{i}"), Some(mallory.clone()))).collect();
    bob.cc_check_page("c", &rows);
    assert_eq!(bob.cc.p.flagged["c"].len(), MAX_FLAGGED_PER_CHANNEL);
    // The view the check consults for those reads is mallory's: made, and marked.
    assert!(bob.cc.p.views["c|mallory:x1"].tainted);
    let last = format!("m{}", MAX_FLAGGED_PER_CHANNEL + 3);
    bob.cc.p.seen.get_mut("c").unwrap().insert(format!("{last}|mallory:x1"), Seen { author: "mallory:x1".into(), body_hash: [0; 32], dist: [0; 16], iteration: 0, at: u64::MAX });
    assert_eq!(bob.channel_message_integrity("c", &last), Integrity::Mismatch);
    // A row whose read is no longer kept, in a channel with a marked device: mismatch.
    assert_eq!(bob.channel_message_integrity("c", "evicted-long-ago"), Integrity::Mismatch);
    assert_eq!(bob.channel_message_integrity("other", "evicted-long-ago"), Integrity::Unconfirmed);
}

/// What a save writes (the section, and the rows that changed), typical and at the bounds; and,
/// for comparison, what one would carry with every row in it. `--nocapture` prints the numbers.
#[test]
fn what_a_save_writes() {
    let id = |i: usize| format!("{:08x}-0000-4000-8000-{:012x}", i, i);
    let e = |i: usize| Entry { op: Op::Post, message_id: id(i), body_hash: [7; 32], dist: [3; 16], iteration: i as u32 };
    let fill = |channels: usize, authors: usize| {
        let mut p = ChainPersist::default();
        for c in 0..channels {
            let ch = id(c);
            p.own.insert(ch.clone(), Ledger { pending: (0..super::chanchain::MAX_PENDING).map(e).collect(), ..Default::default() });
            p.seen.insert(ch.clone(), (0..256).map(|i| (format!("{}|{}:{}", id(i), id(i % authors), id(i % authors)), Seen { author: format!("{}:{}", id(i % authors), id(i % authors)), body_hash: [1; 32], dist: [2; 16], iteration: i as u32, at: i as u64 })).collect());
            p.flagged.insert(ch.clone(), (0..super::chanchain::MAX_FLAGGED_PER_CHANNEL).map(|i| format!("{}|{}:{}", id(i), id(i), id(i))).collect());
            p.flagged_place.insert(ch.clone(), (0..super::chanchain::MAX_FLAGGED_PER_CHANNEL).map(|i| format!("{}|{}:{}", id(i), id(i), id(i))).collect());
            for a in 0..authors {
                let mut v = AuthorView::default();
                for i in 0..super::chanchain::MAX_LISTED_PER_AUTHOR {
                    v.listed.insert(([3; 16], i as u32), (i as u64, e(i)));
                }
                v.ranges.insert([3; 16], vec![(0, 1); 32]);
                p.views.insert(format!("{ch}|{}:{}", id(a), id(a)), v);
            }
        }
        p
    };
    for (what, channels, authors) in [("typical (10 busy channels, 5 authors each)", 10, 5), ("at the bounds (64 channels, 4 authors each = 256)", 64, 4)] {
        let p = fill(channels, authors);
        let keys = p.keys();
        let total: usize = keys.iter().map(|k| k.len() + p.row(k).unwrap().len()).sum();
        let row = |k: &str| k.len() + p.row(k).unwrap().len();
        let one_read = row(keys.iter().find(|k| k.starts_with('s')).unwrap());
        let one_view = row(keys.iter().find(|k| k.starts_with('v')).unwrap());
        let one_ledger = row(keys.iter().find(|k| k.starts_with('o')).unwrap());
        let inline = super::chanchain::ChainState { p: p.clone(), loaded: true, ..Default::default() }.export(false).len();
        let header = super::chanchain::ChainState { p, loaded: true, ..Default::default() }.export(true).len();
        eprintln!("{what}: {} rows, {total} bytes stored; a save writes the {header}-byte section plus what changed: a read {one_read} B, a checkpoint taken {one_view} B, a post {one_ledger} B (all in the state: {inline} B on every save)", keys.len());
        assert!(header < 64);
        assert!(one_view < 32 * 1024 && one_read < 512 && one_ledger < 32 * 1024);
    }
    // The section at its largest: every share full, every summary kept, every read.
    use super::chanchain::{Kept, ReadFact, MAX_AUTHOR_BYTES, MAX_JOURNAL_AUTHORS, MAX_JOURNAL_CHANNELS, MAX_JOURNAL_CHECKPOINTS, MAX_JOURNAL_READS, MAX_JOURNAL_SUMMARIES};
    let mut st = ChainState::default();
    let full = |a: usize| {
        let mut v: Vec<Kept> = Vec::new();
        if a < MAX_JOURNAL_AUTHORS {
            v.extend((0..MAX_JOURNAL_CHECKPOINTS).map(|i| Kept { summary: summary(u64::MAX, u64::MAX, u64::MAX, 1, 2), payload: Some("x".repeat(MAX_AUTHOR_BYTES / MAX_JOURNAL_CHECKPOINTS + i)) }));
        }
        v.extend((0..MAX_JOURNAL_SUMMARIES).map(|_| Kept { summary: summary(u64::MAX, u64::MAX, u64::MAX, 1, 2), payload: None }));
        v
    };
    st.h.checkpoints = (0..256).map(|a| (format!("{}|{}:{}", id(a), id(a), id(a)), full(a))).collect();
    st.h.reads = (0..MAX_JOURNAL_CHANNELS).map(|c| (id(c), (0..MAX_JOURNAL_READS).map(|i| ReadFact { row_id: id(i), author: format!("{}:{}", id(i), id(i)), body_hash: [1; 32], dist: [2; 16], iteration: u32::MAX }).collect())).collect();
    let largest = st.export(true).len();
    eprintln!("the section at its largest (every share full, every summary and read kept): {largest} bytes");
    assert!(largest < 640 * 1024);
}

/// The chain rows kept in a real (encrypted) cache.
struct CacheStore(Arc<Mutex<crate::cache::Cache>>);

impl ChainStore for CacheStore {
    fn load(&self) -> Result<Vec<(String, Vec<u8>)>, String> {
        self.0.lock().unwrap().chain_rows().map_err(|e| e.to_string())
    }
}

/// What saving costs on this machine, through the encrypted cache, with the rows of 10 busy
/// channels (5 authors each). Run by hand (`--ignored --nocapture`), also on the iOS simulator.
#[tokio::test]
#[ignore]
async fn save_cost_through_the_encrypted_cache() {
    use std::time::Instant;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Mutex::new(crate::cache::Cache::open(&dir.path().join("c.db"), &[7; 32]).unwrap()));
    let (_alice, mut bob) = pair(true).await;
    bob.set_chain_store(Box::new(CacheStore(cache.clone())));
    bob.load_channel_chains();
    let id = |i: usize| format!("{:08x}-0000-4000-8000-{:012x}", i, i);
    let e = |i: usize| Entry { op: Op::Post, message_id: id(i), body_hash: [7; 32], dist: [3; 16], iteration: i as u32 };
    for c in 0..10 {
        let ch = id(c);
        bob.cc.p.own.insert(ch.clone(), Ledger { pending: (0..16).map(e).collect(), ..Default::default() });
        bob.cc.p.seen.insert(ch.clone(), (0..256).map(|i| (format!("{}|{}:{}", id(i), id(i % 5), id(i % 5)), Seen { author: format!("{}:{}", id(i % 5), id(i % 5)), body_hash: [1; 32], dist: [2; 16], iteration: i as u32, at: i as u64 })).collect());
        for a in 0..5 {
            let mut v = AuthorView::default();
            for i in 0..super::chanchain::MAX_LISTED_PER_AUTHOR {
                v.listed.insert(([3; 16], i as u32), (i as u64, e(i)));
            }
            bob.cc.p.views.insert(format!("{ch}|{}:{}", id(a), id(a)), v);
        }
    }
    bob.cc.dirty = bob.cc.p.keys();
    let save = |bob: &mut Engine| {
        let t = Instant::now();
        let state = bob.export_state();
        let writes = bob.chain_writes();
        let n = bob.cc_export().len() + written(&writes);
        cache.lock().unwrap().store_state("engine-state", &state, &writes).unwrap();
        bob.chain_written();
        (t.elapsed().as_secs_f64() * 1000.0, n, state.len())
    };
    let (first, n, _) = save(&mut bob);
    eprintln!("first save, every row: {first:.1} ms, {n} chain bytes");
    let median = |mut v: Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    };
    let (mut none, mut one_read, mut one_view) = (vec![], vec![], vec![]);
    let (mut nb, mut rb, mut vb, mut state_len) = (0, 0, 0, 0);
    for i in 0..40 {
        let (t, n, s) = save(&mut bob);
        none.push(t);
        nb = n;
        state_len = s;
        let ch = id(i % 10);
        let k = format!("{}|{}:{}", id(1000 + i), id(0), id(0));
        bob.cc.p.seen.get_mut(&ch).unwrap().insert(k.clone(), Seen { author: format!("{}:{}", id(0), id(0)), body_hash: [1; 32], dist: [2; 16], iteration: 0, at: 0 });
        bob.cc.touch_seen(&ch, &k);
        let (t, n, _) = save(&mut bob);
        one_read.push(t);
        rb = n;
        bob.cc.touch_view(&format!("{ch}|{}:{}", id(1), id(1)));
        let (t, n, _) = save(&mut bob);
        one_view.push(t);
        vb = n;
    }
    eprintln!("engine state blob {state_len} B; median save: nothing changed {:.2} ms ({nb} chain B), a read {:.2} ms ({rb} B), a checkpoint taken {:.2} ms ({vb} B)", median(none), median(one_read), median(one_view));
    // For comparison: the same rows carried in the state on every save.
    let mut old = vec![];
    let mut inline_len = 0;
    for _ in 0..10 {
        let t = Instant::now();
        let mut state = bob.export_state();
        let inline = bob.cc.export(false);
        inline_len = inline.len();
        state.extend(&inline);
        cache.lock().unwrap().store_state("engine-state-old", &state, &[]).unwrap();
        old.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    eprintln!("with every row in the state instead: {inline_len} B per save, median {:.2} ms", median(old));
}

/// A channel gone from this device leaves no record of its messages, nor touches another's, and
/// the rows stay sound; also when the rows could not be read at that moment.
#[tokio::test]
async fn a_forgotten_channel_leaves_no_rows_even_if_they_could_not_be_read_then() {
    struct Busy;
    impl ChainStore for Busy {
        fn load(&self) -> Result<Vec<(String, Vec<u8>)>, String> {
            Err("busy".into())
        }
    }
    let (mut alice, mut bob, store) = pair_with_store().await;
    let w = post(&mut alice, "m0", "0", true);
    let cp = checkpoint(&mut alice);
    read(&mut bob, &w);
    read(&mut bob, &cp);
    bob.cc.p.flagged.insert("c".into(), vec!["m0|alice:a1".into()]);
    bob.cc.touch_flags("c");
    bob.cc.p.own.insert("other".into(), Default::default());
    bob.cc.touch_own("other");
    let (state, _) = save(&mut bob, &store);
    assert_eq!(store.0.lock().unwrap().len(), 4);
    let only_other = |store: &MemStore| assert_eq!(store.0.lock().unwrap().keys().cloned().collect::<Vec<_>>(), [super::chanchain::row_key('o', &["other"])]);

    // Busy when the channel goes; readable later.
    let mut late = reopen(&state, &store, false);
    late.set_chain_store(Box::new(Busy));
    late.cc_forget_channel("c");
    assert!(!late.cc.loaded);
    let copy = MemStore(Arc::new(Mutex::new(store.0.lock().unwrap().clone())));
    late.set_chain_store(Box::new(copy.clone()));
    late.load_channel_chains();
    let (after, _) = save(&mut late, &copy);
    only_other(&copy);
    let mut again = reopen(&after, &copy, false);
    again.load_channel_chains();
    assert!(!again.pq_status().unreadable, "the rows still add up");

    bob.cc_forget_channel("c");
    let (after, _) = save(&mut bob, &store);
    only_other(&store);
    let mut again = reopen(&after, &store, false);
    again.load_channel_chains();
    assert!(!again.pq_status().unreadable);
}
