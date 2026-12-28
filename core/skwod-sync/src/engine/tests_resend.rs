//! Channel keys that do not arrive, and "send it again" requests (`resend.rs`; uses the helpers
//! in `tests.rs`).

use std::sync::{Arc, Mutex};

use super::*;

const SCOPE: &str = "channel:c";
const DAY_MS: u64 = 24 * 3600 * 1000;

/// What the host answers, changeable while a test runs.
#[derive(Clone)]
struct Host {
    /// The deposits still to be refused with a 503.
    refuse: Arc<Mutex<u32>>,
    /// The status of `GET member-devices`.
    readers: Arc<Mutex<u16>>,
    /// Bob was removed: the host lists him and his device no more.
    gone: Arc<Mutex<bool>>,
    /// The answer to a deposit is lost although the host took it.
    unanswered: Arc<Mutex<bool>>,
}

struct Pair {
    mock: Mock,
    host: Host,
    alice: Engine,
    bob: DeviceAddress,
    ca: skwod_crypto::certs::CertAuthority,
    bob_store: SignalStore,
}

/// Alice's device with a session to Bob's, both readers of channel `c`; Bob holds no key yet.
fn pair() -> Pair {
    let ca = skwod_crypto::certs::CertAuthority::generate().unwrap();
    let mut bob_store = SignalStore::generate();
    let row = dir_row("bob", "b1", &bob_store.identity_key(), None);
    let host = Host { refuse: Arc::new(Mutex::new(0)), readers: Arc::new(Mutex::new(200)), gone: Arc::default(), unanswered: Arc::default() };
    let h = host.clone();
    let mock = Mock::start(move |_, path| match path {
        "/api/e2ee/sealed/send" => {
            let mut left = h.refuse.lock().unwrap();
            if *left > 0 {
                *left -= 1;
                return (503, serde_json::json!({}));
            }
            if *h.unanswered.lock().unwrap() {
                return (502, serde_json::json!({}));
            }
            (200, serde_json::json!({ "results": [{ "status": "ok" }] }))
        }
        "/api/servers/srv/members" => (200, serde_json::json!({ "members": [{ "user_id": "alice", "username": "alice" }] })),
        p if p.starts_with("/api/e2ee/member-devices") && *h.gone.lock().unwrap() => (200, serde_json::json!({ "devices": [], "channel_id": "c", "need": "read" })),
        p if p.starts_with("/api/e2ee/member-devices") => (*h.readers.lock().unwrap(), serde_json::json!({ "devices": [row.clone()], "channel_id": "c", "need": "read" })),
        "/api/e2ee/users/bob/devices" => (200, serde_json::json!({ "user_id": "bob", "devices": [row.clone()] })),
        _ => (200, serde_json::json!({})),
    });
    let mut alice = mock.engine("alice", "a1");
    alice.trust_root = Some(ca.trust_root_public.clone());
    let cert = ca.issue(&alice.local().unwrap(), &alice.store.identity_key(), now_ms() + DAY_MS).unwrap();
    alice.cert = Some((cert, now_ms() + DAY_MS));
    alice.last_sibling_check = Some(Instant::now());
    let bob = addr("bob", "b1");
    pin(&mut alice, &bob, &bob_store.identity_key());
    let local = alice.local().unwrap();
    alice.store.process_bundle(&local, &bob, &bundle_of(&mut bob_store)).unwrap();
    alice.peer_delivery.insert(bob.name().unwrap(), vec![1u8; 32]);
    alice.mailbox.absent.insert(bob_store.identity_key(), now_ms());
    alice.channel_servers.insert("c".into(), "srv".into());
    let mut roster = trust::Roster { members: ["alice".to_string(), "bob".to_string()].into_iter().collect(), ..trust::Roster::default() };
    roster.cleared.insert(SCOPE.to_string(), [bob.clone()].into_iter().collect());
    alice.rosters.insert("srv".into(), roster);
    Pair { mock, host, alice, bob, ca, bob_store }
}

impl Pair {
    fn deposits(&self) -> usize {
        self.mock.take().iter().filter(|(_, p)| p == "/api/e2ee/sealed/send").count()
    }

    fn holds(&self) -> bool {
        self.alice.send_keys.get(SCOPE).is_some_and(|k| k.holders.contains(&self.bob))
    }

    fn asked(&mut self, mid: &str, ago_ms: i64) {
        let ask = accounts::RetryAsk { device: self.bob.clone(), at_ms: now_ms() as i64 - ago_ms, scope: Some(SCOPE.into()) };
        self.alice.acct.retry_asked.insert(format!("ch:c:{mid}"), ask);
    }

    /// The app starts again from its saved state; `from_87`: as build 87 would have saved it.
    fn restart(&mut self, from_87: bool) {
        let mut saved = self.alice.export_state();
        if from_87 {
            let mut section = Vec::new();
            accounts::write_section(&mut section, SECTION_GIVEN, &postcard::to_stdvec(&self.alice.key_ledger()).unwrap());
            let at = saved.windows(section.len()).position(|w| w == section).unwrap();
            saved.drain(at..at + section.len());
        }
        let mut fresh = Engine::new(ApiClient::new("http://localhost".to_string()));
        assert_eq!(fresh.load_state(&saved), LoadOutcome::Restored);
        std::mem::swap(&mut fresh.api, &mut self.alice.api);
        std::mem::swap(&mut fresh.sealed_api, &mut self.alice.sealed_api);
        fresh.channel_servers = std::mem::take(&mut self.alice.channel_servers);
        fresh.sent = std::mem::replace(&mut self.alice.sent, Box::new(MemorySentStore::default()));
        fresh.last_sibling_check = Some(Instant::now());
        fresh.mailbox.absent = std::mem::take(&mut self.alice.mailbox.absent);
        self.alice = fresh;
    }

    fn since(&self) -> Option<i64> {
        self.alice.acct.keyed_at.get(&format!("{SCOPE}|{}", self.bob.name().unwrap())).copied()
    }

    /// Bob asks for `ids`; how many of them were not sent.
    async fn ask(&mut self, ids: &[&str]) -> u32 {
        self.trouble();
        let (local, bob) = (self.alice.local().unwrap(), self.bob.clone());
        self.alice.on_retry_request(&local, &bob, Some("c".into()), ids.iter().map(|i| i.to_string()).collect()).await;
        self.trouble().iter().filter(|t| t.0 == "a request to send again was refused").map(|t| t.2).sum()
    }

    fn trouble(&mut self) -> Vec<(&'static str, &'static str, u32)> {
        self.alice.take_key_trouble().into_iter().map(|t| (t.what, t.why, t.count)).collect()
    }
}

/// One deposit that fails does not cost Bob the message: the key is handed over again before it.
#[tokio::test]
async fn a_failed_hand_off_is_tried_once_more_before_the_message() {
    let mut p = pair();
    *p.host.refuse.lock().unwrap() = 1;
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    assert!(p.holds(), "the second try reached him");
    assert_eq!(p.deposits(), 2);
    assert!(p.trouble().is_empty() && p.alice.resend.owed_keys.is_empty());
}

/// Once, not for every message: the next hand-off to a device that stays away is one try, and
/// what is wrong is noted without naming anyone.
#[tokio::test]
async fn a_device_that_stays_away_is_not_tried_twice_for_every_message() {
    let mut p = pair();
    *p.host.refuse.lock().unwrap() = 100;
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    assert_eq!(p.deposits(), 2);
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    assert_eq!(p.deposits(), 1, "no second try so soon after one in vain");
    assert!(!p.holds());
    let trouble = p.alice.take_key_trouble();
    assert_eq!(trouble.len(), 1);
    assert_eq!((trouble[0].what, trouble[0].why, trouble[0].count), ("a channel key was not handed over", "the server could not be reached", 2));
    assert!(trouble[0].device.len() == 8 && !format!("{trouble:?}").contains("bob"));

    // The host is back: the key goes without another message in the channel.
    *p.host.refuse.lock().unwrap() = 0;
    p.alice.hand_over_owed_keys().await;
    assert_eq!(p.deposits(), 0, "not at once");
    p.alice.make_resend_due();
    p.alice.hand_over_owed_keys().await;
    assert!(p.holds() && p.alice.resend.owed_keys.is_empty());
}

/// A request that got no answer is made again, and only as often as it should be: all rows of a
/// device in one request, none before its time, and the count survives a restart of the app.
#[tokio::test]
async fn an_unanswered_request_is_repeated_in_one_go_and_across_a_restart() {
    let mut p = pair();
    for n in 0..150 {
        p.asked(&format!("m{n}"), 11 * 60 * 1000);
    }
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 1, "one request for 150 rows");
    p.alice.repeat_asks().await;
    p.alice.make_resend_due();
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 0, "the next step is an hour after the first request");

    // The app restarts: the state remembers that it asked.
    let saved = p.alice.export_state();
    let mut fresh = Engine::new(ApiClient::new("http://localhost".to_string()));
    assert_eq!(fresh.load_state(&saved), LoadOutcome::Restored);
    p.alice.acct = fresh.acct;
    p.alice.make_resend_due();
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 0, "not asked again because of the restart");

    // Answered: nothing is asked any more, and nothing is kept about it.
    let bob = p.bob.clone();
    p.alice.on_channel_resend(&bob, "c".into(), (0..150).map(|n| (format!("m{n}"), None, false, "hi".into())).collect());
    p.alice.make_resend_due();
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 0);
    assert!(!p.alice.acct.retry_asked.keys().any(|k| k.starts_with("ch:") || k.starts_with("again:")));
}

/// A great many unreadable rows make a few requests, not one each.
#[tokio::test]
async fn many_unreadable_rows_make_no_storm() {
    let mut p = pair();
    for n in 0..4_000 {
        p.asked(&format!("m{n}"), 2 * 3600 * 1000);
    }
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 3);
    p.alice.make_resend_due();
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 0, "and no more before the next step");
}

/// A repeat that could not be sent is not counted as made, and is not tried on every pass.
#[tokio::test]
async fn a_repeat_that_did_not_go_waits_and_is_made_later() {
    let mut p = pair();
    p.asked("m1", 11 * 60 * 1000);
    *p.host.refuse.lock().unwrap() = 1;
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 1);
    assert_eq!(p.trouble(), [("asking for messages again failed", "the server could not be reached", 1)]);
    p.alice.make_resend_due();
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 0, "held off for ten minutes");
    p.alice.resend = Default::default(); // (as after a restart)
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 1);
}

/// The notification extension asks for nothing.
#[tokio::test]
async fn the_notification_extension_repeats_nothing() {
    let mut p = pair();
    p.asked("m1", 11 * 60 * 1000);
    p.alice.set_passive();
    p.alice.repeat_asks().await;
    assert_eq!(p.deposits(), 0);
}

/// A request that comes while the host is away used to be dropped without a word; it is
/// answered once the host is back.
#[tokio::test]
async fn a_request_met_by_a_failed_lookup_is_answered_later() {
    let mut p = pair();
    let (local, bob) = (p.alice.local().unwrap(), p.bob.clone());
    p.alice.acct.keyed_at.insert(format!("{SCOPE}|{}", bob.name().unwrap()), 1);
    p.alice.remember_channel_message("c", "m1", None, false, "the alert");
    *p.host.readers.lock().unwrap() = 503;
    p.alice.on_retry_request(&local, &bob, Some("c".into()), vec!["m1".into()]).await;
    assert_eq!(p.deposits(), 0);
    *p.host.readers.lock().unwrap() = 200;
    p.alice.answer_later().await;
    assert_eq!(p.deposits(), 0, "in a few seconds");
    p.alice.make_resend_due();
    p.alice.answer_later().await;
    assert!(p.holds());
    assert_eq!(p.deposits(), 2, "the key and the message");
    p.alice.make_resend_due();
    p.alice.answer_later().await;
    assert_eq!(p.deposits(), 0, "once");
}

/// A host that stays away: the request is given up after a few tries, with a line for the log.
#[tokio::test]
async fn a_request_that_can_never_be_looked_at_is_given_up_with_a_word() {
    let mut p = pair();
    let (local, bob) = (p.alice.local().unwrap(), p.bob.clone());
    *p.host.readers.lock().unwrap() = 503;
    p.alice.on_retry_request(&local, &bob, Some("c".into()), vec!["m1".into(), "m2".into()]).await;
    for _ in 0..20 {
        p.alice.make_resend_due();
        p.alice.answer_later().await;
    }
    assert_eq!(p.trouble(), [("a request to send again was dropped", "the server could not be reached", 2)]);
}

/// Every refusal is noted. A device that never held our key gets the key, as any reader does,
/// and is told that the old message will not come; it is never sent that message.
#[tokio::test]
async fn a_device_that_never_held_the_key_gets_no_old_message() {
    let mut p = pair();
    let (local, bob) = (p.alice.local().unwrap(), p.bob.clone());
    p.alice.remember_channel_message("c", "old", None, false, "from before");
    p.alice.on_retry_request(&local, &bob, Some("c".into()), vec!["old".into()]).await;
    assert!(p.holds());
    assert_eq!(p.trouble(), [("a request to send again was refused", "sent before it held the key, or no longer kept", 1)]);
    // What went out: the key and "nothing to send again". Asking again changes nothing: he has
    // held the key only since now.
    assert_eq!(p.deposits(), 2);
    let since = p.alice.acct.keyed_at[&format!("{SCOPE}|{}", bob.name().unwrap())];
    assert!(since > 1);
    p.alice.acct.keyed_at.insert(format!("{SCOPE}|{}", bob.name().unwrap()), now_ms() as i64 + 1000);
    p.alice.on_retry_request(&local, &bob, Some("c".into()), vec!["old".into()]).await;
    assert_eq!(p.trouble(), [("a request to send again was refused", "sent before it held the key, or no longer kept", 1)]);

    // Not shown in the channel yet, not a member: refused, with the reason.
    p.mock.take();
    p.alice.rosters.get_mut("srv").unwrap().cleared.clear();
    p.alice.on_retry_request(&local, &bob, Some("c".into()), vec!["old".into()]).await;
    p.alice.rosters.get_mut("srv").unwrap().members.remove("bob");
    p.alice.on_retry_request(&local, &bob, Some("c".into()), vec!["old".into()]).await;
    let whys: Vec<_> = p.trouble().into_iter().map(|t| t.1).collect();
    assert_eq!(whys, ["its arrival was not shown in that channel yet", "it belongs to nobody accepted here"]);
    assert_eq!(p.deposits(), 0);
}

/// Whoever may hold the current key and is gone does not read the next message: it goes under a
/// new key. Also when we no longer count them among its holders, because it had to be handed over
/// again and that failed (flagged by a review on 2026-12-27).
async fn next_message_has_a_new_key(p: &mut Pair, how: &str) {
    let old = p.alice.send_key_id(SCOPE).unwrap();
    assert!(!p.holds(), "{how}: the hand-off failed");
    *p.host.gone.lock().unwrap() = true;
    assert!(p.alice.sync_channel_key("c", "srv").await.unwrap(), "{how}: rotated");
    assert_ne!(p.alice.send_key_id(SCOPE).unwrap(), old, "{how}");
    // Once: the new key was given to nobody who is gone.
    assert!(!p.alice.sync_channel_key("c", "srv").await.unwrap(), "{how}: once");
    assert!(!p.alice.acct.keyed_at.contains_key(&format!("{SCOPE}|{}", p.bob.name().unwrap())), "{how}: let back in, he starts over");
}

#[tokio::test]
async fn a_member_removed_after_a_failed_second_hand_off_reads_nothing_new() {
    // Asked for by himself.
    let mut p = pair();
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    assert!(p.holds());
    let (local, bob) = (p.alice.local().unwrap(), p.bob.clone());
    *p.host.refuse.lock().unwrap() = 100;
    p.alice.on_retry_request(&local, &bob, Some("c".into()), vec!["m1".into()]).await;
    next_message_has_a_new_key(&mut p, "a resend request").await;

    // His session started over.
    let mut p = pair();
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    let bob = p.bob.clone();
    p.alice.forget_holder(&bob);
    next_message_has_a_new_key(&mut p, "a session reset").await;

    // The app restarted in between.
    let mut p = pair();
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    p.alice.forget_holder(&bob);
    p.restart(false);
    next_message_has_a_new_key(&mut p, "a restart").await;

    // The host took the key and its answer never came: he may hold it.
    let mut p = pair();
    *p.host.unanswered.lock().unwrap() = true;
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    next_message_has_a_new_key(&mut p, "an answer that was lost").await;
}

/// The other ways a key stops being safe look at the same devices.
#[tokio::test]
async fn a_removal_or_a_new_install_marks_a_key_that_was_being_handed_over_again() {
    for how in ["removed", "device gone", "restored elsewhere"] {
        let mut p = pair();
        p.alice.sync_channel_key("c", "srv").await.unwrap();
        let bob = p.bob.clone();
        p.alice.forget_holder(&bob);
        match how {
            "removed" => p.alice.member_removed("srv", "bob"),
            "device gone" => p.alice.device_gone(&bob),
            _ => p.alice.install_replaced(&bob),
        }
        assert!(p.alice.group_key_stale(SCOPE), "{how}");
    }
}

/// The first start after an update from build 87 (or after going back to it and forward again):
/// its state does not say who was given the key, only who was ever keyed.
#[tokio::test]
async fn the_first_start_after_an_update_knows_who_was_given_the_key() {
    let mut p = pair();
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    let bob = p.bob.clone();
    p.alice.forget_holder(&bob);
    p.restart(true);
    p.alice.renew.clear(); // (that rotation is the next test's)
    next_message_has_a_new_key(&mut p, "an update").await;
}

/// 87 kept nothing about a hand-off whose answer was lost, or a rotation still due: nothing more
/// is sealed under any key it made, in whichever channel. Each rotates once, before the next
/// message there; looking at a channel sends nothing.
#[tokio::test]
async fn nothing_is_sent_under_a_key_of_an_earlier_build() {
    let mut p = pair();
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    for n in 0..200 {
        p.alice.create_group_session(&format!("channel:a{n}")).unwrap();
    }
    p.restart(true);
    let old = p.alice.send_key_id(SCOPE);
    p.deposits();
    assert!(!p.alice.sync_channel_key("c", "srv").await.unwrap(), "only looked at");
    assert_eq!((p.deposits(), p.alice.send_key_id(SCOPE)), (0, old));
    p.restart(false);
    assert!(p.alice.ensure_current_group_key("c").await.unwrap(), "before the next message, also after another start");
    assert!(p.holds() && p.alice.send_key_id(SCOPE) != old, "and whoever may read has the new one: {:?}", p.trouble());
    assert!(!p.alice.ensure_current_group_key("c").await.unwrap(), "once");
    p.restart(false);
    assert!(!p.alice.ensure_current_group_key("c").await.unwrap(), "also after the next start");
    assert_eq!(p.alice.renew.len(), 200, "the others rotate when something is sent there");
}

/// A key marked for rotation (a contact restored a device elsewhere) rotates also when the app
/// is started again before the next message.
#[tokio::test]
async fn a_rotation_that_is_due_survives_a_restart() {
    let mut p = pair();
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    let (old, bob) = (p.alice.send_key_id(SCOPE), p.bob.clone());
    p.alice.install_replaced(&bob);
    p.restart(false);
    assert!(p.alice.group_key_stale(SCOPE));
    assert!(p.alice.sync_channel_key("c", "srv").await.unwrap());
    assert_ne!(p.alice.send_key_id(SCOPE), old);
}

/// Somebody who was out for a while and is back gets nothing from that while, also when the key
/// of that time never went to them.
#[tokio::test]
async fn someone_let_back_in_gets_nothing_from_while_they_were_out() {
    let mut p = pair();
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    assert!(p.since().is_some());
    // A new key that he was not given (somebody else left), and he is out.
    p.alice.create_group_session(SCOPE).unwrap();
    *p.host.gone.lock().unwrap() = true;
    assert!(!p.alice.sync_channel_key("c", "srv").await.unwrap());
    assert_eq!(p.since(), None);
    p.alice.remember_channel_message("c", "secret", None, false, "while he was out");
    tokio::time::sleep(Duration::from_millis(5)).await;
    *p.host.gone.lock().unwrap() = false;
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    assert!(p.holds());
    assert_eq!(p.ask(&["secret"]).await, 1);
}

/// He was let in and the key did not reach him: what was written until it did was for him, and
/// he may ask for it. Not what was written before, and not if he was out in between.
#[tokio::test]
async fn what_was_written_while_a_first_key_was_on_its_way_can_be_asked_for() {
    for out in [false, true] {
        let mut p = pair();
        p.alice.remember_channel_message("c", "before", None, false, "before he was let in");
        tokio::time::sleep(Duration::from_millis(5)).await;
        *p.host.refuse.lock().unwrap() = 100;
        p.alice.sync_channel_key("c", "srv").await.unwrap();
        p.alice.remember_channel_message("c", "missed", None, false, "he should have read this");
        p.restart(false);
        if out {
            *p.host.gone.lock().unwrap() = true;
            p.alice.sync_channel_key("c", "srv").await.unwrap();
            assert!(p.alice.owed_since.is_empty());
            // Removed by that; approved again, and shown.
            *p.host.gone.lock().unwrap() = false;
            let bob = p.bob.clone();
            let roster = p.alice.rosters.get_mut("srv").unwrap();
            assert!(roster.members.insert("bob".into()));
            roster.cleared.entry(SCOPE.into()).or_default().insert(bob);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        *p.host.refuse.lock().unwrap() = 0;
        p.alice.sync_channel_key("c", "srv").await.unwrap();
        assert!(p.holds() && p.alice.owed_since.is_empty(), "{:?}", p.trouble());
        assert_eq!(p.ask(&["missed"]).await, u32::from(out), "out in between: {out}");
        assert_eq!(p.ask(&["before"]).await, 1);
    }
}

/// A key held back on purpose, because the user has not accepted a change, is not one that got
/// lost: what was written meanwhile stays unsent.
#[tokio::test]
async fn a_key_held_back_on_purpose_is_not_owed() {
    let mut p = pair();
    *p.host.refuse.lock().unwrap() = 100;
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    assert_eq!(p.alice.owed_since.len(), 1);
    p.alice.contacts.get_mut("bob").unwrap().live.clear();
    let (devices, readers) = ([p.bob.clone()].into_iter().collect(), ["bob".to_string()].into_iter().collect());
    p.alice.forget_key_times("srv", "c", SCOPE, &devices, &readers);
    assert!(p.alice.owed_since.is_empty());
}

/// Asking all the time does not make this device send all the time: the rest is put together
/// and answered in one go a minute later. One device cannot take the places of the others.
#[tokio::test]
async fn a_device_that_asks_all_the_time_is_answered_now_and_then() {
    let mut p = pair();
    p.alice.sync_channel_key("c", "srv").await.unwrap();
    p.alice.remember_channel_message("c", "m1", None, false, "hi");
    p.deposits();
    for _ in 0..100 {
        p.ask(&["m1"]).await;
    }
    assert_eq!(p.deposits(), 12, "six answers: the key and the message each");
    assert_eq!(p.alice.resend.later_places(), [(1, 1)], "one place, the message once");
    p.alice.make_resend_due();
    p.alice.answer_later().await;
    assert_eq!(p.deposits(), 2);
    // Many channels: all of them together count too.
    for n in 0..100 {
        let (local, bob) = (p.alice.local().unwrap(), p.bob.clone());
        p.alice.channel_servers.insert(format!("c{n}"), "srv".into());
        p.alice.rosters.get_mut("srv").unwrap().cleared.insert(format!("channel:c{n}"), [bob.clone()].into_iter().collect());
        p.alice.on_retry_request(&local, &bob, Some(format!("c{n}")), vec!["x".into()]).await;
    }
    assert_eq!(p.alice.resend.later_places().len(), 8);
    assert!(p.trouble().contains(&("a request to send again was dropped", "it asks too often", 68)));
}

/// Back after days, Bob's device asks for twelve pages of fifty within a minute (87 asks for a
/// row once): every row is answered, whether it is sent again or gone, also when the host was
/// away meanwhile. A device takes only [`accounts::MAX_RETRY_IDS`] rows of one answer.
#[tokio::test]
async fn every_row_of_many_pages_is_answered() {
    for (kept, outage) in [(true, false), (false, false), (true, true), (false, true)] {
        let mut p = pair();
        p.alice.sync_channel_key("c", "srv").await.unwrap();
        let ids: Vec<String> = (0..600).map(|n| format!("m{n}")).collect();
        let mut bob = sealed_engine(&p.ca, "bob", "b1");
        std::mem::swap(&mut bob.store, &mut p.bob_store);
        let alice = p.alice.local().unwrap();
        pin(&mut bob, &alice, &p.alice.store.identity_key());
        for id in &ids {
            if kept {
                p.alice.remember_channel_message("c", id, None, false, "hi");
            }
            let ask = accounts::RetryAsk { device: alice.clone(), at_ms: now_ms() as i64, scope: Some(SCOPE.into()) };
            bob.acct.retry_asked.insert(format!("ch:c:{id}"), ask);
        }
        if outage {
            *p.host.readers.lock().unwrap() = 503;
        }
        for page in ids.chunks(50) {
            p.ask(&page.iter().map(String::as_str).collect::<Vec<_>>()).await;
        }
        *p.host.readers.lock().unwrap() = 200;
        p.alice.make_resend_due();
        p.alice.answer_later().await;
        let deposited = std::mem::take(&mut *p.mock.deposited.lock().unwrap());
        for body in deposited {
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            for m in body["messages"].as_array().unwrap() {
                receive(&mut bob, &B64.decode(m["envelope"].as_str().unwrap()).unwrap()).await;
            }
        }
        let lost = bob.acct.retry_events.iter().filter(|e| matches!(e, accounts::RetryEvent::Lost { .. })).count();
        assert_eq!((bob.acct.resent.len(), lost), if kept { (600, 0) } else { (0, 600) }, "kept: {kept}, host away: {outage}");
    }
}

/// Requests for channels Bob was never let into take no place and cost no lookup, and his eight
/// devices together do not take the places of everybody else.
#[tokio::test]
async fn one_member_cannot_take_all_the_places_for_later() {
    let mut p = pair();
    let local = p.alice.local().unwrap();
    let devices: Vec<DeviceAddress> = (1..=8).map(|n| addr("bob", &format!("b{n}"))).collect();
    p.mock.take();
    for made_up in [true, false] {
        for n in 0..40 {
            let channel = format!("{}{n}", if made_up { "x" } else { "c" });
            if !made_up {
                p.alice.channel_servers.insert(channel.clone(), "srv".into());
                p.alice.rosters.get_mut("srv").unwrap().cleared.insert(format!("channel:{channel}"), devices.iter().cloned().collect());
            }
            for device in &devices {
                p.alice.on_retry_request(&local, device, Some(channel.clone()), vec!["m".into()]).await;
            }
        }
        let places = p.alice.resend.later_places().len();
        if made_up {
            assert_eq!((places, p.mock.take().len()), (0, 0));
        } else {
            assert_eq!(places, 16);
        }
    }
}
