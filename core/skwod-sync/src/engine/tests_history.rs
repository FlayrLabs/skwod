//! 0.57: message history for a new device — the sibling-channel rules (`history.rs`; uses the
//! helpers in `tests.rs`).

use super::*;
use crate::history::{HistoryManifest, HISTORY_V1};

fn pair(mock: &Mock) -> (Engine, Engine) {
    let mut a1 = key_holder(mock, "a1", [9u8; 32]);
    let mut a2 = key_holder(mock, "a2", [9u8; 32]);
    link_pair(&mut a1, &mut a2);
    (a1, a2)
}

async fn deliver(to: &mut Engine, from: &DeviceAddress, content: &Content) {
    let local = to.local().unwrap();
    to.handle_content(&local, from.clone(), &content.encode().unwrap(), 0).await;
}

fn offer_for(from: &str, to: &str, request_id: [u8; 16], transfer_id: [u8; 16], epoch: u64) -> Content {
    let manifest = HistoryManifest { v: HISTORY_V1, transfer_id, request_id, from_device: from.into(), to_device: to.into(), window_days: Some(90), created_at: 1 }.encode();
    let chunk = ("7f0c2a8e-1d2b-4c3d-9e8f-0a1b2c3d4e5f".to_string(), 4096u64, [0u8; 32]);
    Content::HistoryOffer { v: HISTORY_V1, request_id, transfer_id, epoch, manifest, archive_key: [7u8; 32], chunks: vec![chunk] }
}

/// The variants follow `DmVoiceKey` on the wire (appended after the DM-call key when both met in
/// `release/skwod-0.57`; older builds drop them).
#[test]
fn history_variants_are_appended() {
    let tag = |c: Content| postcard::to_stdvec(&c).unwrap()[0];
    let ack = tag(Content::DmVoiceKey { conversation_id: String::new(), call_id: String::new(), index: 0, key: Vec::new() });
    assert_eq!(tag(Content::HistoryRequest { request_id: [0; 16], window_days: None, auto: false }), ack + 1);
    assert_eq!(tag(offer_for("a", "b", [0; 16], [0; 16], 0)), ack + 2);
    assert_eq!(tag(Content::HistoryStatus { id: [0; 16], status: 0 }), ack + 3);
}

/// An automatic request is answered only on the device whose user switched it on when approving,
/// within the arm's lifetime, and only for a device that was not already a sibling then.
#[tokio::test]
async fn an_automatic_request_is_answered_only_where_the_user_armed_it() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut a1, a2) = pair(&mock);
    let l2 = a2.local().unwrap();
    let auto = Content::HistoryRequest { request_id: [1; 16], window_days: None, auto: true };

    // Not armed: nothing.
    deliver(&mut a1, &l2, &auto).await;
    assert!(a1.history_start_export().is_none());

    // Armed while a2 was ALREADY a sibling: a2 is not the new device.
    a1.history_arm(Some(30)).unwrap();
    deliver(&mut a1, &l2, &auto).await;
    assert!(a1.history_start_export().is_none());

    // Armed before a3 existed; a3 is approved and asks: answered with the armed range, once.
    a1.history_arm(Some(30)).unwrap();
    let mut a3 = key_holder(&mock, "a3", [9u8; 32]);
    link_pair(&mut a1, &mut a3);
    a1.history_bind_arm(&a3.store.identity_key());
    let l3 = a3.local().unwrap();
    deliver(&mut a1, &l3, &Content::HistoryRequest { request_id: [2; 16], window_days: None, auto: true }).await;
    let job = a1.history_start_export().expect("an export for the device just approved");
    assert_eq!((job.device.as_str(), job.window_days, job.state), ("a3", Some(30), TransferState::Preparing));
    assert!(a1.history.armed.is_none(), "the arm is used up");
    // The same request again, or a second automatic one, starts nothing more.
    deliver(&mut a1, &l3, &Content::HistoryRequest { request_id: [2; 16], window_days: None, auto: true }).await;
    deliver(&mut a1, &l3, &Content::HistoryRequest { request_id: [3; 16], window_days: None, auto: true }).await;
    assert!(a1.history_start_export().is_none());

    // An expired arm answers nothing.
    a1.history_arm(None).unwrap();
    a1.history.armed.as_mut().unwrap().at -= history::ARM_TTL_MS + 1;
    let mut a4 = key_holder(&mock, "a4", [9u8; 32]);
    link_pair(&mut a1, &mut a4);
    a1.history_bind_arm(&a4.store.identity_key());
    deliver(&mut a1, &a4.local().unwrap(), &Content::HistoryRequest { request_id: [4; 16], window_days: None, auto: true }).await;
    assert!(a1.history_start_export().is_none());
}

/// A request from Settings always asks the user; a stranger's or a removed device's is dropped.
#[tokio::test]
async fn a_settings_request_asks_the_user_and_only_siblings_may_ask() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut a1, a2) = pair(&mock);
    let l2 = a2.local().unwrap();
    let manual = Content::HistoryRequest { request_id: [5; 16], window_days: Some(90), auto: false };
    a1.history_arm(None).unwrap(); // (arming never answers a request from Settings)
    deliver(&mut a1, &l2, &manual).await;
    assert!(a1.history_start_export().is_none(), "waits for the user");
    assert!(a1.take_security_notices().iter().any(|n| n.kind == "history_request" && n.device_id == "a2"));
    assert_eq!(a1.history_requests_waiting().len(), 1);
    assert!(a1.history_answer("a2", Some(Some(30))).await.unwrap());
    let job = a1.history_start_export().unwrap();
    assert_eq!(job.window_days, Some(30), "the range the user picked here");

    // Another account's device, even a pinned contact, cannot ask.
    let bob = pin_fresh(&mut a1, "bob", "b1");
    deliver(&mut a1, &bob, &Content::HistoryRequest { request_id: [6; 16], window_days: None, auto: false }).await;
    assert!(a1.history_requests_waiting().is_empty());
    // A device of our account no device vouched for cannot ask.
    deliver(&mut a1, &addr("alice", "a9"), &Content::HistoryRequest { request_id: [7; 16], window_days: None, auto: false }).await;
    assert!(a1.history_requests_waiting().is_empty());

    // A removed sibling's waiting request is no longer offered, nor started.
    deliver(&mut a1, &l2, &Content::HistoryRequest { request_id: [8; 16], window_days: None, auto: false }).await;
    assert!(a1.history_answer("a2", Some(None)).await.unwrap());
    a1.tombstone(a2.store.identity_key());
    assert!(a1.history_start_export().is_none(), "never to a removed device");
}

/// An offer is accepted only for a request this device made, from the sibling it went to, once,
/// at the current epoch or later, for this device, inside the caps; one import at a time.
#[tokio::test]
async fn an_offer_is_accepted_only_for_our_own_request_once() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (a1, mut a2) = pair(&mock);
    let l1 = a1.local().unwrap();
    // a2 was just linked: it has an automatic request out.
    a2.history_note_linked();
    let rid = a2.history.requests[0].request_id;

    // An offer nobody asked for, a stranger's, one for another device, one from an older epoch.
    deliver(&mut a2, &l1, &offer_for("a1", "a2", [0xEE; 16], [1; 16], 0)).await;
    let bob = pin_fresh(&mut a2, "bob", "b1");
    deliver(&mut a2, &bob, &offer_for("b1", "a2", rid, [2; 16], 0)).await;
    deliver(&mut a2, &l1, &offer_for("a1", "a3", rid, [3; 16], 0)).await;
    deliver(&mut a2, &l1, &offer_for("a9", "a2", rid, [4; 16], 0)).await;
    a2.acct.key_ring.epoch = 2;
    deliver(&mut a2, &l1, &offer_for("a1", "a2", rid, [5; 16], 1)).await;
    // Too many chunks, a chunk over the cap, a malformed blob id, a repeated blob.
    let mut big = offer_for("a1", "a2", rid, [6; 16], 2);
    if let Content::HistoryOffer { chunks, .. } = &mut big {
        chunks[0].1 = crate::history::MAX_CHUNK_SEALED + 1;
    }
    deliver(&mut a2, &l1, &big).await;
    let mut bad_id = offer_for("a1", "a2", rid, [7; 16], 2);
    if let Content::HistoryOffer { chunks, .. } = &mut bad_id {
        chunks[0].0 = "../etc".into();
    }
    deliver(&mut a2, &l1, &bad_id).await;
    let mut twice = offer_for("a1", "a2", rid, [8; 16], 2);
    if let Content::HistoryOffer { chunks, .. } = &mut twice {
        let c = chunks[0].clone();
        chunks.push(c);
    }
    deliver(&mut a2, &l1, &twice).await;
    assert!(a2.history_next_import().is_none(), "none of those was accepted");

    // The real one: accepted once.
    deliver(&mut a2, &l1, &offer_for("a1", "a2", rid, [9; 16], 2)).await;
    let job = a2.history_next_import().expect("accepted");
    assert_eq!((job.device.as_str(), job.transfer_id, job.state), ("a1", [9; 16], TransferState::Waiting));
    assert!(a2.history.requests[0].answered);
    // The same transfer again, or another for the same (answered) request: nothing new.
    deliver(&mut a2, &l1, &offer_for("a1", "a2", rid, [9; 16], 2)).await;
    deliver(&mut a2, &l1, &offer_for("a1", "a2", rid, [10; 16], 2)).await;
    assert_eq!(a2.history.imports.len(), 1);

    // A request to ONE sibling is not answered by another.
    a2.history_finish_import(&[9; 16], None);
    let mut a3 = key_holder(&mock, "a3", [9u8; 32]);
    link_pair(&mut a2, &mut a3);
    a2.history.requests.push(history::OwnRequest { request_id: [0x33; 16], target: Some("a3".into()), window_days: None, auto: false, at: now_ms() as i64, last_sent: 0, answered: false });
    deliver(&mut a2, &l1, &offer_for("a1", "a2", [0x33; 16], [11; 16], 2)).await;
    assert!(a2.history_next_import().is_none());
    deliver(&mut a2, &a3.local().unwrap(), &offer_for("a3", "a2", [0x33; 16], [12; 16], 2)).await;
    assert!(a2.history_next_import().is_some());
}

/// The import job holds only what the offer said; a removed sender is caught before each chunk.
#[tokio::test]
async fn an_import_stops_being_current_when_its_sender_is_removed() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (a1, mut a2) = pair(&mock);
    a2.history_note_linked();
    let rid = a2.history.requests[0].request_id;
    deliver(&mut a2, &a1.local().unwrap(), &offer_for("a1", "a2", rid, [1; 16], 0)).await;
    let job = a2.history_next_import().unwrap();
    assert!(a2.history_source_current(&job.device, &job.identity));
    a2.tombstone(a1.store.identity_key());
    assert!(!a2.history_source_current(&job.device, &job.identity));
}

/// Status messages move only the matching transfer, from the device it is with.
#[tokio::test]
async fn status_moves_only_the_matching_transfer() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut a1, a2) = pair(&mock);
    let l2 = a2.local().unwrap();
    deliver(&mut a1, &l2, &Content::HistoryRequest { request_id: [5; 16], window_days: None, auto: false }).await;
    a1.history_answer("a2", Some(None)).await.unwrap();
    let job = a1.history_start_export().unwrap();
    a1.history_update_export(&job.transfer_id, |j| j.state = TransferState::Sent);
    // From another device of ours, or about another id: nothing.
    let mut a3 = key_holder(&mock, "a3", [9u8; 32]);
    link_pair(&mut a1, &mut a3);
    deliver(&mut a1, &a3.local().unwrap(), &Content::HistoryStatus { id: job.transfer_id, status: history::STATUS_IMPORTED }).await;
    deliver(&mut a1, &l2, &Content::HistoryStatus { id: [0; 16], status: history::STATUS_IMPORTED }).await;
    assert_eq!(a1.history_export(&job.transfer_id).unwrap().state, TransferState::Sent);
    deliver(&mut a1, &l2, &Content::HistoryStatus { id: job.transfer_id, status: history::STATUS_IMPORTED }).await;
    assert_eq!(a1.history_export(&job.transfer_id).unwrap().state, TransferState::Done);
    // A finished transfer is never revived.
    deliver(&mut a1, &l2, &Content::HistoryStatus { id: job.transfer_id, status: history::STATUS_FAILED }).await;
    assert_eq!(a1.history_export(&job.transfer_id).unwrap().state, TransferState::Done);
}

/// At most three exports a day to one sibling.
#[tokio::test]
async fn exports_are_limited_per_day() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut a1, a2) = pair(&mock);
    let l2 = a2.local().unwrap();
    for i in 0..4u8 {
        deliver(&mut a1, &l2, &Content::HistoryRequest { request_id: [i; 16], window_days: None, auto: false }).await;
        a1.history_answer("a2", Some(None)).await.unwrap();
        if let Some(job) = a1.history_start_export() {
            a1.history_update_export(&job.transfer_id, |j| j.state = TransferState::Done);
        } else {
            assert_eq!(i, 3, "the fourth is refused");
        }
    }
    assert_eq!(a1.history.exports.len(), 3);
}

/// The section survives a restart (with the import's key), and an older state has none.
#[tokio::test]
async fn history_state_survives_a_restart() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut a1, mut a2) = pair(&mock);
    a2.history_note_linked();
    let rid = a2.history.requests[0].request_id;
    deliver(&mut a2, &a1.local().unwrap(), &offer_for("a1", "a2", rid, [1; 16], 0)).await;
    a1.history_arm(Some(30)).unwrap();
    let mut b = mock.engine("alice", "a2");
    assert!(matches!(b.load_state(&a2.export_state()), LoadOutcome::Restored));
    assert_eq!(b.history, a2.history);
    assert_eq!(b.history_next_import().unwrap().archive_key, [7u8; 32]);
    assert!(!format!("{:?}", b.history_next_import().unwrap()).contains("7, 7, 7"), "the key is not in Debug output");
    let mut c = mock.engine("alice", "a1");
    c.load_state(&a1.export_state());
    assert!(c.history.armed.is_some());
    assert_eq!(history::HistoryState::import(None), history::HistoryState::default());
}

/// Review C2/C3: a failed import leaves its request open, so the sender's "Try again" (a new
/// transfer) is taken; an offer this device cannot take is answered so the sender stops waiting.
#[tokio::test]
async fn try_again_after_a_failed_import_is_taken_and_refusals_are_answered() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (a1, mut a2) = pair(&mock);
    let l1 = a1.local().unwrap();
    a2.history_note_linked();
    let rid = a2.history.requests[0].request_id;
    deliver(&mut a2, &l1, &offer_for("a1", "a2", rid, [1; 16], 0)).await;
    // While it runs, another offer for the same request is refused (and will be answered).
    deliver(&mut a2, &l1, &offer_for("a1", "a2", rid, [2; 16], 0)).await;
    assert_eq!(a2.history.refused, vec![("a1".to_string(), [2; 16])]);
    a2.history_finish_import(&[1; 16], Some("damaged".into()));
    assert_eq!(a2.history.imports[0].archive_key, [0; 32], "a finished job forgets its key");
    // The retry: a new transfer for the same request.
    deliver(&mut a2, &l1, &offer_for("a1", "a2", rid, [3; 16], 0)).await;
    assert_eq!(a2.history_next_import().map(|j| j.transfer_id), Some([3; 16]));
    // An offer for a request this device never made is not a reply: no answer.
    deliver(&mut a2, &l1, &offer_for("a1", "a2", [0xAB; 16], [4; 16], 0)).await;
    assert!(!a2.history.refused.iter().any(|(_, t)| *t == [4; 16]));
}

/// Review C3/C6: an export left half-done by a crash fails (so it can be tried again), and one
/// the other device never answered is given up after a day.
#[tokio::test]
async fn interrupted_and_unanswered_exports_end() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut a1, a2) = pair(&mock);
    deliver(&mut a1, &a2.local().unwrap(), &Content::HistoryRequest { request_id: [5; 16], window_days: None, auto: false }).await;
    a1.history_answer("a2", Some(None)).await.unwrap();
    let job = a1.history_start_export().unwrap();
    a1.history_update_export(&job.transfer_id, |j| j.blobs.push("7f0c2a8e-1d2b-4c3d-9e8f-0a1b2c3d4e5f".into()));
    assert_eq!(a1.history_fail_interrupted_exports().len(), 1);
    assert_eq!(a1.history_export(&job.transfer_id).unwrap().state, TransferState::Failed);
    assert!(a1.history_retry(&job.transfer_id));
    let again = a1.history_start_export().unwrap();
    a1.history_update_export(&again.transfer_id, |j| j.state = TransferState::Sent);
    a1.history.exports.iter_mut().find(|j| j.transfer_id == again.transfer_id).unwrap().updated_at -= history::REQUEST_TTL_MS + 1;
    a1.h_prune();
    assert_eq!(a1.history_export(&again.transfer_id).unwrap().state, TransferState::Failed);
}

/// Review C9: the arm is for the device the user approved with the switch on. A second device
/// linked within the 30 minutes (by another sibling, or before the approval went through) gets
/// nothing automatically; the approved one still does.
#[tokio::test]
async fn the_arm_answers_only_the_device_that_was_approved() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let (mut a1, _a2) = pair(&mock);
    a1.history_arm(None).unwrap();
    let mut approved = key_holder(&mock, "a3", [9u8; 32]);
    let mut other = key_holder(&mock, "a4", [9u8; 32]);
    link_pair(&mut a1, &mut approved);
    link_pair(&mut a1, &mut other);
    // Before the approval went through, nobody is answered.
    deliver(&mut a1, &approved.local().unwrap(), &Content::HistoryRequest { request_id: [1; 16], window_days: None, auto: true }).await;
    assert!(a1.history_start_export().is_none());
    a1.history_bind_arm(&approved.store.identity_key());
    // A second binding (another approval) does not move the arm.
    a1.history_bind_arm(&other.store.identity_key());
    deliver(&mut a1, &other.local().unwrap(), &Content::HistoryRequest { request_id: [2; 16], window_days: None, auto: true }).await;
    assert!(a1.history_start_export().is_none(), "the other new device gets nothing automatically");
    assert!(a1.history.armed.is_some(), "and does not use the arm up");
    deliver(&mut a1, &approved.local().unwrap(), &Content::HistoryRequest { request_id: [3; 16], window_days: None, auto: true }).await;
    assert_eq!(a1.history_start_export().map(|j| j.device), Some("a3".to_string()));
}
