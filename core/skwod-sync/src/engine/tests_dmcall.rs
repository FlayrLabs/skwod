//! 0.57: direct-message call keys (`dmcall.rs`; uses the helpers in `tests.rs`).

use super::*;

fn dm_key(conversation: &str, call: &str, index: u32, byte: u8) -> Vec<u8> {
    Content::DmVoiceKey { conversation_id: conversation.into(), call_id: call.into(), index, key: vec![byte; 32] }.encode().unwrap()
}

/// Appended after `SiblingSyncAck`: its postcard tag is fixed for good (older builds drop it).
#[test]
fn dm_voice_key_is_appended() {
    let tag = |c: Content| postcard::to_stdvec(&c).unwrap()[0];
    let ack = tag(Content::SiblingSyncAck { digest: [0; 32] });
    assert_eq!(tag(Content::DmVoiceKey { conversation_id: String::new(), call_id: String::new(), index: 0, key: Vec::new() }), ack + 1);
}

/// A conversation's key is taken only from someone the conversation is bound to, only for that
/// conversation's call, and never for a voice room's call with the same id string — nor the
/// reverse.
#[tokio::test]
async fn dm_keys_come_only_from_bound_people_and_only_for_dm_calls() {
    let mut me = engine("me", "m1");
    let local = me.local().unwrap();
    let bob = pin_fresh(&mut me, "bob", "b1");
    let mallory = pin_fresh(&mut me, "mallory", "x1");
    let bound: BTreeSet<String> = ["bob".to_string()].into();
    assert!(me.bind_conversation("c1", &bound));
    me.call_entry(&CallScope::Dm("c1".into()), "RM_1");
    // The same id string as a voice room.
    me.voice_call("c1", "RM_1");

    me.handle_content(&local, bob.clone(), &dm_key("c1", "RM_1", 0, 7), 0).await;
    me.handle_content(&local, mallory.clone(), &dm_key("c1", "RM_1", 0, 9), 0).await;
    assert_eq!(me.call_entry(&CallScope::Dm("c1".into()), "RM_1").peers.get("bob").map(|k| k[&0].clone()), Some(vec![7; 32]));
    assert!(!me.call_entry(&CallScope::Dm("c1".into()), "RM_1").peers.contains_key("mallory"), "not in the conversation");
    assert!(me.voice_call("c1", "RM_1").peers.is_empty(), "a DM key never feeds a voice room's call");
    assert!(me.pending_voice.iter().all(|p| p.0 != "mallory"), "not even buffered");

    // A room key with the conversation's id never reaches the DM call.
    let room_key = Content::VoiceKey { channel_id: "c1".into(), call_id: "RM_1".into(), index: 1, key: vec![5; 32] }.encode().unwrap();
    me.handle_content(&local, bob.clone(), &room_key, 0).await;
    assert!(!me.call_entry(&CallScope::Dm("c1".into()), "RM_1").peers["bob"].contains_key(&1));

    // A conversation never used here binds nobody: its keys are dropped.
    me.handle_content(&local, bob.clone(), &dm_key("c2", "RM_1", 0, 7), 0).await;
    assert!(me.pending_voice.iter().all(|p| p.1 != CallScope::Dm("c2".into())));
    // Bad sizes are dropped.
    me.handle_content(&local, bob.clone(), &Content::DmVoiceKey { conversation_id: "c1".into(), call_id: "RM_1".into(), index: 99, key: vec![1; 32] }.encode().unwrap(), 0).await;
    me.handle_content(&local, bob, &Content::DmVoiceKey { conversation_id: "c1".into(), call_id: "RM_1".into(), index: 3, key: vec![1; 16] }.encode().unwrap(), 0).await;
    let call = me.call_entry(&CallScope::Dm("c1".into()), "RM_1");
    assert!(!call.peers["bob"].contains_key(&99) && !call.peers["bob"].contains_key(&3));
}

/// A key that arrives just before this device joins the DM call is used once it does.
#[tokio::test]
async fn an_early_dm_key_waits_for_its_call() {
    let mut me = engine("me", "m1");
    let local = me.local().unwrap();
    let bob = pin_fresh(&mut me, "bob", "b1");
    assert!(me.bind_conversation("c1", &["bob".to_string()].into()));
    me.handle_content(&local, bob, &dm_key("c1", "RM_9", 2, 4), 0).await;
    assert!(me.voice_call("c1", "RM_9").peers.is_empty(), "not for the room with that id");
    assert_eq!(me.call_entry(&CallScope::Dm("c1".into()), "RM_9").peers["bob"][&2], vec![4; 32]);
}

/// The people a call is with are the conversation's binding: another set is refused, a call has
/// 1 to 9 others, and a held contact in a 1:1 cannot be called.
#[tokio::test]
async fn a_call_is_with_the_bound_people_and_never_a_held_contact() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let mut me = mock.engine("me", "m1");
    pin_fresh(&mut me, "bob", "b1");
    assert!(me.bind_conversation("c1", &["bob".to_string()].into()));
    let refused = me.dm_call_ready("c1", &["carol".to_string()]).await;
    assert!(matches!(refused, Err(EngineError::Protocol(_))), "{refused:?}");
    let many: Vec<String> = (0..10).map(|i| format!("u{i}")).collect();
    assert!(matches!(me.dm_call_ready("c9", &many).await, Err(EngineError::Protocol(_))));
    // bob's key change is on hold here.
    me.contacts.get_mut("bob").unwrap().unvouched.insert("b2".into(), vec![3; 33]);
    assert!(matches!(me.dm_call_ready("c1", &["bob".to_string()]).await, Err(EngineError::IdentityChanged(u)) if u == "bob"));
}

/// Keys handed back are only those of bound people in the room: someone the host put in the
/// room (and whose key somehow reached this call) gets nothing, and is not shown.
#[tokio::test]
async fn a_host_added_participant_gets_no_key_and_is_not_returned() {
    let mock = Mock::start(|_, _| (404, serde_json::json!({})));
    let mut me = mock.engine("me", "m1");
    assert!(me.bind_conversation("c1", &["bob".to_string()].into()));
    me.call_entry(&CallScope::Dm("c1".into()), "RM_1").peers.entry("mallory".into()).or_default().insert(0, vec![1; 32]);
    let keys = me.dm_voice_sync("c1", &["bob".to_string()], "me", "RM_1", &["me".into(), "mallory".into()]).await.unwrap();
    assert_eq!(keys.len(), 1, "own key only: {:?}", keys.iter().map(|k| &k.0).collect::<Vec<_>>());
    assert_eq!(keys[0].0, "me");
    assert!(mock.take().iter().all(|(_, path)| !path.contains("mallory")), "nothing was even fetched for the host's addition");
}
