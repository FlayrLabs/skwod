//! Post-quantum session proof (`session_pq.rs`; uses the helpers in `tests.rs`).

use super::*;
use skwod_crypto::certs::CertAuthority;

use super::session_pq::{self as spq, Admit, Role, SessionPqState, Standing};

/// Two sibling devices `me/m1` and `me/m2`, each with a PQ identity, certified by `ca`. With
/// `anchored`, each holds the other's PQ key (as a link or an announcement would have left it).
fn pair(anchored: bool) -> (CertAuthority, Engine, Engine) {
    let ca = CertAuthority::generate().unwrap();
    let (mut m1, mut m2) = (sealed_engine(&ca, "me", "m1"), sealed_engine(&ca, "me", "m2"));
    link_pair(&mut m1, &mut m2);
    for e in [&mut m1, &mut m2] {
        e.dir_refreshed.insert("me".into(), Instant::now());
        e.last_sibling_check = Some(Instant::now());
    }
    let (k1, k2) = (m1.pq_public().unwrap(), m2.pq_public().unwrap());
    if anchored {
        let (i1, i2) = (m1.store.identity_key(), m2.store.identity_key());
        m1.pq_note_linking("me", &i2);
        let _ = m1.pq_anchor_key("me", &i2, &k2, pq::AnchorSource::Session, 0);
        m2.pq_note_linking("me", &i1);
        let _ = m2.pq_anchor_key("me", &i1, &k1, pq::AnchorSource::Session, 0);
        assert!(m1.pq_anchor(&i2).is_some() && m2.pq_anchor(&i1).is_some());
    }
    (ca, m1, m2)
}

/// `from` sets a session up from `to`'s bundle, as `ensure_session` does.
fn initiate(from: &mut Engine, to: &mut Engine, cosigned: bool) {
    let (lf, lt) = (from.local().unwrap(), to.local().unwrap());
    let bundle = bundle_of(&mut to.store);
    from.store.process_bundle(&lf, &lt, &bundle).unwrap();
    from.spq_note_initiated(&lt, &bundle.kyber_pre_key.public, cosigned);
}

fn seal(from: &mut Engine, to: &Engine, content: &Content) -> Vec<u8> {
    let cert = from.cert.clone().unwrap().0;
    from.store.sealed_encrypt(&to.local().unwrap(), &to.store.identity_key(), &cert, &content.encode().unwrap()).unwrap()
}

/// `from` seals `content` for `to` on its current session, and `to` receives it.
async fn send(from: &mut Engine, to: &mut Engine, content: &Content) {
    let env = seal(from, to, content);
    assert!(receive(to, &env).await.is_none());
}

fn base(e: &Engine, peer: &Engine) -> Vec<u8> {
    e.store.session_base_key(&peer.local().unwrap()).unwrap()
}

fn key_msg(n: u8) -> Content {
    Content::AccountSync { account_key: [n; 32] }
}

/// `challenger` challenges the current session with `prover`; `prover` answers as the session
/// it arrived on. Returns the answer, if any.
fn challenge_and_answer(challenger: &mut Engine, prover: &Engine) -> Option<Content> {
    let p = prover.local().unwrap();
    let b = base(challenger, prover);
    let (c, out) = challenger.spq_challenge_content(&p, &b).expect("a challenge");
    challenger.spq_record_challenge(&p, &b, out);
    let Content::PqChallenge { base_key_hash, ct, challenger_pq_id, legacy } = c else { unreachable!() };
    prover.spq_proof_for(&challenger.local().unwrap(), Some(&base(prover, challenger)), base_key_hash, &ct, challenger_pq_id, legacy)
}

/// `challenger` takes `proof` as arriving on its current session with `prover`.
async fn take_proof(challenger: &mut Engine, prover: &Engine, proof: Content) {
    let Content::PqProof { base_key_hash, tag } = proof else { panic!("not a proof") };
    let (local, p, b) = (challenger.local().unwrap(), prover.local().unwrap(), base(challenger, prover));
    challenger.on_pq_proof(&local, &p, Some(&b), base_key_hash, tag).await;
}

fn kinds_of(e: &mut Engine) -> Vec<String> {
    e.take_security_notices().into_iter().map(|n| n.kind).collect()
}

#[test]
fn session_proof_variants_are_appended() {
    let tag = |c: Content| postcard::to_stdvec(&c).unwrap()[0];
    let last = tag(Content::HostPqKey { instance_key: vec![], pq_id: [0; 32], endorsement: vec![] });
    assert_eq!(tag(Content::PqChallenge { base_key_hash: [0; 32], ct: vec![], challenger_pq_id: [0; 32], legacy: false }), last + 1);
    assert_eq!(tag(Content::PqProof { base_key_hash: [0; 32], tag: vec![] }), last + 2);
}

/// The responder of a new session holds what arrives from a peer with an anchored PQ key until
/// the peer proves the session; the proof releases it in order.
#[tokio::test]
async fn a_new_session_from_an_anchored_peer_is_held_until_proven() {
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m2, &mut m1, false);
    let first = seal(&mut m2, &m1, &key_msg(5));
    let second = seal(&mut m2, &m1, &key_msg(6));
    assert!(receive(&mut m1, &first).await.is_none());
    assert!(receive(&mut m1, &second).await.is_none());
    assert_eq!(m1.acct.account_key, None, "acted on before the session was proven");
    assert_eq!(m1.held_for_session_proof(), 2);
    assert_eq!(m1.session_proven(&m2.local().unwrap()), Some(false));
    assert_eq!(kinds_of(&mut m1), ["session_confirming"], "the conversation says it is waiting, once");

    // A challenge relayed from another session is not answered.
    let p = m2.local().unwrap();
    let b = base(&m1, &m2);
    let (c, out) = m1.spq_challenge_content(&p, &b).unwrap();
    m1.spq_record_challenge(&p, &b, out);
    let Content::PqChallenge { base_key_hash, ct, challenger_pq_id, legacy } = c else { unreachable!() };
    assert!(!legacy);
    assert!(m2.spq_proof_for(&m1.local().unwrap(), Some(b"another session"), base_key_hash, &ct, challenger_pq_id, legacy).is_none());
    // Nor one asking for the legacy form of a session the peer started (m1 is its responder; a
    // relay would ask for exactly that).
    assert!(m1.spq_proof_for(&p, Some(&b), base_key_hash, &ct, challenger_pq_id, true).is_none());

    let proof = m2.spq_proof_for(&m1.local().unwrap(), Some(&base(&m2, &m1)), base_key_hash, &ct, challenger_pq_id, legacy).expect("answered");
    let env = seal(&mut m2, &m1, &proof);
    assert!(receive(&mut m1, &env).await.is_none());
    assert_eq!(m1.session_proven(&p), Some(true));
    assert_eq!(m1.held_for_session_proof(), 0);
    assert_eq!(m1.acct.account_key, Some([5; 32]), "released (in arrival order: the first is adopted)");

    // From now on nothing is held on it.
    m1.acct.account_key = None;
    let third = seal(&mut m2, &m1, &key_msg(7));
    receive(&mut m1, &third).await;
    assert_eq!(m1.acct.account_key, Some([7; 32]));
}

/// A wrong proof: nothing held is acted on, the session is retired, the user is told, and
/// nothing more is accepted on it.
#[tokio::test]
async fn a_wrong_proof_fails_the_session() {
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m2, &mut m1, false);
    let env = seal(&mut m2, &m1, &key_msg(5));
    receive(&mut m1, &env).await;
    let Some(Content::PqProof { base_key_hash, mut tag }) = challenge_and_answer(&mut m1, &m2) else { panic!("no proof") };
    tag[0] ^= 1;
    m1.take_security_notices();
    let env = seal(&mut m2, &m1, &Content::PqProof { base_key_hash, tag });
    receive(&mut m1, &env).await;
    let p = m2.local().unwrap();
    assert_eq!(kinds_of(&mut m1), ["session_unconfirmed"]);
    assert_eq!(m1.held_for_session_proof(), 0);
    assert_eq!(m1.acct.account_key, None);
    assert!(!m1.store.has_session(&p), "the failed session is retired");
    // The same session again (libsignal brings the archived state back to open it): refused.
    let env = seal(&mut m2, &m1, &key_msg(9));
    receive(&mut m1, &env).await;
    assert_eq!(m1.acct.account_key, None);
    assert_eq!(m1.held_for_session_proof(), 0);
}

/// A proof made by a device that does not hold the anchored PQ key does not verify.
#[tokio::test]
async fn a_proof_from_another_pq_key_does_not_verify() {
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m2, &mut m1, false);
    send(&mut m2, &mut m1, &key_msg(5)).await;
    m2.pq.id.seed = Some([42; 32]); // not the key m1 anchored
    m1.take_security_notices();
    if let Some(proof) = challenge_and_answer(&mut m1, &m2) {
        send(&mut m2, &mut m1, &proof).await;
        assert_eq!(kinds_of(&mut m1), ["session_unconfirmed"]);
    }
    assert_eq!(m1.acct.account_key, None);
    assert_ne!(m1.session_proven(&m2.local().unwrap()), Some(true));
}

/// A peer with no anchored PQ key (an older app): its sessions are classical, as before.
#[tokio::test]
async fn a_peer_without_a_pq_key_is_not_held() {
    let (_ca, mut m1, mut m2) = pair(false);
    initiate(&mut m2, &mut m1, false);
    let env = seal(&mut m2, &m1, &key_msg(5));
    receive(&mut m1, &env).await;
    assert_eq!(m1.acct.account_key, Some([5; 32]));
    assert_eq!(m1.held_for_session_proof(), 0);
    assert!(kinds_of(&mut m1).is_empty());
}

/// Session proofs off (as an older build): nothing held, nothing challenged.
#[tokio::test]
async fn an_older_build_is_not_held_or_challenged() {
    let (_ca, mut m1, mut m2) = pair(true);
    m1.set_session_proofs_off_for_test(true);
    initiate(&mut m2, &mut m1, false);
    let env = seal(&mut m2, &m1, &key_msg(5));
    receive(&mut m1, &env).await;
    assert_eq!(m1.acct.account_key, Some([5; 32]));
    assert!(m1.spq_proof_for(&m2.local().unwrap(), None, [0; 32], &[], [0; 32], false).is_none());
}

/// The initiator: a co-signed bundle proves the responder. A session that is not proven (here:
/// set up on a bundle that was not co-signed, which `pq_check_bundle_full` now refuses for an
/// anchored peer) carries nothing but a challenge or a proof: it is retired before a send, and a
/// send on it is refused.
#[tokio::test]
async fn content_goes_out_only_on_a_proven_session() {
    let (_ca, mut m1, mut m2) = pair(true);
    let p = m2.local().unwrap();
    initiate(&mut m1, &mut m2, true);
    assert_eq!(m1.session_proven(&p), Some(true));
    assert!(m1.spq_may_send(&p).is_ok());

    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m1, &mut m2, false);
    assert_eq!(m1.session_proven(&p), Some(false));
    assert!(matches!(m1.spq_may_send(&p), Err(EngineError::Protocol(spq::SESSION_UNCONFIRMED))), "content on a pending session waits");
    assert!(m1.session_confirming_with("me"), "a queued send keeps waiting for it");
    // A challenge or a proof may go, on the session it names; nothing else, even while one is
    // being sent (or after a send of one was given up half way).
    let b = base(&m1, &m2);
    m1.spq.control_on = Some((p.clone(), b.clone()));
    let names = |b: &[u8]| Content::PqProof { base_key_hash: sha2::Sha256::digest(b).into(), tag: vec![] }.encode().unwrap();
    assert_eq!(m1.spq_control_for(&p, &names(&b)), Some(b.clone()));
    assert_eq!(m1.spq_control_for(&p, &names(b"another")), None);
    assert_eq!(m1.spq_control_for(&m1.local().unwrap(), &names(&b)), None);
    assert_eq!(m1.spq_control_for(&p, &key_msg(1).encode().unwrap()), None);
    assert!(m1.spq_may_send(&p).is_err());
    assert!(m1.store.has_session(&p), "kept while a control message is sent");
    m1.spq.control_on = None;
    // The peer confirms on it: then content may go.
    let env = seal(&mut m1, &m2, &key_msg(1));
    receive(&mut m2, &env).await;
    let Some(proof) = challenge_and_answer(&mut m1, &m2) else { panic!("no proof") };
    take_proof(&mut m1, &m2, proof).await;
    assert_eq!(m1.session_proven(&p), Some(true));
    assert!(m1.spq_may_send(&p).is_ok());
    assert!(!m1.session_confirming_with("me"), "proven: the queued send goes");
    // A session that failed its proof: refused for good, not waited on.
    let b = base(&m1, &m2);
    m1.spq.p.sessions.get_mut(&p.name().unwrap()).unwrap().iter_mut().find(|r| r.base_key == b).unwrap().standing = Standing::Failed;
    assert!(matches!(m1.spq_may_send(&p), Err(EngineError::Protocol(spq::SESSION_FAILED))));
    assert!(!m1.session_confirming_with("me"));

    // Pending and not yet answered: retired before the send.
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m1, &mut m2, false);
    m1.spq_before_send(&p);
    assert!(!m1.store.has_session(&p));

    // A classical session (the peer had no PQ key when it was set up) is used until the peer's
    // key is anchored here; then it is retired before a send too.
    let (_ca, mut m1, mut m2) = pair(false);
    initiate(&mut m1, &mut m2, false);
    m1.spq_before_send(&p);
    assert!(m1.store.has_session(&p) && m1.spq_may_send(&p).is_ok());
    let (i2, k2) = (m2.store.identity_key(), m2.pq_public().unwrap());
    m1.pq_note_linking("me", &i2);
    let _ = m1.pq_anchor_key("me", &i2, &k2, pq::AnchorSource::Session, 0);
    assert!(m1.spq_may_send(&p).is_err());
    m1.spq_before_send(&p);
    assert!(!m1.store.has_session(&p));
}

/// A proof is taken only on the session it names: arriving on another session (or with none)
/// it neither confirms nor fails anything.
#[tokio::test]
async fn a_proof_on_another_session_neither_confirms_nor_fails() {
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m2, &mut m1, false);
    send(&mut m2, &mut m1, &key_msg(5)).await;
    let Some(Content::PqProof { base_key_hash, tag }) = challenge_and_answer(&mut m1, &m2) else { panic!("no proof") };
    let (p, local) = (m2.local().unwrap(), m1.local().unwrap());
    m1.take_security_notices();
    let mut bad = tag.clone();
    bad[0] ^= 1;
    for (carrier, t) in [(Some(b"another session".as_slice()), &bad), (None, &bad), (Some(b"another session".as_slice()), &tag)] {
        m1.on_pq_proof(&local, &p, carrier, base_key_hash, t.clone()).await;
        assert_eq!(m1.session_proven(&p), Some(false));
        assert_eq!(m1.held_for_session_proof(), 1);
        assert!(kinds_of(&mut m1).is_empty());
        assert!(m1.store.has_session(&p));
    }
    // Through the engine: a bad proof carried on ANOTHER session (a second session m2 sets up)
    // does not fail the first.
    initiate(&mut m2, &mut m1, false);
    send(&mut m2, &mut m1, &Content::PqProof { base_key_hash, tag: bad }).await;
    let first = m1.spq.p.sessions[&p.name().unwrap()].iter().find(|r| <sha2::Sha256 as sha2::Digest>::digest(&r.base_key).as_slice() == base_key_hash.as_slice()).unwrap().standing;
    assert_eq!(first, Standing::Pending);
}

/// Nothing is sent on a session the peer started and has not proven: it is retired first, so
/// the send sets up a fresh one from the peer's co-signed bundle.
#[tokio::test]
async fn nothing_is_sent_on_an_unproven_session_the_peer_started() {
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m2, &mut m1, false);
    let env = seal(&mut m2, &m1, &key_msg(5));
    receive(&mut m1, &env).await;
    let p = m2.local().unwrap();
    assert!(m1.store.has_session(&p));
    m1.spq_before_send(&p);
    assert!(!m1.store.has_session(&p));
}

/// A recorded unproven session `base` of `peer`, recorded at `at`.
fn pending(e: &mut Engine, peer: &DeviceAddress, base: &[u8], at: i64) {
    let mut rec = spq::SessionRec::legacy(base.to_vec(), Standing::Pending);
    rec.at = at;
    e.spq.p.sessions.entry(peer.name().unwrap()).or_default().push(rec);
}

/// Hold budget: each peer account has its own share, each session its own part of it. Past
/// either only the new message is refused: nothing held is evicted, no session is failed for
/// it, and other peers are not affected.
#[tokio::test]
async fn each_account_has_its_own_hold_share_and_a_full_share_refuses_only_the_message() {
    let mut e = engine("me", "m1");
    let bob = addr("bob", "b1");
    pending(&mut e, &bob, b"bob", 99);
    // Alice's account: as many unproven sessions as it takes to fill its share.
    let sessions = spq::MAX_HELD_PER_PEER / spq::MAX_HELD_PER_SESSION + 1;
    let devices: Vec<DeviceAddress> = (0..sessions).map(|i| addr("alice", &format!("a{i}"))).collect();
    for (i, d) in devices.iter().enumerate() {
        pending(&mut e, d, &[i as u8; 4], i as i64);
    }
    let mut held = 0;
    for (i, d) in devices.iter().enumerate() {
        for j in 0..spq::MAX_HELD_PER_SESSION {
            if e.spq_hold(d, &[i as u8; 4], &[j as u8; 8], 0) == Admit::Held {
                held += 1;
            }
        }
    }
    assert_eq!(held, spq::MAX_HELD_PER_PEER, "the account's share, and no more");
    let last = devices.last().unwrap();
    assert_eq!(e.spq.p.held.iter().filter(|h| &h.peer == last).count(), 0, "nothing was evicted to make room");
    for d in &devices {
        assert_eq!(e.spq.p.sessions[&d.name().unwrap()][0].standing, Standing::Pending, "no session is failed for a full share");
    }
    assert_eq!(kinds_of(&mut e).iter().filter(|k| *k == "session_hold_full").count(), 1, "told once");
    // Another peer is unaffected.
    assert_eq!(e.spq_hold(&bob, b"bob", &[2; 8], 0), Admit::Held);
    // By size too.
    let mut e = engine("me", "m1");
    pending(&mut e, &bob, b"bob", 1);
    assert_eq!(e.spq_hold(&bob, b"bob", &vec![0; spq::MAX_HELD_BYTES_PER_PEER + 1], 0), Admit::Refused);
    assert_eq!(kinds_of(&mut e), ["session_hold_full"]);
}

/// An unproven session that holds content fails after the (short) deadline: what it holds is
/// dropped, the room is free again, and the user is told.
#[tokio::test]
async fn an_unanswered_session_fails_after_the_deadline_and_frees_its_share() {
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m2, &mut m1, false);
    send(&mut m2, &mut m1, &key_msg(5)).await;
    assert_eq!(m1.held_for_session_proof(), 1);
    m1.spq_maintain().await;
    assert_eq!(m1.held_for_session_proof(), 1, "not yet");
    let past = now_ms() as i64 - spq::PENDING_FAIL_MS - 1;
    for r in m1.spq.p.sessions.values_mut().flatten() {
        r.at = past;
    }
    m1.take_security_notices();
    m1.spq_maintain().await;
    assert_eq!(m1.held_for_session_proof(), 0);
    assert_eq!(m1.session_proven(&m2.local().unwrap()), None, "retired");
    assert!(kinds_of(&mut m1).contains(&"session_unconfirmed".to_string()));
    assert_eq!(m1.acct.account_key, None);
}

/// Sessions that existed before this build ran are grandfathered: delivered (and challenged)
/// until the grace period ends or the app is updated again; then held like any unproven one.
#[tokio::test]
async fn grandfathered_sessions_are_held_after_the_grace_period() {
    let (_ca, mut m1, mut m2) = pair(true);
    m1.set_session_proofs_off_for_test(true);
    m2.set_session_proofs_off_for_test(true);
    initiate(&mut m2, &mut m1, false);
    send(&mut m2, &mut m1, &key_msg(1)).await;
    m1.acct.account_key = None;
    // Both update: what exists is grandfathered.
    for e in [&mut m1, &mut m2] {
        e.set_session_proofs_off_for_test(false);
        e.spq = SessionPqState::default();
        e.spq_initialize();
    }
    let rec = &m1.spq.p.sessions[&m2.local().unwrap().name().unwrap()][0];
    assert!(matches!((rec.role, rec.standing), (Role::Legacy, Standing::Grandfathered { .. })));
    send(&mut m2, &mut m1, &key_msg(2)).await;
    assert_eq!(m1.acct.account_key, Some([2; 32]), "delivered during the grace period");
    m1.acct.account_key = None;

    // Another app version: the grace period is over.
    m1.spq.p.grandfathered_by = "0.0.0-older".into();
    send(&mut m2, &mut m1, &key_msg(3)).await;
    assert_eq!(m1.acct.account_key, None);
    assert_eq!(m1.held_for_session_proof(), 1);
    // Both sides hold it as legacy: the proof is in the legacy form, and releases it.
    let Some(proof) = challenge_and_answer(&mut m1, &m2) else { panic!("no proof") };
    send(&mut m2, &mut m1, &proof).await;
    assert_eq!(m1.acct.account_key, Some([3; 32]));
    assert_eq!(m1.session_proven(&m2.local().unwrap()), Some(true));
}

/// One side updated first and started the session (it holds it as initiator); the other holds
/// it as grandfathered. Each can confirm the other.
#[tokio::test]
async fn a_session_from_before_one_sides_update_is_confirmed_both_ways() {
    let (_ca, mut m1, mut m2) = pair(true);
    m1.set_session_proofs_off_for_test(true);
    initiate(&mut m2, &mut m1, false); // m2 (updated) starts it: initiator, pending
    send(&mut m2, &mut m1, &key_msg(1)).await;
    m1.set_session_proofs_off_for_test(false);
    m1.spq = SessionPqState::default();
    m1.spq_initialize();
    // The legacy side challenges; the initiator answers in the legacy form.
    let Some(proof) = challenge_and_answer(&mut m1, &m2) else { panic!("no proof") };
    take_proof(&mut m1, &m2, proof).await;
    assert_eq!(m1.session_proven(&m2.local().unwrap()), Some(true));
    // The initiator challenges; the legacy side answers in the legacy form, which the initiator
    // takes (it made the base key).
    let Some(proof) = challenge_and_answer(&mut m2, &m1) else { panic!("no proof") };
    take_proof(&mut m2, &m1, proof).await;
    assert_eq!(m2.session_proven(&m1.local().unwrap()), Some(true));
}

/// The persisted section: round trip; an unreadable one is kept byte for byte, reported, never
/// defaulted, and repaired only by the user's reset.
#[tokio::test]
async fn the_section_round_trips_and_fails_closed() {
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m2, &mut m1, false);
    send(&mut m2, &mut m1, &key_msg(5)).await;
    let bytes = m1.spq.export();
    let back = SessionPqState::import(Some(&bytes));
    assert!(back.raw.is_none());
    assert_eq!(back.p.held.len(), 1);
    assert_eq!(back.export(), bytes);

    for bad in [b"SKSP\x02rest".to_vec(), b"XXXX\x01".to_vec(), { let mut b = bytes.clone(); b.truncate(bytes.len() - 3); b }] {
        let st = SessionPqState::import(Some(&bad));
        assert_eq!(st.raw.as_deref(), Some(bad.as_slice()));
        assert_eq!(st.export(), bad, "written back as it was");
    }

    // Through the engine state: kept as it was; reported; nothing from an anchored peer is
    // delivered and no challenge is answered; the user's reset repairs.
    m1.spq.raw = Some(b"SKSP\x09later".to_vec());
    let state = m1.export_state();
    let mut e = engine("me", "m1");
    e.load_state(&state);
    assert_eq!(e.spq.raw.as_deref(), Some(b"SKSP\x09later".as_slice()));
    assert!(e.pq_status().unreadable);
    assert!(e.spq_proof_for(&m2.local().unwrap(), None, [0; 32], &[], [0; 32], false).is_none());
    let mut again = engine("me", "m1");
    again.load_state(&e.export_state());
    assert!(again.spq.raw.is_some(), "never defaulted on a save");
    e.pq_reset_unreadable();
    assert!(!e.spq_unreadable());
    assert!(e.spq.p.initialized, "nothing is grandfathered after a repair");
}

/// A state written before session proofs (no section): the sessions in it are grandfathered;
/// a new device's state grandfathers nothing.
#[tokio::test]
async fn an_older_state_grandfathers_its_sessions() {
    let (_ca, mut m1, mut m2) = pair(true);
    initiate(&mut m2, &mut m1, false);
    m1.set_session_proofs_off_for_test(true);
    send(&mut m2, &mut m1, &key_msg(5)).await;
    m1.spq = SessionPqState::default(); // as an older build: no records, no section
    let state = m1.export_state();
    let mut e = engine("me", "m1");
    e.load_state(&state);
    let recs = &e.spq.p.sessions[&m2.local().unwrap().name().unwrap()];
    assert!(matches!(recs[0].standing, Standing::Grandfathered { .. }));
    assert!(engine("me", "m9").spq.p.initialized);
}

/// One unproven session cannot use its account's whole share: each has its own part of it.
/// Past it only the message is refused; the session stays pending and is released by its proof.
#[tokio::test]
async fn each_session_has_its_own_part_of_the_account_share() {
    let mut e = engine("me", "m1");
    let (a1, a2) = (addr("alice", "a1"), addr("alice", "a2"));
    pending(&mut e, &a1, b"first", 1);
    pending(&mut e, &a2, b"second", 2);
    for i in 0..spq::MAX_HELD_PER_SESSION {
        assert_eq!(e.spq_hold(&a1, b"first", &[i as u8; 8], 0), Admit::Held);
    }
    assert_eq!(e.spq_hold(&a1, b"first", &[0xff; 8], 0), Admit::Refused, "the session's part is used up");
    assert_eq!(e.spq.p.sessions[&a1.name().unwrap()][0].standing, Standing::Pending);
    // Another session of the same account still has room.
    assert_eq!(e.spq_hold(&a2, b"second", &[1; 8], 0), Admit::Held);
    // By size too.
    assert_eq!(e.spq_hold(&a2, b"second", &vec![0; spq::MAX_HELD_BYTES_PER_SESSION], 0), Admit::Refused);
}

/// Deliver everything `from` would send about the session `b` as a control message: sealed on
/// that session, whichever is current.
fn seal_on(from: &mut Engine, to: &Engine, b: &[u8], content: &Content) -> Vec<u8> {
    let cert = from.cert.clone().unwrap().0;
    from.store.sealed_encrypt_on(&to.local().unwrap(), b, &to.store.identity_key(), &cert, &content.encode().unwrap()).unwrap()
}

/// A challenge and its proof for the session `b`, both travelling on it through the engines.
async fn confirm_on(challenger: &mut Engine, prover: &mut Engine, b: &[u8]) {
    let (p, c) = (prover.local().unwrap(), challenger.local().unwrap());
    let (challenge, out) = challenger.spq_challenge_content(&p, b).expect("a challenge for a kept session");
    challenger.spq_record_challenge(&p, b, out);
    let env = seal_on(challenger, prover, b, &challenge);
    let opened = open(prover, &env);
    assert_eq!(opened.base_key.as_deref(), Some(b), "the challenge is seen on its own session");
    let Some(Content::PqChallenge { base_key_hash, ct, challenger_pq_id, legacy }) = Content::decode(&opened.plaintext) else { panic!("not a challenge") };
    let proof = prover.spq_proof_for(&c, opened.base_key.as_deref(), base_key_hash, &ct, challenger_pq_id, legacy).expect("answered");
    let env = seal_on(prover, challenger, b, &proof);
    assert!(receive(challenger, &env).await.is_none());
}

/// Opened by the store alone (no engine handling).
fn open(to: &mut Engine, env: &[u8]) -> skwod_crypto::SealedMessage {
    let local = to.local().unwrap();
    let root = to.trust_root.clone().unwrap();
    let opened = to.store.sealed_open(&local, &root, now_ms(), env).unwrap();
    let pin = to.pinned_identity(&opened.sender).unwrap();
    to.store.sealed_decrypt_opened(&local, &opened, &pin).unwrap()
}

/// The message lost for good before build 79: the challenger retired the unproven session (it
/// had something to send) before the proof came. The proof arrives on the retired session, and
/// releases what was held.
#[tokio::test]
async fn a_proof_on_a_session_retired_since_releases_what_it_held() {
    let (_ca, mut m1, mut m2) = pair(true);
    let p = m2.local().unwrap();
    initiate(&mut m2, &mut m1, true);
    send(&mut m2, &mut m1, &key_msg(5)).await;
    let first = base(&m1, &m2);
    assert_eq!(m1.held_for_session_proof(), 1);
    // m1 sends something of its own: the unproven session is retired, a fresh one is current.
    m1.spq_before_send(&p);
    initiate(&mut m1, &mut m2, true);
    let second = base(&m1, &m2);
    assert_ne!(first, second);
    confirm_on(&mut m1, &mut m2, &first).await;
    assert_eq!(m1.held_for_session_proof(), 0, "released");
    assert_eq!(base(&m1, &m2), second, "the current session stays current");
}

/// Both sides start a session at once: each device keeps one of the two as current and the other
/// archived. What comes on the unproven one is held wherever it landed (never taken as having
/// come on the proven current one), and it is confirmed there.
#[tokio::test]
async fn both_starting_at_once_holds_and_confirms_the_peers_session_wherever_it_landed() {
    let (mut archived, mut current) = (0, 0);
    for _ in 0..24 {
        let (_ca, mut m1, mut m2) = pair(true);
        initiate(&mut m1, &mut m2, true);
        initiate(&mut m2, &mut m1, true);
        let (own, theirs) = (base(&m1, &m2), base(&m2, &m1));
        send(&mut m2, &mut m1, &key_msg(5)).await;
        assert_eq!(m1.held_for_session_proof(), 1, "held: the session it came on is not proven");
        if base(&m1, &m2) == own { archived += 1 } else { current += 1 }
        confirm_on(&mut m1, &mut m2, &theirs).await;
        assert_eq!(m1.held_for_session_proof(), 0, "released");
    }
    assert!(archived > 0 && current > 0, "both outcomes of the tie were seen: {archived}/{current}");
}

/// A key announcement counts by the session it came on, not by the current one.
#[tokio::test]
async fn an_announcement_is_graded_by_the_session_it_came_on() {
    let (_ca, mut m1, mut m2) = pair(true);
    let p = m2.local().unwrap();
    initiate(&mut m1, &mut m2, true);
    m1.pq_note_initiated(&p);
    let own = base(&m1, &m2);
    m1.spq.arrived_on = Some(own);
    assert_eq!(m1.pq_session_grade(&p), pq::AnchorSource::Session);
    for other in [Some(b"another".to_vec()), None] {
        m1.spq.arrived_on = other;
        assert_eq!(m1.pq_session_grade(&p), pq::AnchorSource::Directory);
    }
}

/// A record outlives its session only as a name: a NEW session under the same base key (which
/// the one who starts it chooses) is not the proven one, and is held like any other.
#[tokio::test]
async fn a_new_session_under_a_proven_base_key_is_not_proven() {
    let (_ca, mut m1, mut m2) = pair(true);
    let p = m2.local().unwrap();
    initiate(&mut m2, &mut m1, true);
    let b = base(&m2, &m1);
    // What m1 would hold had an earlier session by that name been proven, and since dropped.
    let name = p.name().unwrap();
    m1.spq.p.sessions.entry(name.clone()).or_default().push(spq::SessionRec::legacy(b.clone(), Standing::Proven));
    m1.spq.p.held.push(spq::Held { peer: p.clone(), base_key_hash: sha2::Sha256::digest(&b).into(), plaintext: key_msg(9).encode().unwrap(), received_at: now_ms() as i64 });
    m1.pq.id.pre_pq_sessions.insert(name.clone(), b.clone());
    m1.pq.id.initiated.insert(name, b.clone());
    send(&mut m2, &mut m1, &key_msg(5)).await;
    assert_eq!(m1.acct.account_key, None, "acted on because of another session's proof");
    assert_eq!(m1.held_for_session_proof(), 1, "what the earlier one held is gone, not released with it");
    assert_eq!(m1.session_proven(&p), Some(false));
    m1.spq.arrived_on = Some(b.clone());
    assert_eq!(m1.pq_session_grade(&p), pq::AnchorSource::Directory);
    m1.spq.arrived_on = None;
    // Its own proof counts, and stays counted for what follows on it (still PreKey messages).
    confirm_on(&mut m1, &mut m2, &b).await;
    assert_eq!(m1.acct.account_key, Some([5; 32]));
    m1.acct.account_key = None;
    send(&mut m2, &mut m1, &key_msg(6)).await;
    assert_eq!(m1.acct.account_key, Some([6; 32]));
}

/// A challenge that can't be sent waits before it is tried again, and one for a session of ours
/// that was retired and holds nothing is not sent at all.
#[tokio::test]
async fn challenges_that_cannot_go_wait_their_turn() {
    let (_ca, mut m1, mut m2) = pair(true);
    let p = m2.local().unwrap();
    initiate(&mut m1, &mut m2, false);
    let b = base(&m1, &m2);
    m1.spq_maintain().await; // no server here: the send fails
    assert_eq!(m1.spq.tried.len(), 1);
    let at = *m1.spq.tried.values().next().unwrap();
    m1.spq_maintain().await;
    assert_eq!(m1.spq.tried.values().copied().collect::<Vec<_>>(), [at], "not tried again at once");
    m1.spq.tried.clear();
    m1.store.archive_session(&p).unwrap();
    assert!(m1.store.keeps_session(&p, &b));
    m1.spq_maintain().await;
    assert!(m1.spq.tried.is_empty());
}
