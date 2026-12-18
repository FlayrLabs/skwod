use super::*;
use crate::link::tests::malleate;
use crate::SignalStore;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn keys_derive_from_the_seed_and_decode_strictly() {
    let a = PqSecret::from_seed([7; 32]);
    let b = PqSecret::from_seed([7; 32]);
    assert_eq!(a.public(), b.public(), "same seed, same key");
    assert_ne!(a.public(), PqSecret::generate().public());
    let pk = a.public();
    assert_eq!(pk.as_bytes().len(), PQ_PUBLIC_LEN);
    assert_eq!(PqPublic::decode(pk.as_bytes()), Some(pk.clone()));
    // Wrong version, short, long: refused.
    let mut v2 = pk.as_bytes().to_vec();
    v2[0] = 2;
    assert!(PqPublic::decode(&v2).is_none());
    assert!(PqPublic::decode(&pk.as_bytes()[..PQ_PUBLIC_LEN - 1]).is_none());
    assert!(PqPublic::decode(&[pk.as_bytes(), &[0]].concat()).is_none());
    // An ML-KEM key with an out-of-range coefficient fails FIPS 203's modulus check.
    let mut bad = pk.as_bytes().to_vec();
    for b in &mut bad[1 + DSA_PUBLIC_LEN..1 + DSA_PUBLIC_LEN + 2] {
        *b = 0xff;
    }
    assert!(PqPublic::decode(&bad).is_none());
    assert_eq!(pk.id_hex().len(), 64);
    assert_eq!(pq_fingerprint(&pk).len(), 29);
    assert!(format!("{a:?}").contains(".."), "the secret never prints");
}

#[test]
fn bind_needs_both_halves_and_names_account_and_ec_key() {
    let store = SignalStore::generate();
    let pq = PqSecret::generate();
    let ik = store.identity_key();
    let bind = store.sign_pq_bind(&pq, "u1").unwrap();
    assert_eq!(bind.len(), PQ_BIND_LEN);
    let pk = pq.public();
    assert!(pk.verify_bind("u1", &ik, &bind));
    assert!(!pk.verify_bind("u2", &ik, &bind), "another account");
    assert!(!pk.verify_bind("u1", &SignalStore::generate().identity_key(), &bind), "another EC key");
    assert!(!PqSecret::generate().public().verify_bind("u1", &ik, &bind), "another PQ key");
    // A forged EC half with a genuine PQ half, and the reverse: refused.
    let other = SignalStore::generate();
    let m = bind_message("u1", &ik, &pk);
    let mut forged_ec = bind.clone();
    forged_ec[1..65].copy_from_slice(&other.sign_pq_bind(&pq, "u1").unwrap()[1..65]);
    assert!(!pk.verify_bind("u1", &ik, &forged_ec));
    let mut forged_pq = bind.clone();
    forged_pq[65..].copy_from_slice(&PqSecret::generate().sign_with(&m, [1; 32]));
    assert!(!pk.verify_bind("u1", &ik, &forged_pq));
    // A malleated EC encoding is refused like everywhere else.
    if let Some(twin) = malleate(&bind[1..65]) {
        let mut t = bind.clone();
        t[1..65].copy_from_slice(&twin);
        assert!(!pk.verify_bind("u1", &ik, &t));
    }
    // Truncated / wrong version.
    assert!(!pk.verify_bind("u1", &ik, &bind[..PQ_BIND_LEN - 1]));
    let mut v = bind.clone();
    v[0] = 2;
    assert!(!pk.verify_bind("u1", &ik, &v));
}

/// Every row of the verdict table.
#[test]
fn hybrid_verdicts_refuse_downgrade_once_anchored() {
    let signer = SignalStore::generate();
    let pq = PqSecret::generate();
    let ik = signer.identity_key();
    let new_ik = SignalStore::generate().identity_key();
    let msg = crate::link::link_message("u1", &new_ik);
    let ec = signer.sign_link("u1", &new_ik).unwrap();
    let ec_ok = crate::link::verify_link(&ik, "u1", &new_ik, &ec);
    let pq_sig = pq.cosign(&msg, &ik);
    let anchor = pq.public();

    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, Some(&pq_sig)), Verdict::Hybrid);
    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, None), Verdict::Invalid, "EC-only from an anchored signer");
    assert_eq!(verify_hybrid(false, Some(&anchor), &msg, &ik, Some(&pq_sig)), Verdict::Invalid, "a bad EC half fails even with a good PQ half");
    assert_eq!(verify_hybrid(ec_ok, None, &msg, &ik, None), Verdict::Classical);
    assert_eq!(verify_hybrid(ec_ok, None, &msg, &ik, Some(&pq_sig)), Verdict::Classical, "a PQ half with no anchor earns nothing");
    assert_eq!(verify_hybrid(false, None, &msg, &ik, None), Verdict::Invalid);

    // A valid EC half with a PQ half from a different ML-DSA key: refused against the anchor.
    let other_pq = PqSecret::generate();
    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, Some(&other_pq.cosign(&msg, &ik))), Verdict::Invalid);
    // Key substitution: the anchored key's co-signature for another EC identity or another message.
    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, Some(&pq.cosign(&msg, &new_ik))), Verdict::Invalid);
    let other_msg = crate::link::link_message("u2", &new_ik);
    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, Some(&pq.cosign(&other_msg, &ik))), Verdict::Invalid);
    // Bent, short and long PQ signatures.
    let mut bent = pq_sig.clone();
    bent[100] ^= 1;
    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, Some(&bent)), Verdict::Invalid);
    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, Some(&pq_sig[..DSA_SIGNATURE_LEN - 1])), Verdict::Invalid);
    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, Some(&[&pq_sig[..], &[0]].concat())), Verdict::Invalid);
    assert_eq!(verify_hybrid(ec_ok, Some(&anchor), &msg, &ik, Some(&[])), Verdict::Invalid);

    assert!(Verdict::Hybrid.accepted(false) && Verdict::Classical.accepted(true));
    assert!(!Verdict::Classical.accepted(false) && !Verdict::Invalid.accepted(true));
}

#[test]
fn every_cosigned_record_type_verifies_and_is_not_interchangeable() {
    let mut s = SignalStore::generate();
    let pq = PqSecret::generate();
    let (ik, pk) = (s.identity_key(), pq.public());
    let st = crate::link::OwnerStatement {
        v: 1,
        kind: crate::link::STATEMENT_RETENTION.into(),
        server_id: "s1".into(),
        object: String::new(),
        body: crate::link::retention_body(0),
        seq: 1,
        at: 1,
        device_id: "d1".into(),
    };
    let messages = [
        crate::link::member_approval_message("s1", "m", "a", 5),
        st.message(),
        crate::link::device_op_message("delete", "u1", "d2", 9, b"x"),
        kyber_batch_message(&[3; 32], 4),
        s.generate_signed_prekey().unwrap().public,
    ];
    let sigs: Vec<Vec<u8>> = messages.iter().map(|m| pq.cosign(m, &ik)).collect();
    for (i, m) in messages.iter().enumerate() {
        for (j, sig) in sigs.iter().enumerate() {
            assert_eq!(pk.verify_cosign(m, &ik, sig), i == j, "message {i} under signature {j}");
        }
    }
}

#[test]
fn kyber_batch_paths_cover_every_leaf_and_nothing_else() {
    for n in [1usize, 2, 3, 5, 8, 13, 100] {
        let leaves: Vec<[u8; 32]> = (0..n as u32).map(|i| kyber_leaf(i + 10, &[i as u8; 40])).collect();
        let root = kyber_batch_root(&leaves).unwrap();
        for (i, leaf) in leaves.iter().enumerate() {
            let path = kyber_batch_path(&leaves, i).unwrap();
            assert!(path.len() <= 7);
            assert!(verify_kyber_batch_path(&root, n as u32, i as u32, leaf, &path), "n={n} i={i}");
            if n > 1 {
                assert!(!verify_kyber_batch_path(&root, n as u32, ((i + 1) % n) as u32, leaf, &path), "wrong index n={n} i={i}");
                let other = leaves[(i + 1) % n];
                assert!(!verify_kyber_batch_path(&root, n as u32, i as u32, &other, &path), "wrong leaf");
                let mut long = path.clone();
                long.push([0; 32]);
                assert!(!verify_kyber_batch_path(&root, n as u32, i as u32, leaf, &long), "extra hash");
            }
            assert!(!verify_kyber_batch_path(&[0; 32], n as u32, i as u32, leaf, &path), "wrong root");
        }
        assert!(kyber_batch_path(&leaves, n).is_none());
    }
    assert!(kyber_batch_root(&[]).is_none());
    assert!(!verify_kyber_batch_path(&[0; 32], 0, 0, &[0; 32], &[]));
    assert_ne!(kyber_leaf(1, b"k"), kyber_leaf(2, b"k"), "the id is bound");
}

fn transcript<'a>(base: &'a [u8], ct: &'a [u8], a: &'a PqPublic, b: &'a PqPublic, ids: &'a ([u8; 32], [u8; 32])) -> SessionTranscript<'a> {
    let _ = (a, b);
    SessionTranscript {
        alice_base_key: base,
        initiator_addr: "alice.1",
        responder_addr: "bob.1",
        initiator_ec_ik: b"alice-ik",
        responder_ec_ik: b"bob-ik",
        initiator_pq_id: &ids.0,
        responder_pq_id: &ids.1,
        ciphertext: ct,
        responder_kyber_prekey: b"bob-kyber",
    }
}

#[test]
fn session_proof_needs_the_kem_secret_and_binds_the_session() {
    let (alice, bob) = (PqSecret::generate(), PqSecret::generate());
    let (apk, bpk) = (alice.public(), bob.public());
    let ids = (apk.id(), bpk.id());
    let base = [5u8; 33];
    // Bob challenges Alice's anchored key.
    let (ct, ss_bob) = apk.challenge();
    assert_eq!(ct.len(), KEM_CIPHERTEXT_LEN);
    let ss_alice = alice.decapsulate(&ct).unwrap();
    assert_eq!(ss_alice, ss_bob);
    let t = transcript(&base, &ct, &apk, &bpk, &ids);
    let tag = SessionChallenge::proof(&ss_alice, &t);
    assert!(SessionChallenge::verify(&ss_bob, &t, &tag));

    // Someone without Alice's ML-KEM secret (her EC key does not help) gets another secret.
    let mallory = PqSecret::generate();
    let ss_m = mallory.decapsulate(&ct).unwrap();
    assert!(!SessionChallenge::verify(&ss_bob, &t, &SessionChallenge::proof(&ss_m, &t)));
    // A proof for another session (base key), address, ciphertext or prekey: refused.
    let other_base = [6u8; 33];
    assert!(!SessionChallenge::verify(&ss_bob, &transcript(&other_base, &ct, &apk, &bpk, &ids), &tag));
    let mut t2 = transcript(&base, &ct, &apk, &bpk, &ids);
    t2.initiator_addr = "mallory.1";
    assert!(!SessionChallenge::verify(&ss_bob, &t2, &tag));
    let (ct2, _) = apk.challenge();
    assert!(!SessionChallenge::verify(&ss_bob, &transcript(&base, &ct2, &apk, &bpk, &ids), &tag));
    let mut t3 = transcript(&base, &ct, &apk, &bpk, &ids);
    t3.responder_kyber_prekey = b"another-kyber";
    assert!(!SessionChallenge::verify(&ss_bob, &t3, &tag));
    // A bent ciphertext decapsulates (implicit rejection) to an unrelated secret.
    let mut bent = ct.clone();
    bent[0] ^= 1;
    assert_ne!(alice.decapsulate(&bent).unwrap(), ss_bob);
    assert!(alice.decapsulate(&ct[1..]).is_none());
    assert!(!SessionChallenge::verify(&ss_bob, &t, &tag[..31]));
    assert_eq!(base_key_hash(&base), base_key_hash(&base));
}

#[test]
fn channel_chain_confirms_only_unbroken_signed_runs() {
    let author = PqSecret::generate();
    let pk = author.public();
    let (ch, dist) = ("c1", b"dist-1".as_slice());
    let msgs: Vec<&[u8]> = vec![b"one", b"two", b"three"];
    let mut prev = CHAIN_START;
    let mut sent = Vec::new();
    for (i, m) in msgs.iter().enumerate() {
        let seq = i as u64 + 1;
        sent.push((seq, prev, *m));
        prev = chain_next(ch, dist, seq, &prev, m);
    }
    let cp = Checkpoint { channel_id: ch.into(), chain_id: dist.to_vec(), author_user_id: "u".into(), author_ec_ik: b"ik".to_vec(), seq: 3, head: prev };
    let sig = author.sign_checkpoint(&cp);
    assert!(pk.verify_checkpoint(&cp, &sig));
    assert!(!PqSecret::generate().public().verify_checkpoint(&cp, &sig), "another author");
    assert!(!pk.verify_checkpoint(&Checkpoint { seq: 2, ..cp.clone() }, &sig));
    assert!(!pk.verify_checkpoint(&Checkpoint { channel_id: "c2".into(), ..cp.clone() }, &sig));

    let mut view = ChainView::default();
    for (seq, p, m) in &sent {
        assert!(view.push(ch, dist, *seq, p, m));
    }
    assert!(!view.is_confirmed(1));
    assert!(view.confirm(&cp));
    assert!(view.is_confirmed(3) && !view.is_confirmed(4));

    // A substituted message (host or another reader) breaks the chain: its head never matches.
    let mut forged = ChainView::default();
    assert!(forged.push(ch, dist, 1, &CHAIN_START, b"one"));
    let p2 = chain_next(ch, dist, 1, &CHAIN_START, b"one");
    assert!(forged.push(ch, dist, 2, &p2, b"FORGED"));
    let p3 = chain_next(ch, dist, 2, &p2, b"FORGED");
    assert!(forged.push(ch, dist, 3, &p3, b"three"));
    assert!(!forged.confirm(&cp));
    assert!(!forged.is_confirmed(1));
    // Out of order / wrong prev / replayed seq is refused at push.
    let mut v = ChainView::default();
    assert!(!v.push(ch, dist, 2, &CHAIN_START, b"x"));
    assert!(!v.push(ch, dist, 0, &CHAIN_START, b"x"));
    assert!(v.push(ch, dist, 1, &CHAIN_START, b"x"));
    assert!(!v.push(ch, dist, 1, &CHAIN_START, b"x"));
    // Once a checkpoint confirmed up to 2, a forged message 1 is not taken (its link is gone,
    // and it would read as confirmed).
    let mut c = ChainView::default();
    assert!(c.push(ch, dist, 1, &CHAIN_START, b"one"));
    let h1 = chain_next(ch, dist, 1, &CHAIN_START, b"one");
    assert!(c.push(ch, dist, 2, &h1, b"two"));
    c.confirmed = 2;
    c.heads.retain(|s, _| *s >= 2);
    assert!(!c.push(ch, dist, 1, &CHAIN_START, b"forged"));
    assert!(!c.push(ch, dist, 2, &h1, b"forged"));
}

#[test]
fn safety_v3_covers_the_pq_keys() {
    let ec = |n: u8| vec![n; 33];
    let p1 = PqSecret::from_seed([1; 32]).public();
    let p2 = PqSecret::from_seed([2; 32]).public();
    let alice = vec![DeviceKeys { ec_identity_key: ec(1), pq: Some(p1.clone()) }];
    let bob = vec![DeviceKeys { ec_identity_key: ec(3), pq: Some(p2.clone()) }];
    let n = account_safety_number_v3("alice", &alice, "bob", &bob).unwrap();
    assert_eq!(n.len(), 60);
    assert_eq!(n, account_safety_number_v3("bob", &bob, "alice", &alice).unwrap(), "symmetric");
    // Same EC key, different PQ key (an injected PQ key): a different number.
    let swapped = vec![DeviceKeys { ec_identity_key: ec(1), pq: Some(PqSecret::generate().public()) }];
    assert_ne!(n, account_safety_number_v3("alice", &swapped, "bob", &bob).unwrap());
    // Removing the PQ key changes it too (no silent downgrade to EC-only).
    let classical = vec![DeviceKeys { ec_identity_key: ec(1), pq: None }];
    assert_ne!(n, account_safety_number_v3("alice", &classical, "bob", &bob).unwrap());
    assert!(all_post_quantum(&alice, &bob) && !all_post_quantum(&classical, &bob));
    // v3 never equals v2 for the same EC keys.
    assert_ne!(n, crate::link::account_safety_number("alice", &[ec(1)], "bob", &[ec(3)]).unwrap());
    // QR is directional.
    let (fa, fb) = account_fingerprints_v3("alice", &alice, "bob", &bob).unwrap();
    let on_alice = safety_qr_payload_v3(&fa, &fb);
    assert_eq!(safety_qr_matches_v3(&on_alice, &fb, &fa), Some(true));
    assert_eq!(safety_qr_matches_v3(&on_alice, &fa, &fb), Some(false));
    assert_eq!(safety_qr_matches_v3(&crate::link::safety_qr_payload(&fa, &fb), &fb, &fa), None, "a v2 code is not a v3 code");
    assert!(account_fingerprints_v3("alice", &[], "bob", &bob).is_none());
}

#[test]
fn code_bound_enrollment_covers_the_pq_ids() {
    let code = crate::link::generate_code();
    let (ik_new, ik_old) = (vec![1u8; 33], vec![2u8; 33]);
    let (id_new, id_old, id_evil) = ([3u8; 32], [4u8; 32], [5u8; 32]);
    let p = request_proof_v2(&code, "u", &ik_new, &id_new);
    assert!(verify_request_proof_v2(&code.to_lowercase(), "u", &ik_new, &id_new, &p));
    assert!(!verify_request_proof_v2(&code, "u", &ik_new, &id_evil, &p), "a substituted PQ key");
    assert!(!crate::link::verify_request_proof(&code, "u", &ik_new, &p), "v2 is not v1");
    let a = approval_mac_v2(&code, "u", &ik_old, &ik_new, &id_old, &id_new);
    assert!(verify_approval_mac_v2(&code, "u", &ik_old, &ik_new, &id_old, &id_new, &a));
    assert!(!verify_approval_mac_v2(&code, "u", &ik_old, &ik_new, &id_evil, &id_new, &a));
    assert!(!verify_approval_mac_v2(&code, "u", &ik_old, &ik_new, &id_old, &id_evil, &a));
    assert_ne!(pair_confirm_indices_v3(&code, "u", &ik_new, &id_new, b"n"), pair_confirm_indices_v3(&code, "u", &ik_new, &id_evil, b"n"));
    let b = bot_key_mac_v2(&code, "s", "bot", &ik_new, &id_new);
    assert!(verify_bot_key_mac_v2(&code, "s", "bot", &ik_new, &id_new, &b));
    assert!(!verify_bot_key_mac_v2(&code, "s", "bot", &ik_new, &id_evil, &b));
}

// ---- shared test vectors ----

const VECTORS: &str = include_str!("../../tests/vectors/pq-identity-v1.json");

fn vectors_now() -> serde_json::Value {
    let pq = PqSecret::from_seed([0x42; 32]);
    let pk = pq.public();
    let ec_ik = [&[0x05u8][..], &[0x11; 32]].concat();
    let msg = crate::link::member_approval_message("server-1", "member-1", "approver-1", 1_700_000_000_000);
    let cosign = pq.sign_with(&cosign_message(&msg, &ec_ik, &pk.id()), [0x24; 32]);
    let leaves: Vec<[u8; 32]> = (1..=5u32).map(|i| kyber_leaf(i, &[i as u8; 8])).collect();
    let alice = vec![DeviceKeys { ec_identity_key: ec_ik.clone(), pq: Some(pk.clone()) }];
    let bob = vec![DeviceKeys { ec_identity_key: vec![0x05; 33], pq: None }];
    let ids = ([1u8; 32], [2u8; 32]);
    let t = SessionTranscript {
        alice_base_key: &[9; 33],
        initiator_addr: "alice.1",
        responder_addr: "bob.1",
        initiator_ec_ik: &ec_ik,
        responder_ec_ik: &[0x05; 33],
        initiator_pq_id: &ids.0,
        responder_pq_id: &ids.1,
        ciphertext: &[7; KEM_CIPHERTEXT_LEN],
        responder_kyber_prekey: &[8; 10],
    };
    serde_json::json!({
        "_doc": "Hybrid post-quantum device identity (skwod-crypto src/pq.rs). Regenerate with SKWOD_WRITE_VECTORS=1 cargo test -p skwod-crypto pq::tests::shared_vectors. ML-DSA signing is hedged in production; the co-signature here uses fixed signing randomness so it is reproducible.",
        "seed_hex": hex(&[0x42; 32]),
        "pq_public_sha256": crate::sha256_hex(pk.as_bytes()),
        "pq_id_hex": pk.id_hex(),
        "pq_fingerprint": pq_fingerprint(&pk),
        "ec_identity_key_hex": hex(&ec_ik),
        "bind_message_sha256": crate::sha256_hex(&bind_message("user-1", &ec_ik, &pk)),
        "cosign": {
            "message_hex": hex(&msg),
            "cosign_message_sha256": crate::sha256_hex(&cosign_message(&msg, &ec_ik, &pk.id())),
            "signing_randomness_hex": hex(&[0x24; 32]),
            "signature_sha256": crate::sha256_hex(&cosign),
        },
        "kyber_batch": {
            "leaves_hex": leaves.iter().map(|l| hex(l)).collect::<Vec<_>>(),
            "root_hex": hex(&kyber_batch_root(&leaves).unwrap()),
            "path_of_3_hex": kyber_batch_path(&leaves, 3).unwrap().iter().map(|l| hex(l)).collect::<Vec<_>>(),
        },
        "session_proof": { "shared_secret_hex": hex(&[3; 32]), "tag_hex": hex(&SessionChallenge::proof(&[3; 32], &t)) },
        "chain": { "h1_hex": hex(&chain_next("c1", b"d1", 1, &CHAIN_START, b"hello")) },
        "safety_number_v3": account_safety_number_v3("alice", &alice, "bob", &bob).unwrap(),
        "link": {
            "code": "ABCD-EFGH-JKMN-PQRS",
            "request_proof_v2_hex": hex(&request_proof_v2("ABCD-EFGH-JKMN-PQRS", "user-1", &ec_ik, &pk.id())),
            "pair_confirm_v3": pair_confirm_indices_v3("ABCD-EFGH-JKMN-PQRS", "user-1", &ec_ik, &pk.id(), &[1; 16]).to_vec(),
        },
    })
}

#[test]
fn shared_vectors() {
    let now = vectors_now();
    let text = serde_json::to_string_pretty(&now).unwrap() + "\n";
    if std::env::var_os("SKWOD_WRITE_VECTORS").is_some() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        std::fs::write(dir.join("tests/vectors/pq-identity-v1.json"), &text).unwrap();
        let apps = dir.join("../../apps/shared-test-vectors");
        if apps.is_dir() {
            std::fs::write(apps.join("pq-identity-v1.json"), &text).unwrap();
        }
        return;
    }
    let stored: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(stored, now, "pq vectors changed: a wire-format change needs a new version, not new vectors");
    // The stored co-signature randomness reproduces the signature, and it verifies.
    let pq = PqSecret::from_seed([0x42; 32]);
    let ec_ik = [&[0x05u8][..], &[0x11; 32]].concat();
    let msg = crate::link::member_approval_message("server-1", "member-1", "approver-1", 1_700_000_000_000);
    let sig = pq.sign_with(&cosign_message(&msg, &ec_ik, &pq.public().id()), [0x24; 32]);
    assert!(pq.public().verify_cosign(&msg, &ec_ik, &sig));
}
