//! Hybrid post-quantum device identity (docs/SECURITY.md, "Post-quantum device identity").
//!
//! Each device holds, next to its libsignal identity key, a **PQ identity** derived from one
//! 32-byte seed that never leaves the device (except inside its own key backup):
//!
//! - an **ML-DSA-65** signing key (FIPS 204), the partner of the identity key's XEdDSA
//!   signatures: every authorization the identity key signs can carry an ML-DSA twin
//!   ([`cosign`]), and once a peer's PQ key is anchored a signature counts only when BOTH verify
//!   ([`verify_hybrid`]);
//! - an **ML-KEM-1024** key (FIPS 203) used for the deniable session proof ([`SessionChallenge`]):
//!   a device proves it is the one that started a session by opening a challenge encapsulated to
//!   this key, not by signing anything.
//!
//! An EC signature alone never introduces a PQ key: how a key becomes trusted ("anchored") is the
//! engine's business and is documented there. This module only provides the primitives and
//! the encodings, with strict lengths and explicit version bytes.
//!
//! Primitives: `libcrux-ml-dsa` and `libcrux-ml-kem` (the formally verified libcrux family that
//! libsignal itself uses for ML-KEM), always through their **portable** implementations, so every
//! target runs the same verified code; HKDF/HMAC/SHA-2 from RustCrypto.

use hmac::{Hmac, Mac};
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use libcrux_ml_kem::mlkem1024;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::link::{framed, mac, mac_ok};

/// Version byte of [`PqPublic`] and of every PQ blob this build writes.
pub const PQ_V1: u8 = 1;
/// ML-DSA-65 verification key length.
pub const DSA_PUBLIC_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const DSA_SIGNATURE_LEN: usize = 3309;
/// ML-KEM-1024 public key length.
pub const KEM_PUBLIC_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext length.
pub const KEM_CIPHERTEXT_LEN: usize = 1568;
/// Encoded [`PqPublic`]: version byte, ML-DSA key, ML-KEM key.
pub const PQ_PUBLIC_LEN: usize = 1 + DSA_PUBLIC_LEN + KEM_PUBLIC_LEN;
/// Encoded self-binding: version byte, XEdDSA signature, ML-DSA signature.
pub const PQ_BIND_LEN: usize = 1 + 64 + DSA_SIGNATURE_LEN;

const _: () = assert!(MLDSA65VerificationKey::len() == DSA_PUBLIC_LEN);
const _: () = assert!(MLDSA65Signature::len() == DSA_SIGNATURE_LEN);

/// ML-DSA context string for every signature Skwod makes (FIPS 204 domain separation).
const DSA_CONTEXT: &[u8] = b"skwod";
const SEED_SALT: &[u8] = b"skwod-pq-identity-v1";
const PQ_ID_TAG: &[u8] = b"skwod-pq-id-v1";
const BIND_TAG: &[u8] = b"skwod-pq-bind-v1";
const COSIGN_TAG: &[u8] = b"skwod-cosign-v1";
const KYBER_LEAF_TAG: &[u8] = b"skwod-kyber-leaf-v1";
const KYBER_NODE_TAG: &[u8] = b"skwod-kyber-node-v1";
const KYBER_BATCH_TAG: &[u8] = b"skwod-kyber-batch-v1";
const SESSION_KEY_INFO: &[u8] = b"skwod-pq-session-v1";
const SESSION_PROOF_TAG: &[u8] = b"skwod-pq-session-proof-v1";
const CHAIN_TAG: &[u8] = b"skwod-chan-chain-v1";
const CHECKPOINT_TAG: &[u8] = b"skwod-chan-checkpoint-v1";
const ACCOUNT_FP_V3_TAG: &[u8] = b"skwod-account-fingerprint-v3";
const ACCOUNT_FP_ITERATIONS: usize = 5200;
const REQUEST_V2_TAG: &[u8] = b"skwod-link-request-v2";
const APPROVAL_V2_TAG: &[u8] = b"skwod-link-approval-v2";
const CONFIRM_V3_TAG: &[u8] = b"skwod-pair-confirm-v3";
const BOT_KEY_V2_TAG: &[u8] = b"skwod-bot-key-v2";
const PQ_FP_TAG: &[u8] = b"skwod-pq-fingerprint-v1";

/// Prefix of a v3 safety-number QR payload (covers the PQ keys).
pub const SAFETY_QR_PREFIX_V3: &str = "skwod-safety:3:";

fn hkdf<const N: usize>(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    hkdf::Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut out).expect("valid HKDF-SHA256 output length");
    out
}

// ---- the device's secret ----

/// A device's PQ identity secret: the 32-byte seed both key pairs derive from. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PqSecret {
    seed: [u8; 32],
}

impl std::fmt::Debug for PqSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PqSecret(..)")
    }
}

impl PqSecret {
    /// A fresh identity from the OS CSPRNG.
    pub fn generate() -> Self {
        Self { seed: crate::random_bytes() }
    }

    /// The identity a stored seed stands for.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// The seed, for the device's encrypted state and its key backup only.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    fn dsa_keys(&self) -> ml_dsa_65::MLDSA65KeyPair {
        let mut rand = hkdf::<32>(&self.seed, SEED_SALT, b"ml-dsa-65 keygen");
        let kp = ml_dsa_65::portable::generate_key_pair(rand);
        rand.zeroize();
        kp
    }

    fn kem_keys(&self) -> mlkem1024::MlKem1024KeyPair {
        let mut rand = hkdf::<64>(&self.seed, SEED_SALT, b"ml-kem-1024 keygen");
        let kp = mlkem1024::portable::generate_key_pair(rand);
        rand.zeroize();
        kp
    }

    /// The public half, as published and pinned.
    pub fn public(&self) -> PqPublic {
        let mut bytes = Vec::with_capacity(PQ_PUBLIC_LEN);
        bytes.push(PQ_V1);
        bytes.extend_from_slice(self.dsa_keys().verification_key.as_slice());
        bytes.extend_from_slice(self.kem_keys().public_key().as_slice());
        PqPublic { bytes }
    }

    /// Raw ML-DSA-65 signature (hedged: fresh randomness each time).
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_with(message, crate::random_bytes())
    }

    /// ML-DSA-65 with caller-chosen signing randomness. Only for reproducible test vectors;
    /// every real signature uses [`Self::sign`].
    #[doc(hidden)]
    pub fn sign_with(&self, message: &[u8], randomness: [u8; 32]) -> Vec<u8> {
        let mut kp = self.dsa_keys();
        let sig = ml_dsa_65::portable::sign(&kp.signing_key, message, DSA_CONTEXT, randomness);
        kp.signing_key.as_mut_slice().zeroize();
        sig.expect("a context of 5 bytes is always accepted").as_slice().to_vec()
    }

    /// The co-signature of an EC-signed `message` ([`cosign_message`]).
    pub fn cosign(&self, message: &[u8], ec_identity_key: &[u8]) -> Vec<u8> {
        self.sign(&cosign_message(message, ec_identity_key, &self.public().id()))
    }

    /// The PQ half of [`bind_message`].
    pub fn sign_bind(&self, user_id: &str, ec_identity_key: &[u8]) -> Vec<u8> {
        self.sign(&bind_message(user_id, ec_identity_key, &self.public()))
    }

    /// Sign a channel checkpoint ([`checkpoint_message`]).
    pub fn sign_checkpoint(&self, checkpoint: &Checkpoint) -> Vec<u8> {
        self.sign(&checkpoint.message())
    }

    /// Open a session challenge sent to this device's ML-KEM key: the 32-byte shared secret, or
    /// `None` for a ciphertext of the wrong length. (ML-KEM rejects implicitly: a bent ciphertext
    /// yields an unrelated secret, so the proof made from it fails at the other side.)
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Option<[u8; 32]> {
        let ct: [u8; KEM_CIPHERTEXT_LEN] = ciphertext.try_into().ok()?;
        let kp = self.kem_keys();
        Some(mlkem1024::portable::decapsulate(kp.private_key(), &ct.into()))
    }
}

// ---- the public half ----

/// A device's published PQ identity: `0x01 ‖ ML-DSA-65 key ‖ ML-KEM-1024 key`. Only the exact
/// length and version are accepted.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PqPublic {
    bytes: Vec<u8>,
}

impl std::fmt::Debug for PqPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PqPublic({})", &self.id_hex()[..16])
    }
}

impl PqPublic {
    /// Parse an encoded key: version 1, exact length, and an ML-KEM key that passes FIPS 203's
    /// modulus check.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PQ_PUBLIC_LEN || bytes[0] != PQ_V1 {
            return None;
        }
        let kem: [u8; KEM_PUBLIC_LEN] = bytes[1 + DSA_PUBLIC_LEN..].try_into().ok()?;
        mlkem1024::portable::validate_public_key(&kem.into()).then(|| Self { bytes: bytes.to_vec() })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn dsa(&self) -> MLDSA65VerificationKey {
        MLDSA65VerificationKey::new(self.bytes[1..1 + DSA_PUBLIC_LEN].try_into().expect("length checked at decode"))
    }

    fn kem(&self) -> mlkem1024::MlKem1024PublicKey {
        let k: [u8; KEM_PUBLIC_LEN] = self.bytes[1 + DSA_PUBLIC_LEN..].try_into().expect("length checked at decode");
        k.into()
    }

    /// What names this key in listings, QR codes and logs: SHA-256 over the tagged key.
    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(framed(PQ_ID_TAG, &[&self.bytes])).into()
    }

    pub fn id_hex(&self) -> String {
        self.id().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Raw ML-DSA-65 verification (exact signature length first).
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(sig) = <[u8; DSA_SIGNATURE_LEN]>::try_from(signature) else { return false };
        ml_dsa_65::portable::verify(&self.dsa(), message, DSA_CONTEXT, &MLDSA65Signature::new(sig)).is_ok()
    }

    /// Is `pq_signature` this key's co-signature of `message` for the device `ec_identity_key`?
    pub fn verify_cosign(&self, message: &[u8], ec_identity_key: &[u8], pq_signature: &[u8]) -> bool {
        self.verify(&cosign_message(message, ec_identity_key, &self.id()), pq_signature)
    }

    /// Is `signature` this key's signature over `checkpoint`?
    pub fn verify_checkpoint(&self, checkpoint: &Checkpoint, signature: &[u8]) -> bool {
        self.verify(&checkpoint.message(), signature)
    }

    /// Verify a self-binding ([`bind_message`]): BOTH halves, the XEdDSA one under
    /// `ec_identity_key` (canonical encoding only) and the ML-DSA one under this key.
    pub fn verify_bind(&self, user_id: &str, ec_identity_key: &[u8], bind: &[u8]) -> bool {
        if bind.len() != PQ_BIND_LEN || bind[0] != PQ_V1 {
            return false;
        }
        let (ec_sig, pq_sig) = bind[1..].split_at(64);
        let Ok(identity) = libsignal_protocol::IdentityKey::decode(ec_identity_key) else { return false };
        let m = bind_message(user_id, ec_identity_key, self);
        crate::link::is_canonical_signature(ec_sig) && identity.public_key().verify_signature(&m, ec_sig) && self.verify(&m, pq_sig)
    }

    /// Start a session proof towards the holder of this key (see [`SessionChallenge`]).
    pub fn challenge(&self) -> (Vec<u8>, [u8; 32]) {
        let (ct, ss) = mlkem1024::portable::encapsulate(&self.kem(), crate::random_bytes());
        (ct.as_slice().to_vec(), ss)
    }
}

/// A short, human-comparable form of a PQ key: 24 hex digits in six groups.
pub fn pq_fingerprint(key: &PqPublic) -> String {
    let d = Sha256::digest(framed(PQ_FP_TAG, &[key.as_bytes()]));
    d[..12].chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(" ")
}

// ---- self-binding and co-signatures ----

/// What a device's two keys both sign to bind the PQ key to the EC identity key and account.
pub fn bind_message(user_id: &str, ec_identity_key: &[u8], pq: &PqPublic) -> Vec<u8> {
    framed(BIND_TAG, &[user_id.as_bytes(), ec_identity_key, pq.as_bytes()])
}

/// Assemble a self-binding from its halves: `0x01 ‖ XEdDSA (64) ‖ ML-DSA (3309)`.
pub fn encode_bind(ec_signature: &[u8], pq_signature: &[u8]) -> Option<Vec<u8>> {
    (ec_signature.len() == 64 && pq_signature.len() == DSA_SIGNATURE_LEN).then(|| [&[PQ_V1][..], ec_signature, pq_signature].concat())
}

/// What the ML-DSA twin of an EC signature covers: the EC-signed message itself, the EC identity
/// key and the PQ key's id, so a co-signature can be attributed to exactly one (EC, PQ) pair.
/// The id of a signed record (`message` by `signer_ec_ik`), for remembering which records
/// were accepted on their EC signature alone.
pub fn record_hash(signer_ec_ik: &[u8], message: &[u8]) -> [u8; 32] {
    Sha256::digest(framed(b"skwod-pq-record-v1", &[signer_ec_ik, message])).into()
}

pub fn cosign_message(message: &[u8], ec_identity_key: &[u8], pq_id: &[u8; 32]) -> Vec<u8> {
    framed(COSIGN_TAG, &[message, ec_identity_key, pq_id])
}

/// How a signed record stands once both halves were looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Refuse it: the EC half is bad, or the signer has an anchored PQ key and the PQ half is
    /// missing or bad (no downgrade).
    Invalid,
    /// EC-only from a signer with no anchored PQ key: accepted while classical peers are allowed.
    Classical,
    /// Both halves verify, the PQ one under the anchored key.
    Hybrid,
}

impl Verdict {
    /// Accept under the current policy (`classical_allowed` is false only after the cutover).
    pub fn accepted(self, classical_allowed: bool) -> bool {
        match self {
            Verdict::Hybrid => true,
            Verdict::Classical => classical_allowed,
            Verdict::Invalid => false,
        }
    }
}

/// Combine an EC verification result with the PQ half. `anchor` is the PQ key THIS device has
/// anchored for the signer, never one taken from the record or the server.
pub fn verify_hybrid(ec_valid: bool, anchor: Option<&PqPublic>, message: &[u8], ec_identity_key: &[u8], pq_signature: Option<&[u8]>) -> Verdict {
    if !ec_valid {
        return Verdict::Invalid;
    }
    match anchor {
        None => Verdict::Classical,
        Some(key) => match pq_signature {
            Some(sig) if key.verify_cosign(message, ec_identity_key, sig) => Verdict::Hybrid,
            _ => Verdict::Invalid,
        },
    }
}

// ---- one-time Kyber prekey batches ----

/// Leaf of a one-time Kyber prekey batch.
pub fn kyber_leaf(id: u32, public: &[u8]) -> [u8; 32] {
    Sha256::digest(framed(KYBER_LEAF_TAG, &[&id.to_be_bytes(), public])).into()
}

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(framed(KYBER_NODE_TAG, &[l, r])).into()
}

fn levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let mut out = vec![leaves.to_vec()];
    while out.last().is_some_and(|l| l.len() > 1) {
        let prev = out.last().expect("non-empty");
        // An odd last node is promoted unchanged.
        let next = prev.chunks(2).map(|p| if p.len() == 2 { node(&p[0], &p[1]) } else { p[0] }).collect();
        out.push(next);
    }
    out
}

/// Root of a batch (`None` for an empty batch).
pub fn kyber_batch_root(leaves: &[[u8; 32]]) -> Option<[u8; 32]> {
    (!leaves.is_empty()).then(|| levels(leaves).last().expect("non-empty")[0])
}

/// The sibling path of leaf `index` (bottom up; a promoted level contributes nothing).
pub fn kyber_batch_path(leaves: &[[u8; 32]], index: usize) -> Option<Vec<[u8; 32]>> {
    if index >= leaves.len() {
        return None;
    }
    let mut path = Vec::new();
    let mut i = index;
    for level in levels(leaves).iter().take_while(|l| l.len() > 1) {
        let sibling = i ^ 1;
        if sibling < level.len() {
            path.push(level[sibling]);
        }
        i /= 2;
    }
    Some(path)
}

/// Does `path` lead from `leaf` at `index` of a `count`-leaf batch to `root`?
pub fn verify_kyber_batch_path(root: &[u8; 32], count: u32, index: u32, leaf: &[u8; 32], path: &[[u8; 32]]) -> bool {
    if count == 0 || index >= count || count > MAX_KYBER_BATCH {
        return false;
    }
    let (mut i, mut len, mut h, mut used) = (index as usize, count as usize, *leaf, 0usize);
    while len > 1 {
        let sibling = i ^ 1;
        if sibling < len {
            let Some(s) = path.get(used) else { return false };
            h = if i % 2 == 0 { node(&h, s) } else { node(s, &h) };
            used += 1;
        }
        i /= 2;
        len = len.div_ceil(2);
    }
    used == path.len() && bool::from(subtle::ConstantTimeEq::ct_eq(&h[..], &root[..]))
}

/// Most one-time Kyber keys one batch may hold.
pub const MAX_KYBER_BATCH: u32 = 1024;

/// What the co-signature of a batch covers (EC message; the PQ twin wraps it per [`cosign_message`]).
pub fn kyber_batch_message(root: &[u8; 32], count: u32) -> Vec<u8> {
    framed(KYBER_BATCH_TAG, &[root, &count.to_be_bytes()])
}

// ---- KEM-based session proof ----

/// The deniable proof that a new session's initiator holds the PQ identity its peer anchored.
///
/// The responder encapsulates to the initiator's ML-KEM key ([`PqPublic::challenge`]); the
/// initiator decapsulates ([`PqSecret::decapsulate`]) and answers with a MAC under a key both
/// sides derive. Either side could have computed the MAC, so it proves nothing to a third party.
/// The transcript binds the session's base key, both addresses, all four public keys, the
/// ciphertext and the responder's Kyber prekey, so a proof made for one session is worthless in
/// any other.
pub struct SessionChallenge;

/// Everything a session proof is bound to.
pub struct SessionTranscript<'a> {
    pub alice_base_key: &'a [u8],
    pub initiator_addr: &'a str,
    pub responder_addr: &'a str,
    pub initiator_ec_ik: &'a [u8],
    pub responder_ec_ik: &'a [u8],
    pub initiator_pq_id: &'a [u8; 32],
    pub responder_pq_id: &'a [u8; 32],
    pub ciphertext: &'a [u8],
    pub responder_kyber_prekey: &'a [u8],
}

impl SessionChallenge {
    /// The MAC key for a shared secret on a session with this base key.
    fn key(shared_secret: &[u8; 32], alice_base_key: &[u8]) -> [u8; 32] {
        hkdf::<32>(shared_secret, alice_base_key, SESSION_KEY_INFO)
    }

    fn message(t: &SessionTranscript) -> Vec<u8> {
        framed(
            SESSION_PROOF_TAG,
            &[
                t.alice_base_key,
                t.initiator_addr.as_bytes(),
                t.responder_addr.as_bytes(),
                t.initiator_ec_ik,
                t.responder_ec_ik,
                t.initiator_pq_id,
                t.responder_pq_id,
                &Sha256::digest(t.ciphertext),
                &Sha256::digest(t.responder_kyber_prekey),
            ],
        )
    }

    /// The initiator's answer.
    pub fn proof(shared_secret: &[u8; 32], t: &SessionTranscript) -> Vec<u8> {
        let mut key = Self::key(shared_secret, t.alice_base_key);
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC accepts any key length");
        key.zeroize();
        m.update(&Self::message(t));
        m.finalize().into_bytes().to_vec()
    }

    /// The responder's check (constant time).
    pub fn verify(shared_secret: &[u8; 32], t: &SessionTranscript, tag: &[u8]) -> bool {
        let mut key = Self::key(shared_secret, t.alice_base_key);
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC accepts any key length");
        key.zeroize();
        m.update(&Self::message(t));
        m.verify_slice(tag).is_ok()
    }
}

/// What identifies a session's base key in challenges (the key itself never needs to travel).
pub fn base_key_hash(alice_base_key: &[u8]) -> [u8; 32] {
    Sha256::digest(alice_base_key).into()
}

// ---- channel authorship: hash chain + checkpoints ----

/// The next link of an author device's chain in one channel distribution.
pub fn chain_next(channel_id: &str, chain_id: &[u8], seq: u64, prev: &[u8; 32], plaintext: &[u8]) -> [u8; 32] {
    Sha256::digest(framed(CHAIN_TAG, &[channel_id.as_bytes(), chain_id, &seq.to_be_bytes(), prev, &Sha256::digest(plaintext)])).into()
}

/// The chain's starting value.
pub const CHAIN_START: [u8; 32] = [0u8; 32];

/// A checkpoint: "my chain in this channel reached `head` at `seq`". `chain_id` names the chain
/// (the author's device id: one chain per author device and channel).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub channel_id: String,
    pub chain_id: Vec<u8>,
    pub author_user_id: String,
    pub author_ec_ik: Vec<u8>,
    pub seq: u64,
    pub head: [u8; 32],
}

impl Checkpoint {
    pub fn message(&self) -> Vec<u8> {
        framed(
            CHECKPOINT_TAG,
            &[
                self.channel_id.as_bytes(),
                &self.chain_id,
                self.author_user_id.as_bytes(),
                &self.author_ec_ik,
                &self.seq.to_be_bytes(),
                &self.head,
            ],
        )
    }
}

/// A receiver's view of one author device's chain: which messages a verified checkpoint covers.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChainView {
    /// seq → chain value after that message, for messages seen in order from the last confirmed.
    pub heads: std::collections::BTreeMap<u64, [u8; 32]>,
    /// Highest seq covered by a verified checkpoint.
    pub confirmed: u64,
}

impl ChainView {
    /// Record message `seq` claiming previous value `prev`. False if it does not extend what
    /// this view holds (`prev` must be the head at `seq - 1`, or the start for `seq == 1`).
    pub fn push(&mut self, channel_id: &str, distribution_id: &[u8], seq: u64, prev: &[u8; 32], plaintext: &[u8]) -> bool {
        // Nothing at or below a confirmed checkpoint is taken again: its links were dropped, so a
        // forged message 1 would otherwise be accepted and read as confirmed.
        if seq == 0 || seq <= self.confirmed {
            return false;
        }
        let expected = if seq == 1 { Some(CHAIN_START) } else { self.heads.get(&(seq - 1)).copied() };
        if expected.as_ref() != Some(prev) || self.heads.contains_key(&seq) {
            return false;
        }
        self.heads.insert(seq, chain_next(channel_id, distribution_id, seq, prev, plaintext));
        true
    }

    /// Apply a checkpoint already verified under the author's anchored key: confirms every
    /// message up to `seq` when the head matches.
    pub fn confirm(&mut self, checkpoint: &Checkpoint) -> bool {
        if self.heads.get(&checkpoint.seq) != Some(&checkpoint.head) {
            return false;
        }
        self.confirmed = self.confirmed.max(checkpoint.seq);
        // Keep the confirmed head as the anchor for the next message; drop older links.
        let keep = checkpoint.seq;
        self.heads.retain(|s, _| *s >= keep);
        true
    }

    pub fn is_confirmed(&self, seq: u64) -> bool {
        seq <= self.confirmed
    }
}

// ---- safety numbers v3 ----

/// One device's entry in a v3 fingerprint: its EC identity key and its PQ key, if it has one.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceKeys {
    pub ec_identity_key: Vec<u8>,
    pub pq: Option<PqPublic>,
}

fn account_fingerprint_v3(user_id: &str, devices: &[DeviceKeys]) -> String {
    let mut items: Vec<Vec<u8>> = devices.iter().map(|d| framed(b"", &[&d.ec_identity_key, d.pq.as_ref().map(|p| p.as_bytes()).unwrap_or(&[])])).collect();
    items.sort();
    items.dedup();
    let parts: Vec<&[u8]> = std::iter::once(user_id.as_bytes()).chain(items.iter().map(|i| i.as_slice())).collect();
    let material = framed(ACCOUNT_FP_V3_TAG, &parts);
    let mut hash = Sha512::digest(&material).to_vec();
    for _ in 1..ACCOUNT_FP_ITERATIONS {
        let mut h = Sha512::new();
        h.update(&hash);
        h.update(&material);
        hash = h.finalize().to_vec();
    }
    hash.chunks(5)
        .take(6)
        .map(|c| format!("{:05}", c.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64) % 100_000))
        .collect()
}

/// The two 30-digit halves of the v3 account safety number, unsorted: `(a's, b's)`.
pub fn account_fingerprints_v3(a_user_id: &str, a: &[DeviceKeys], b_user_id: &str, b: &[DeviceKeys]) -> Option<(String, String)> {
    (!a.is_empty() && !b.is_empty()).then(|| (account_fingerprint_v3(a_user_id, a), account_fingerprint_v3(b_user_id, b)))
}

/// The 60-digit v3 account safety number (same on both sides).
pub fn account_safety_number_v3(a_user_id: &str, a: &[DeviceKeys], b_user_id: &str, b: &[DeviceKeys]) -> Option<String> {
    let (x, y) = account_fingerprints_v3(a_user_id, a, b_user_id, b)?;
    Some(if x <= y { format!("{x}{y}") } else { format!("{y}{x}") })
}

/// Do all devices on both sides have a PQ key (the condition for "verified (post-quantum)")?
pub fn all_post_quantum(a: &[DeviceKeys], b: &[DeviceKeys]) -> bool {
    a.iter().chain(b).all(|d| d.pq.is_some())
}

/// The v3 QR payload (directional, like v2).
pub fn safety_qr_payload_v3(my_fingerprint: &str, their_fingerprint: &str) -> String {
    format!("{SAFETY_QR_PREFIX_V3}{my_fingerprint}{their_fingerprint}")
}

/// Compare a scanned v3 payload. `None` = not a v3 safety code.
pub fn safety_qr_matches_v3(scanned: &str, my_fingerprint: &str, their_fingerprint: &str) -> Option<bool> {
    let digits = scanned.trim().strip_prefix(SAFETY_QR_PREFIX_V3)?;
    if digits.len() != 60 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let expected = format!("{their_fingerprint}{my_fingerprint}");
    Some(expected.len() == 60 && bool::from(subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), digits.as_bytes())))
}

// ---- code-bound enrollment (link, pairing, bot setup) ----

/// New device → existing device, v2: the request proof also covers the new device's PQ key id,
/// so the linker can anchor that key on the strength of the code alone.
pub fn request_proof_v2(code: &str, user_id: &str, new_identity_key: &[u8], new_pq_id: &[u8; 32]) -> Vec<u8> {
    mac(code, &framed(REQUEST_V2_TAG, &[user_id.as_bytes(), new_identity_key, new_pq_id]))
}

pub fn verify_request_proof_v2(code: &str, user_id: &str, new_identity_key: &[u8], new_pq_id: &[u8; 32], proof: &[u8]) -> bool {
    mac_ok(code, &framed(REQUEST_V2_TAG, &[user_id.as_bytes(), new_identity_key, new_pq_id]), proof)
}

/// Existing device → new device, v2: covers both PQ key ids.
pub fn approval_mac_v2(code: &str, user_id: &str, linker_identity_key: &[u8], new_identity_key: &[u8], linker_pq_id: &[u8; 32], new_pq_id: &[u8; 32]) -> Vec<u8> {
    mac(code, &framed(APPROVAL_V2_TAG, &[user_id.as_bytes(), linker_identity_key, new_identity_key, linker_pq_id, new_pq_id]))
}

pub fn verify_approval_mac_v2(
    code: &str,
    user_id: &str,
    linker_identity_key: &[u8],
    new_identity_key: &[u8],
    linker_pq_id: &[u8; 32],
    new_pq_id: &[u8; 32],
    tag: &[u8],
) -> bool {
    mac_ok(code, &framed(APPROVAL_V2_TAG, &[user_id.as_bytes(), linker_identity_key, new_identity_key, linker_pq_id, new_pq_id]), tag)
}

/// The QR-pairing emoji check, v3: also covers the new device's PQ key id.
pub fn pair_confirm_indices_v3(code: &str, user_id: &str, new_identity_key: &[u8], new_pq_id: &[u8; 32], nonce: &[u8]) -> [u8; 5] {
    let m = mac(code, &framed(CONFIRM_V3_TAG, &[user_id.as_bytes(), new_identity_key, new_pq_id, nonce]));
    [m[0] & 63, m[1] & 63, m[2] & 63, m[3] & 63, m[4] & 63]
}

/// Bot device → creator, v2: proves the bot's EC identity key AND its PQ key id under the setup code.
pub fn bot_key_mac_v2(code: &str, server_id: &str, bot_user_id: &str, identity_key: &[u8], pq_id: &[u8; 32]) -> Vec<u8> {
    mac(code, &framed(BOT_KEY_V2_TAG, &[server_id.as_bytes(), bot_user_id.as_bytes(), identity_key, pq_id]))
}

pub fn verify_bot_key_mac_v2(code: &str, server_id: &str, bot_user_id: &str, identity_key: &[u8], pq_id: &[u8; 32], tag: &[u8]) -> bool {
    mac_ok(code, &framed(BOT_KEY_V2_TAG, &[server_id.as_bytes(), bot_user_id.as_bytes(), identity_key, pq_id]), tag)
}

#[cfg(test)]
mod tests;
