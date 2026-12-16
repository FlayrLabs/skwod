//! Post-quantum outer layer for sealed-sender envelopes (docs/SECURITY.md, "Post-quantum
//! mailbox layer").
//!
//! libsignal's Sealed Sender v1 hides the sender behind X25519 only. Every device therefore also
//! publishes a **mailbox key**: a fresh ML-KEM-1024 key (FIPS 203), signed by its EC identity key
//! and co-signed by its ML-DSA identity key ([`crate::pq`]). A sender that holds such a key for
//! the recipient wraps the whole v1 envelope (`skwod-pq-seal-v1`):
//!
//! ```text
//! wrapped = MAGIC (3) ‖ version (1) ‖ key_id (4, big endian) ‖ kem_ct (1568) ‖ nonce (12) ‖ ChaCha20-Poly1305 ciphertext + tag
//! key     = HKDF-SHA256(ikm = ML-KEM shared secret, salt = "skwod-pq-seal-v1", info = framed(header, recipient, recipient identity key, kem_ct))
//! aad     = framed("skwod-pq-seal-v1", [header, recipient device, recipient identity key])
//! ```
//!
//! The recipient unwraps, then opens the v1 envelope exactly as before. The result is hybrid:
//! ML-KEM outside, X25519 inside. Mailbox keys rotate and their private halves are deleted after
//! an overlap, so this layer has forward secrecy (the engine keeps the schedule).
//!
//! A blob that starts with [`SEAL_MAGIC`] is never handed to the v1 opener: it unwraps or it is
//! dropped. No libsignal sealed-sender version starts with this byte (v1 is `0x11`, v2 `0x22`/`0x23`).

use libcrux_ml_kem::mlkem1024;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::link::framed;
use crate::pq::{PqPublic, KEM_CIPHERTEXT_LEN, KEM_PUBLIC_LEN};

/// Version byte of a mailbox key record and of a wrapped envelope.
pub const MAILBOX_V1: u8 = 1;
/// First bytes of a wrapped envelope.
pub const SEAL_MAGIC: [u8; 3] = [0xF5, b'S', b'Q'];
/// Magic, version, key id.
pub const SEAL_HEADER_LEN: usize = SEAL_MAGIC.len() + 1 + 4;
/// Bytes a wrap adds to an envelope: header, KEM ciphertext, nonce, Poly1305 tag.
pub const SEAL_OVERHEAD: usize = SEAL_HEADER_LEN + KEM_CIPHERTEXT_LEN + 12 + 16;
/// Encoded mailbox key record: version, key id, creation time, ML-KEM-1024 public key.
pub const RECORD_LEN: usize = 1 + 4 + 8 + KEM_PUBLIC_LEN;

const KEY_TAG: &[u8] = b"skwod-mailbox-key-v1";
const SEAL_TAG: &[u8] = b"skwod-pq-seal-v1";
const HINT_TAG: &[u8] = b"skwod-mailbox-hint-v1";

/// The private half of one mailbox key: the 64-byte ML-KEM key-generation seed. Fresh from the
/// OS CSPRNG for every key (never derived from anything long-lived), never backed up, and
/// zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MailboxSecret {
    seed: [u8; 64],
}

impl std::fmt::Debug for MailboxSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MailboxSecret(..)")
    }
}

impl MailboxSecret {
    pub fn generate() -> Self {
        Self { seed: crate::random_bytes() }
    }

    pub fn from_seed(seed: [u8; 64]) -> Self {
        Self { seed }
    }

    /// The seed, for the device's encrypted state only.
    pub fn seed(&self) -> &[u8; 64] {
        &self.seed
    }

    fn keys(&self) -> mlkem1024::MlKem1024KeyPair {
        mlkem1024::portable::generate_key_pair(self.seed)
    }

    pub fn public_key(&self) -> [u8; KEM_PUBLIC_LEN] {
        *self.keys().public_key().as_slice()
    }

    /// The record to publish for this key.
    pub fn record(&self, key_id: u32, created_ms: u64) -> MailboxKey {
        MailboxKey { key_id, created_ms, public: self.public_key() }
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Option<[u8; 32]> {
        let ct: [u8; KEM_CIPHERTEXT_LEN] = ciphertext.try_into().ok()?;
        Some(mlkem1024::portable::decapsulate(self.keys().private_key(), &ct.into()))
    }
}

/// A published mailbox key: `0x01 ‖ key_id ‖ created_ms ‖ ML-KEM-1024 public key`. Only the
/// exact length and version are accepted.
#[derive(Clone, PartialEq, Eq)]
pub struct MailboxKey {
    pub key_id: u32,
    pub created_ms: u64,
    pub public: [u8; KEM_PUBLIC_LEN],
}

impl std::fmt::Debug for MailboxKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MailboxKey({:08x} @ {})", self.key_id, self.created_ms)
    }
}

impl MailboxKey {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_LEN);
        out.push(MAILBOX_V1);
        out.extend_from_slice(&self.key_id.to_be_bytes());
        out.extend_from_slice(&self.created_ms.to_be_bytes());
        out.extend_from_slice(&self.public);
        out
    }

    /// Parse a record: version 1, exact length, and an ML-KEM key that passes FIPS 203's modulus
    /// check.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RECORD_LEN || bytes[0] != MAILBOX_V1 {
            return None;
        }
        let key_id = u32::from_be_bytes(bytes[1..5].try_into().ok()?);
        let created_ms = u64::from_be_bytes(bytes[5..13].try_into().ok()?);
        let public: [u8; KEM_PUBLIC_LEN] = bytes[13..].try_into().ok()?;
        mlkem1024::portable::validate_public_key(&public.into()).then_some(Self { key_id, created_ms, public })
    }
}

/// What the device's EC identity key signs, and its ML-DSA key co-signs ([`PqPublic::verify_cosign`]),
/// to publish a mailbox key: the account, the identity key and the whole record.
pub fn key_message(user_id: &str, ec_identity_key: &[u8], record: &[u8]) -> Vec<u8> {
    framed(KEY_TAG, &[user_id.as_bytes(), ec_identity_key, record])
}

/// The short id a device listing carries for a published record (16 hex digits). A hint only:
/// a listing never makes a key trusted, it only tells a sender to fetch the full record.
pub fn record_hint(record: &[u8]) -> String {
    Sha256::digest(framed(HINT_TAG, &[record]))[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Check a served record for the device with `ec_identity_key` of `user_id`: BOTH the XEdDSA
/// signature (canonical encoding only) under that identity key AND the ML-DSA co-signature under
/// `anchor`, the PQ key THIS device has anchored for it (never one the host supplied with the
/// record).
pub fn verify_record(user_id: &str, ec_identity_key: &[u8], anchor: &PqPublic, record: &[u8], ec_signature: &[u8], pq_signature: &[u8]) -> Option<MailboxKey> {
    let key = MailboxKey::decode(record)?;
    let identity = libsignal_protocol::IdentityKey::decode(ec_identity_key).ok()?;
    let m = key_message(user_id, ec_identity_key, record);
    let ec_ok = ec_signature.len() == 64 && crate::link::is_canonical_signature(ec_signature) && identity.public_key().verify_signature(&m, ec_signature);
    (ec_ok && anchor.verify_cosign(&m, ec_identity_key, pq_signature)).then_some(key)
}

/// What a deposited blob is.
#[derive(Debug, PartialEq, Eq)]
pub enum Outer {
    /// No wrap: a libsignal v1 envelope as before (from an older sender, or to a device with no
    /// mailbox key).
    Plain,
    /// Wrapped under the recipient's mailbox key `key_id`.
    Wrapped { key_id: u32 },
    /// Starts like a wrapped envelope but is not one this build reads (unknown version,
    /// truncated). Dropped, never opened as a v1 envelope.
    Malformed,
}

/// Classify a deposited blob by its prefix.
pub fn classify(bytes: &[u8]) -> Outer {
    if !bytes.starts_with(&SEAL_MAGIC) {
        return Outer::Plain;
    }
    if bytes.len() < SEAL_OVERHEAD || bytes[SEAL_MAGIC.len()] != MAILBOX_V1 {
        return Outer::Malformed;
    }
    let id = &bytes[SEAL_MAGIC.len() + 1..SEAL_HEADER_LEN];
    Outer::Wrapped { key_id: u32::from_be_bytes(id.try_into().expect("4 bytes")) }
}

fn seal_key(shared_secret: &[u8; 32], header: &[u8], recipient: &str, ec_identity_key: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(Some(SEAL_TAG), shared_secret)
        .expand(&framed(SEAL_TAG, &[header, recipient.as_bytes(), ec_identity_key, ciphertext]), &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

fn seal_aad(header: &[u8], recipient: &str, ec_identity_key: &[u8]) -> Vec<u8> {
    framed(SEAL_TAG, &[header, recipient.as_bytes(), ec_identity_key])
}

/// Wrap a v1 `envelope` for the device `recipient` (its address name) whose identity key is
/// `ec_identity_key`, under its mailbox key `key`.
pub fn wrap(recipient: &str, ec_identity_key: &[u8], key: &MailboxKey, envelope: &[u8]) -> Vec<u8> {
    let mut header = SEAL_MAGIC.to_vec();
    header.push(MAILBOX_V1);
    header.extend_from_slice(&key.key_id.to_be_bytes());
    let (ct, mut ss) = mlkem1024::portable::encapsulate(&key.public.into(), crate::random_bytes());
    let mut k = seal_key(&ss, &header, recipient, ec_identity_key, ct.as_slice());
    ss.zeroize();
    let sealed = crate::aead::seal(&k, &seal_aad(&header, recipient, ec_identity_key), envelope);
    k.zeroize();
    let mut out = header;
    out.extend_from_slice(ct.as_slice());
    out.extend(sealed);
    out
}

/// The recipient's side of [`wrap`]: the inner v1 envelope, or `None` (wrong key, another
/// recipient, tampered, malformed). There is no fallback: a `None` here means the blob is dropped.
pub fn unwrap(secret: &MailboxSecret, recipient: &str, ec_identity_key: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    if !matches!(classify(bytes), Outer::Wrapped { .. }) {
        return None;
    }
    let (header, rest) = bytes.split_at(SEAL_HEADER_LEN);
    let (ct, sealed) = rest.split_at(KEM_CIPHERTEXT_LEN);
    let mut ss = secret.decapsulate(ct)?;
    let mut k = seal_key(&ss, header, recipient, ec_identity_key, ct);
    ss.zeroize();
    let out = crate::aead::open(&k, &seal_aad(header, recipient, ec_identity_key), sealed);
    k.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::PqSecret;
    use crate::SignalStore;

    fn published(store: &SignalStore, pq: &PqSecret, user: &str, secret: &MailboxSecret, id: u32, at: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let record = secret.record(id, at).encode();
        let ec = store.sign_mailbox_key(user, &record).unwrap();
        let cosig = pq.cosign(&key_message(user, &store.identity_key(), &record), &store.identity_key());
        (record, ec, cosig)
    }

    #[test]
    fn a_wrapped_envelope_opens_only_for_its_recipient_and_key() {
        let secret = MailboxSecret::generate();
        let key = secret.record(7, 1000);
        let ik = SignalStore::generate().identity_key();
        let envelope = vec![0x11u8; 300];
        let wrapped = wrap("bob.d1", &ik, &key, &envelope);
        assert_eq!(wrapped.len(), envelope.len() + SEAL_OVERHEAD, "the overhead is exact");
        assert_eq!(classify(&wrapped), Outer::Wrapped { key_id: 7 });
        assert_eq!(unwrap(&secret, "bob.d1", &ik, &wrapped).as_deref(), Some(&envelope[..]));

        // Bound to the recipient device, its identity key and the key it was made for.
        assert!(unwrap(&secret, "bob.d2", &ik, &wrapped).is_none(), "another device");
        assert!(unwrap(&secret, "bob.d1", &SignalStore::generate().identity_key(), &wrapped).is_none(), "another identity key");
        assert!(unwrap(&MailboxSecret::generate(), "bob.d1", &ik, &wrapped).is_none(), "another mailbox key");
        // Any bit flipped anywhere (header, KEM ciphertext, nonce, body, tag) is refused.
        for i in [4, 7, SEAL_HEADER_LEN, SEAL_HEADER_LEN + 900, SEAL_HEADER_LEN + KEM_CIPHERTEXT_LEN, wrapped.len() - 20, wrapped.len() - 1] {
            let mut bent = wrapped.clone();
            bent[i] ^= 1;
            assert!(unwrap(&secret, "bob.d1", &ik, &bent).is_none(), "byte {i}");
        }
        // The header's key id is authenticated: relabelling it does not open.
        let mut relabelled = wrapped.clone();
        relabelled[SEAL_HEADER_LEN - 1] ^= 0x10;
        assert!(unwrap(&secret, "bob.d1", &ik, &relabelled).is_none());
        // Each wrap is fresh.
        assert_ne!(wrap("bob.d1", &ik, &key, &envelope)[..SEAL_HEADER_LEN + 32], wrapped[..SEAL_HEADER_LEN + 32]);
    }

    #[test]
    fn a_blob_is_classified_by_its_prefix_and_never_both_ways() {
        // libsignal v1 (0x11) and v2 (0x22 / 0x23) envelopes are plain.
        for first in [0x11u8, 0x22, 0x23, 0x00, 0xF4] {
            assert_eq!(classify(&[first; 2000]), Outer::Plain);
        }
        let mut bad_version = SEAL_MAGIC.to_vec();
        bad_version.extend([2u8; SEAL_OVERHEAD]);
        assert_eq!(classify(&bad_version), Outer::Malformed, "a future version is not read as v1");
        let mut short = SEAL_MAGIC.to_vec();
        short.extend([MAILBOX_V1; 100]);
        assert_eq!(classify(&short), Outer::Malformed, "truncated");
        assert!(unwrap(&MailboxSecret::generate(), "a.b", &[5u8; 33], &short).is_none());
    }

    #[test]
    fn a_record_counts_only_with_both_signatures_under_the_anchored_key() {
        let store = SignalStore::generate();
        let pq = PqSecret::generate();
        let anchor = pq.public();
        let ik = store.identity_key();
        let secret = MailboxSecret::generate();
        let (record, ec, cosig) = published(&store, &pq, "alice", &secret, 3, 42);
        let key = verify_record("alice", &ik, &anchor, &record, &ec, &cosig).expect("valid");
        assert_eq!((key.key_id, key.created_ms, key.public), (3, 42, secret.public_key()));

        // EC alone (any PQ half that does not verify) is refused: no downgrade.
        assert!(verify_record("alice", &ik, &anchor, &record, &ec, &[0u8; crate::pq::DSA_SIGNATURE_LEN]).is_none());
        assert!(verify_record("alice", &ik, &anchor, &record, &ec, &[]).is_none());
        // A co-signature by another PQ key (one the host made up) is refused.
        let forger = PqSecret::generate();
        let forged = forger.cosign(&key_message("alice", &ik, &record), &ik);
        assert!(verify_record("alice", &ik, &anchor, &record, &ec, &forged).is_none());
        // The anchor is what makes the PQ half count: under the forger's key (were it anchored)
        // its co-signature verifies, so only the caller's anchoring keeps it out.
        assert!(verify_record("alice", &ik, &forger.public(), &record, &ec, &forged).is_some());
        // ...and even then the EC half is still checked: a signature by another identity fails.
        let foreign_ec = SignalStore::generate().sign_mailbox_key("alice", &record).unwrap();
        assert!(verify_record("alice", &ik, &forger.public(), &record, &foreign_ec, &forged).is_none(), "the EC half is still checked");
        // A bad or non-canonical EC half is refused.
        let mut bent = ec.clone();
        bent[10] ^= 1;
        assert!(verify_record("alice", &ik, &anchor, &record, &bent, &cosig).is_none());
        // Bound to the account, the identity key and every byte of the record.
        assert!(verify_record("mallory", &ik, &anchor, &record, &ec, &cosig).is_none());
        assert!(verify_record("alice", &SignalStore::generate().identity_key(), &anchor, &record, &ec, &cosig).is_none());
        let other = MailboxSecret::generate().record(3, 42).encode();
        assert!(verify_record("alice", &ik, &anchor, &other, &ec, &cosig).is_none(), "another key under these signatures");
        let mut later = record.clone();
        later[12] ^= 1;
        assert!(verify_record("alice", &ik, &anchor, &later, &ec, &cosig).is_none(), "another time");
    }

    #[test]
    fn records_decode_strictly() {
        let rec = MailboxSecret::generate().record(1, 2).encode();
        assert_eq!(rec.len(), RECORD_LEN);
        assert!(MailboxKey::decode(&rec).is_some());
        assert!(MailboxKey::decode(&rec[..RECORD_LEN - 1]).is_none());
        assert!(MailboxKey::decode(&[rec.clone(), vec![0]].concat()).is_none());
        let mut v2 = rec.clone();
        v2[0] = 2;
        assert!(MailboxKey::decode(&v2).is_none(), "an unknown version");
        // An ML-KEM key that fails the modulus check is refused.
        let mut bad = rec.clone();
        for b in &mut bad[13..13 + 3] {
            *b = 0xFF;
        }
        assert!(MailboxKey::decode(&bad).is_none());
        assert_eq!(record_hint(&rec).len(), 16);
        assert_ne!(record_hint(&rec), record_hint(&v2));
    }
}
