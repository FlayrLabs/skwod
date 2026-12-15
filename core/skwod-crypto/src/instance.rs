//! The server **instance identity**: one Ed25519 key per self-hosted server. Its public half is
//! what an invite pins, and what `verify_server_identity` challenges when a skwod moves address.
//! It is not part of the message protocol — it authenticates *the server*, and (via
//! [`crate::certs`]) vouches for the libsignal sealed-sender trust root that server uses.
//!
//! Ed25519 from `ed25519-dalek` (audited).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Generate an instance keypair: `(secret(32), public(32))`.
pub fn generate() -> ([u8; 32], [u8; 32]) {
    let sk = SigningKey::generate(&mut rand_core::OsRng);
    (sk.to_bytes(), sk.verifying_key().to_bytes())
}

/// Sign `msg` with a 32-byte instance secret. `None` if the secret is the wrong length.
pub fn sign(secret: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    let sk = SigningKey::from_bytes(secret.try_into().ok()?);
    Some(sk.sign(msg).to_bytes().to_vec())
}

/// Verify `sig` over `msg` against a 32-byte instance public key (strict verification).
pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_bytes) = <[u8; 32]>::try_from(public) else { return false };
    let Ok(pk) = VerifyingKey::from_bytes(&pk_bytes) else { return false };
    let Ok(sig) = Signature::from_slice(sig) else { return false };
    pk.verify_strict(msg, &sig).is_ok()
}

/// Domain tag of the ORIGIN-BOUND proof of possession (`/api/instance/prove` with an `origin`).
/// Distinct from the v1 tag (`skwod-instance-proof-v1:`, nonce only), whose signatures a third
/// party could obtain from the real server and replay from its own address.
pub const PROOF_TAG_V2: &[u8] = b"skwod-instance-proof-v2:";
/// Domain tag of a signed address record.
pub const ADDRESS_RECORD_TAG: &[u8] = b"skwod-address-record-v1:";
/// Scheme of the origin of a host reached by its p2p key: `skwod-p2p:<z-base-32 node id>`.
pub const P2P_ORIGIN_SCHEME: &str = "skwod-p2p:";

/// What an origin-bound proof signs: `TAG ‖ len(nonce) as u16 BE ‖ nonce ‖ origin`. The origin is
/// the address the CLIENT dialed; the server only signs origins it actually serves, so a signature
/// relayed from the real server is useless at any other address.
pub fn proof_message_v2(nonce: &[u8], origin: &str) -> Option<Vec<u8>> {
    let len = u16::try_from(nonce.len()).ok()?;
    let mut msg = Vec::with_capacity(PROOF_TAG_V2.len() + 2 + nonce.len() + origin.len());
    msg.extend_from_slice(PROOF_TAG_V2);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(origin.as_bytes());
    Some(msg)
}

/// The origin for a host dialed by its p2p node id.
pub fn p2p_origin(node_id_z32: &str) -> String {
    format!("{P2P_ORIGIN_SCHEME}{}", node_id_z32.to_ascii_lowercase())
}

/// Canonical origin of an `http(s)` URL: `scheme://host[:port]`, lower-cased, default port and
/// any path/query/fragment dropped. `None` for anything else (userinfo, other schemes, no host).
pub fn normalize_origin(url: &str) -> Option<String> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://").or_else(|| strip_prefix_ci(url, "https://")) {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://").or_else(|| strip_prefix_ci(url, "http://")) {
        ("http", r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') || authority.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let authority = authority.to_ascii_lowercase();
    // Split a trailing `:port` (an IPv6 literal keeps its brackets).
    let (host, port) = match authority.rfind(':') {
        Some(i) if !authority[i..].contains(']') => (&authority[..i], Some(&authority[i + 1..])),
        _ => (authority.as_str(), None),
    };
    if host.is_empty() {
        return None;
    }
    let port = match port {
        None => None,
        Some(p) => Some(p.parse::<u16>().ok()?),
    };
    let default = if scheme == "https" { 443 } else { 80 };
    Some(match port {
        Some(p) if p != default => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    })
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix)).then(|| &s[prefix.len()..])
}

/// Whether a normalized origin is a loopback address (this machine only).
pub fn is_loopback_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("http://").or_else(|| origin.strip_prefix("https://")) else { return false };
    let host = match rest.rfind(':') {
        Some(i) if !rest[i..].contains(']') => &rest[..i],
        _ => rest,
    };
    host == "localhost" || host == "[::1]" || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

/// What an address record signs: `TAG ‖ ts (i64 BE, unix ms) ‖ address`. A record says "as of
/// `ts`, this instance is served at `address`"; clients accept one only under the pinned instance
/// key and only with a `ts` newer than the last they accepted.
pub fn address_record_message(address: &str, ts: i64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ADDRESS_RECORD_TAG.len() + 8 + address.len());
    msg.extend_from_slice(ADDRESS_RECORD_TAG);
    msg.extend_from_slice(&ts.to_be_bytes());
    msg.extend_from_slice(address.as_bytes());
    msg
}

/// Domain tag of an owner attestation.
pub const OWNER_ATTESTATION_TAG: &[u8] = b"skwod-owner-attestation-v1:";

/// What an owner attestation signs: `TAG ‖ len(server id) as u16 BE ‖ server id ‖ owner id`.
/// It is the INSTANCE saying "this user owns this server" — the word of the server a client
/// pinned, nothing stronger. Clients use it only to re-confirm an owner they had already pinned
/// before pins carried a provenance; it never introduces or replaces an owner.
pub fn owner_attestation_message(server_id: &str, owner_id: &str) -> Option<Vec<u8>> {
    let len = u16::try_from(server_id.len()).ok()?;
    let mut msg = Vec::with_capacity(OWNER_ATTESTATION_TAG.len() + 2 + server_id.len() + owner_id.len());
    msg.extend_from_slice(OWNER_ATTESTATION_TAG);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(server_id.as_bytes());
    msg.extend_from_slice(owner_id.as_bytes());
    Some(msg)
}

pub fn verify_owner_attestation(public: &[u8], server_id: &str, owner_id: &str, sig: &[u8]) -> bool {
    owner_attestation_message(server_id, owner_id).is_some_and(|m| verify(public, &m, sig))
}

/// Domain tag of an instance-owner attestation.
pub const INSTANCE_OWNER_TAG: &[u8] = b"skwod-instance-owner-v1:";

/// What an instance-owner attestation signs: `TAG ‖ owner id`. It is the INSTANCE naming the
/// account that owns it (the host). The instance key already identifies the instance, so no
/// instance id is mixed in. Clients pin the first one they verify under the pinned instance key
/// and use it only for instance-level cosmetics (the skwod icon) — never for keys or approvals.
pub fn instance_owner_message(owner_id: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(INSTANCE_OWNER_TAG.len() + owner_id.len());
    msg.extend_from_slice(INSTANCE_OWNER_TAG);
    msg.extend_from_slice(owner_id.as_bytes());
    msg
}

pub fn verify_instance_owner(public: &[u8], owner_id: &str, sig: &[u8]) -> bool {
    !owner_id.is_empty() && verify(public, &instance_owner_message(owner_id), sig)
}

pub fn sign_address_record(secret: &[u8], address: &str, ts: i64) -> Option<Vec<u8>> {
    sign(secret, &address_record_message(address, ts))
}

pub fn verify_address_record(public: &[u8], address: &str, ts: i64, sig: &[u8]) -> bool {
    verify(public, &address_record_message(address, ts), sig)
}

// ---- post-quantum instance identity ----
//
// The Ed25519 key above stays (older apps pin and verify it). Next to it each server holds an
// ML-DSA-65 key: a [`crate::pq::PqSecret`] of its own, generated on first start and kept with the
// server's other secrets. It co-signs everything the Ed25519 key signs, and it answers the
// channel-bound host proof every current app asks for on each connection. What names it in
// invites, pairing codes and app settings is its id ([`crate::pq::PqPublic::id`]), never the key.

use crate::link::framed;
use crate::pq::{PqPublic, PqSecret};

/// Magic + version of the stored instance PQ secret (`instance_secrets`, name
/// [`PQ_INSTANCE_SECRET_NAME`]): `"SKWDPQI" ‖ 0x01 ‖ seed (32)`. Anything else does not decode,
/// and the server refuses to start rather than make a new key.
pub const PQ_INSTANCE_SECRET_MAGIC: &[u8; 8] = b"SKWDPQI\x01";
/// Where the server keeps it.
pub const PQ_INSTANCE_SECRET_NAME: &str = "pq_instance_identity_v1";
/// Domain tag of the host proof.
pub const PQ_HOST_TAG: &[u8] = b"skwod-pq-host-v1";
/// TLS exporter label of the host proof (RFC 8446 section 7.5; `EXPORTER-` names a private label).
pub const PQ_HOST_EXPORTER_LABEL: &[u8] = b"EXPORTER-skwod-pq-host-v1";
/// Version byte of a host proof answer.
pub const PQ_HOST_ANSWER_V1: u8 = 1;
/// A host proof answer: version, the instance PQ key, the Ed25519 instance key, the signature.
pub const PQ_HOST_ANSWER_LEN: usize = 1 + crate::pq::PQ_PUBLIC_LEN + 32 + crate::pq::DSA_SIGNATURE_LEN;
/// Domain tag of an owner's endorsement of the instance PQ key.
pub const PQ_ENDORSE_TAG: &[u8] = b"skwod-pq-instance-endorse-v1";

/// The stored form of an instance PQ secret.
pub fn encode_pq_instance_secret(secret: &PqSecret) -> Vec<u8> {
    [&PQ_INSTANCE_SECRET_MAGIC[..], secret.seed()].concat()
}

/// Read a stored instance PQ secret: exactly the magic, the version and 32 bytes.
pub fn decode_pq_instance_secret(bytes: &[u8]) -> Option<PqSecret> {
    let seed = bytes.strip_prefix(&PQ_INSTANCE_SECRET_MAGIC[..])?;
    let seed: [u8; 32] = seed.try_into().ok()?;
    Some(PqSecret::from_seed(seed))
}

/// What a host proof is bound to. The binding is part of the signed message, so a proof made for
/// one kind of binding never passes as the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostBinding<'a> {
    /// The p2p connection itself: the TLS exporter of that QUIC connection (32 bytes, label
    /// [`PQ_HOST_EXPORTER_LABEL`], the nonce as context) and the host's node id. Both ends compute
    /// the exporter from their own TLS session, so a proof only verifies on the connection it was
    /// made on.
    TlsExporter { exporter: &'a [u8; 32], node_id: &'a [u8; 32] },
    /// An `https://` origin only. NOT bound to a TLS session (the server does not terminate TLS
    /// itself; a front such as Caddy does): it proves the key holder vouches for that address,
    /// not that this connection reaches it.
    Origin(&'a str),
}

/// What the instance PQ key signs to answer a host proof.
pub fn pq_host_message(nonce: &[u8], binding: HostBinding<'_>) -> Vec<u8> {
    match binding {
        HostBinding::TlsExporter { exporter, node_id } => framed(PQ_HOST_TAG, &[b"tls-exporter", nonce, exporter, node_id]),
        HostBinding::Origin(origin) => framed(PQ_HOST_TAG, &[b"origin", nonce, origin.as_bytes()]),
    }
}

/// The instance PQ key's signature over `msg`, bound to the Ed25519 instance key (the same
/// co-signature construction devices use, [`crate::pq::cosign_message`]).
pub fn pq_sign(secret: &PqSecret, ed_public: &[u8], msg: &[u8]) -> Vec<u8> {
    secret.cosign(msg, ed_public)
}

/// Verify an instance PQ signature made by [`pq_sign`].
pub fn pq_verify(pq_public: &PqPublic, ed_public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    ed_public.len() == 32 && pq_public.verify_cosign(msg, ed_public, sig)
}

/// Encode a host proof answer for `msg` ([`pq_host_message`]).
pub fn pq_host_answer(secret: &PqSecret, ed_public: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    if ed_public.len() != 32 {
        return None;
    }
    let sig = pq_sign(secret, ed_public, msg);
    Some([&[PQ_HOST_ANSWER_V1][..], secret.public().as_bytes(), ed_public, &sig].concat())
}

/// Check a host proof answer against the PQ instance key id the caller pinned (or, with `None`,
/// any key: the caller records it). Returns the key that signed it, or `None` if the answer is
/// malformed, the signature fails, or the key is not the pinned one.
pub fn pq_check_host_answer(answer: &[u8], msg: &[u8], pinned_id: Option<&[u8; 32]>) -> Option<PqPublic> {
    if answer.len() != PQ_HOST_ANSWER_LEN || answer[0] != PQ_HOST_ANSWER_V1 {
        return None;
    }
    let (pk, rest) = answer[1..].split_at(crate::pq::PQ_PUBLIC_LEN);
    let (ed_public, sig) = rest.split_at(32);
    let pk = PqPublic::decode(pk)?;
    if pinned_id.is_some_and(|id| !bool::from(subtle::ConstantTimeEq::ct_eq(&pk.id()[..], &id[..]))) {
        return None;
    }
    pq_verify(&pk, ed_public, msg, sig).then_some(pk)
}

/// What a skwod owner's device signs to vouch for its server's PQ instance key: the Ed25519
/// instance key, the PQ key's id and the owner's account. Signed with the device's own PQ key
/// ([`crate::pq::PqSecret::cosign`] under the device's EC identity key), so it counts only for a
/// member that anchored that device's PQ key.
pub fn pq_endorsement_message(ed_public: &[u8], pq_instance_id: &[u8; 32], owner_user_id: &str) -> Vec<u8> {
    framed(PQ_ENDORSE_TAG, &[ed_public, pq_instance_id, owner_user_id.as_bytes()])
}

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A PQ instance key id as it appears in invites and pairing codes: RFC 4648 base32, lower case,
/// no padding (52 characters).
pub fn pq_id_b32(id: &[u8; 32]) -> String {
    let mut out = String::with_capacity(52);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in id {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Parse a PQ instance key id: exactly [`pq_id_b32`]'s form (52 lower-case characters with zero
/// trailing bits), or 64 lower-case hex digits. Anything else is `None`.
pub fn parse_pq_id(s: &str) -> Option<[u8; 32]> {
    if s.len() == 64 {
        if !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
        }
        return Some(out);
    }
    if s.len() != 52 {
        return None;
    }
    let mut out = Vec::with_capacity(33);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = B32.iter().position(|x| *x == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // 52 * 5 = 260 bits: 256 of key id and 4 that must be zero (one spelling per id).
    if out.len() != 32 || acc != 0 {
        return None;
    }
    out.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_normalize_and_bind() {
        assert_eq!(normalize_origin("HTTPS://Chat.Example.org:443/x?y#z").as_deref(), Some("https://chat.example.org"));
        assert_eq!(normalize_origin("https://chat.example.org:8443").as_deref(), Some("https://chat.example.org:8443"));
        assert_eq!(normalize_origin("http://127.0.0.1:3000/").as_deref(), Some("http://127.0.0.1:3000"));
        assert_eq!(normalize_origin("http://[::1]:3000").as_deref(), Some("http://[::1]:3000"));
        for bad in ["ftp://x", "https://", "https://user@host", "https://host:99999", "host", "https://a b"] {
            assert_eq!(normalize_origin(bad), None, "{bad}");
        }
        assert!(is_loopback_origin("http://127.0.0.1:3000") && is_loopback_origin("http://localhost") && is_loopback_origin("http://[::1]:1"));
        assert!(!is_loopback_origin("https://chat.example.org") && !is_loopback_origin("http://127.0.0.1.evil.com"));

        let (sk, pk) = generate();
        let sig = sign(&sk, &proof_message_v2(b"nonce", "https://real.example").unwrap()).unwrap();
        assert!(verify(&pk, &proof_message_v2(b"nonce", "https://real.example").unwrap(), &sig));
        assert!(!verify(&pk, &proof_message_v2(b"nonce", "https://evil.example").unwrap(), &sig), "bound to the origin");
        // Length-prefixing keeps nonce and origin from sliding into each other.
        assert!(!verify(&pk, &proof_message_v2(b"noncehttps", "://real.example").unwrap(), &sig));
        // And a v2 signature is not a v1 proof of anything.
        let mut v1 = b"skwod-instance-proof-v1:".to_vec();
        v1.extend_from_slice(b"nonce");
        assert!(!verify(&pk, &v1, &sig));
    }

    #[test]
    fn address_records_are_bound_to_address_and_time() {
        let (sk, pk) = generate();
        let sig = sign_address_record(&sk, "https://new.example", 1000).unwrap();
        assert!(verify_address_record(&pk, "https://new.example", 1000, &sig));
        assert!(!verify_address_record(&pk, "https://evil.example", 1000, &sig));
        assert!(!verify_address_record(&pk, "https://new.example", 1001, &sig));
        assert!(!verify_address_record(&generate().1, "https://new.example", 1000, &sig));
    }

    #[test]
    fn sign_verify() {
        let (sk, pk) = generate();
        let sig = sign(&sk, b"msg").unwrap();
        assert!(verify(&pk, b"msg", &sig));
        assert!(!verify(&pk, b"other", &sig));
        assert!(!verify(&generate().1, b"msg", &sig));
        assert!(!verify(&pk[..31], b"msg", &sig));
    }

    #[test]
    fn pq_instance_secret_is_versioned_and_strict() {
        let s = PqSecret::from_seed([7u8; 32]);
        let enc = encode_pq_instance_secret(&s);
        assert_eq!(enc.len(), 40);
        assert_eq!(decode_pq_instance_secret(&enc).unwrap().seed(), &[7u8; 32]);
        assert!(decode_pq_instance_secret(&enc[..39]).is_none(), "short");
        assert!(decode_pq_instance_secret(&[&enc[..], &[0]].concat()).is_none(), "long");
        let mut v2 = enc.clone();
        v2[7] = 2;
        assert!(decode_pq_instance_secret(&v2).is_none(), "another version");
        assert!(decode_pq_instance_secret(&[0u8; 32]).is_none(), "a bare seed");
    }

    #[test]
    fn pq_host_proof_is_bound_to_session_key_and_binding() {
        let s = PqSecret::from_seed([1u8; 32]);
        let other = PqSecret::from_seed([2u8; 32]);
        let (_, ed) = generate();
        let (exporter, node) = ([3u8; 32], [4u8; 32]);
        let nonce = [5u8; 32];
        let msg = pq_host_message(&nonce, HostBinding::TlsExporter { exporter: &exporter, node_id: &node });
        let answer = pq_host_answer(&s, &ed, &msg).unwrap();
        assert_eq!(answer.len(), PQ_HOST_ANSWER_LEN);
        let id = s.public().id();
        assert_eq!(pq_check_host_answer(&answer, &msg, Some(&id)).unwrap(), s.public());
        assert_eq!(pq_check_host_answer(&answer, &msg, None).unwrap(), s.public(), "unpinned: the key is returned");
        // Another TLS session (another exporter): the same answer fails.
        let other_session = pq_host_message(&nonce, HostBinding::TlsExporter { exporter: &[9u8; 32], node_id: &node });
        assert!(pq_check_host_answer(&answer, &other_session, Some(&id)).is_none());
        assert!(pq_check_host_answer(&answer, &other_session, None).is_none());
        // Another nonce, another node id, an origin binding: all fail.
        assert!(pq_check_host_answer(&answer, &pq_host_message(&[6u8; 32], HostBinding::TlsExporter { exporter: &exporter, node_id: &node }), None).is_none());
        assert!(pq_check_host_answer(&answer, &pq_host_message(&nonce, HostBinding::TlsExporter { exporter: &exporter, node_id: &[8u8; 32] }), None).is_none());
        assert!(pq_check_host_answer(&answer, &pq_host_message(&nonce, HostBinding::Origin("https://a.example")), None).is_none());
        // A valid answer by another key is refused against the pin.
        let theirs = pq_host_answer(&other, &ed, &msg).unwrap();
        assert!(pq_check_host_answer(&theirs, &msg, Some(&id)).is_none());
        // Malformed: truncated, extended, wrong version, flipped signature byte.
        assert!(pq_check_host_answer(&answer[..answer.len() - 1], &msg, None).is_none());
        assert!(pq_check_host_answer(&[&answer[..], &[0]].concat(), &msg, None).is_none());
        let mut bad = answer.clone();
        bad[0] = 2;
        assert!(pq_check_host_answer(&bad, &msg, None).is_none());
        let mut bad = answer.clone();
        let n = bad.len();
        bad[n - 10] ^= 1;
        assert!(pq_check_host_answer(&bad, &msg, None).is_none());
        // Swapping in another Ed25519 key breaks the co-signature.
        let mut bad = answer.clone();
        bad[1 + crate::pq::PQ_PUBLIC_LEN] ^= 1;
        assert!(pq_check_host_answer(&bad, &msg, None).is_none());
        assert!(pq_check_host_answer(&[], &msg, None).is_none());
    }

    #[test]
    fn pq_cosignatures_cover_the_ed25519_key_and_message() {
        let s = PqSecret::from_seed([1u8; 32]);
        let (_, ed) = generate();
        let (_, ed2) = generate();
        let m = address_record_message("https://a.example", 5);
        let sig = pq_sign(&s, &ed, &m);
        assert!(pq_verify(&s.public(), &ed, &m, &sig));
        assert!(!pq_verify(&s.public(), &ed2, &m, &sig));
        assert!(!pq_verify(&s.public(), &ed, &address_record_message("https://a.example", 6), &sig));
        assert!(!pq_verify(&PqSecret::from_seed([2u8; 32]).public(), &ed, &m, &sig));
        assert!(!pq_verify(&s.public(), &ed[..31], &m, &sig));
    }

    #[test]
    fn pq_ids_round_trip_in_one_spelling() {
        for seed in [[0u8; 32], [0xffu8; 32], [0x5au8; 32]] {
            let id = PqSecret::from_seed(seed).public().id();
            let b = pq_id_b32(&id);
            assert_eq!(b.len(), 52);
            assert_eq!(parse_pq_id(&b), Some(id));
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(parse_pq_id(&hex), Some(id));
        }
        assert_eq!(pq_id_b32(&[0u8; 32]), "a".repeat(52));
        let id = [0xffu8; 32];
        let mut b = pq_id_b32(&id);
        assert!(b.ends_with('q'), "four zero bits at the end");
        b.pop();
        b.push('r');
        assert_eq!(parse_pq_id(&b), None, "non-zero trailing bits");
        assert_eq!(parse_pq_id(&pq_id_b32(&id).to_uppercase()), None, "lower case only");
        assert_eq!(parse_pq_id(&"a".repeat(51)), None);
        assert_eq!(parse_pq_id(&"a".repeat(53)), None);
        assert_eq!(parse_pq_id(&"G".repeat(64)), None);
        assert_eq!(parse_pq_id(""), None);
    }

    #[test]
    fn pq_endorsement_binds_all_three() {
        let (_, ed) = generate();
        let id = [1u8; 32];
        let m = pq_endorsement_message(&ed, &id, "owner");
        assert_ne!(m, pq_endorsement_message(&ed, &[2u8; 32], "owner"));
        assert_ne!(m, pq_endorsement_message(&ed, &id, "owner2"));
        assert_ne!(m, pq_endorsement_message(&generate().1, &id, "owner"));
    }

}
