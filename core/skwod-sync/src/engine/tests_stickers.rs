//! 0.57: a custom sticker is sealed under the skwod's space key, bound to the skwod and to its
//! own id (`stickers.rs`). The host stores ciphertext only and cannot read, alter or move it.

use super::*;
use crate::engine::stickers::*;

const KEY: [u8; 32] = [7u8; 32];
const ID: &str = "00000000-0000-4000-8000-000000000001";
const OTHER_ID: &str = "00000000-0000-4000-8000-000000000002";
/// Stand-in picture bytes (the core does not decode pictures; the apps do, bounded).
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n a small png";

fn member(user: &str, device: &str) -> Engine {
    let mut e = engine(user, device);
    e.spaces.insert("s".into(), KEY);
    e
}

#[test]
fn a_sealed_sticker_opens_for_members_under_its_own_skwod_and_id_only() {
    let sealed = Engine::seal_sticker(&KEY, "s", ID, "  party\u{7} parrot ", PNG, "me").unwrap();
    // The ciphertext carries neither the picture, the name nor who added it in the clear.
    let raw = B64.decode(&sealed).unwrap();
    assert!(!raw.windows(PNG.len()).any(|w| w == PNG));
    assert!(!raw.windows(4).any(|w| w == b"\x89PNG"));
    assert!(!raw.windows(5).any(|w| w == b"party"));

    let reader = member("you", "y1");
    let s = reader.open_sticker("s", ID, &sealed).expect("a member opens it");
    assert_eq!((s.id.as_str(), s.name.as_str(), s.mime.as_str(), s.by.as_str(), s.image.as_slice()), (ID, "party parrot", "image/png", "me", PNG));

    // No key, or another skwod's key: nothing.
    let mut outsider = engine("eve", "e1");
    assert!(outsider.open_sticker("s", ID, &sealed).is_none(), "no space key");
    outsider.spaces.insert("s".into(), [8u8; 32]);
    assert!(outsider.open_sticker("s", ID, &sealed).is_none(), "wrong key");
    // Served under another id of the same skwod (the host swapping two stickers): nothing.
    assert!(reader.open_sticker("s", OTHER_ID, &sealed).is_none(), "moved to another id");
    // Moved to another skwod that happens to share the key: the AAD binds it to "s".
    let mut other = engine("you", "y1");
    other.spaces.insert("t".into(), KEY);
    assert!(other.open_sticker("t", ID, &sealed).is_none(), "moved to another skwod");
    // One flipped bit anywhere: nothing.
    for i in [0, raw.len() / 2, raw.len() - 1] {
        let mut bad = raw.clone();
        bad[i] ^= 1;
        assert!(reader.open_sticker("s", ID, &B64.encode(bad)).is_none(), "tampered at {i}");
    }
    assert!(reader.open_sticker("s", ID, "not base64!").is_none());
    // Sealed like a NAME (another AAD) under the same key: not a sticker.
    let name = B64.encode(skwod_crypto::aead::seal(&KEY, b"skwod/space-name", b"Crew"));
    assert!(reader.open_sticker("s", ID, &name).is_none());
}

#[test]
fn only_small_pictures_with_a_name_are_sealed_or_accepted() {
    assert_eq!(sticker_mime(PNG), Some("image/png"));
    assert_eq!(sticker_mime(b"GIF89a..."), Some("image/gif"));
    assert_eq!(sticker_mime(b"RIFF\x10\x00\x00\x00WEBPVP8 "), Some("image/webp"));
    for bad in [&b"<svg onload=alert(1)>"[..], b"\xFF\xD8\xFF\xE0 jpeg", b"RIFF\x10\x00\x00\x00WAVE", b"MZ\x90\x00", b""] {
        assert_eq!(sticker_mime(bad), None);
        assert!(Engine::seal_sticker(&KEY, "s", ID, "x", bad, "me").is_err());
    }
    assert!(Engine::seal_sticker(&KEY, "s", ID, "", PNG, "me").is_err(), "no name");
    assert!(Engine::seal_sticker(&KEY, "s", ID, " \u{0}\n ", PNG, "me").is_err(), "a name of nothing");
    let mut big = PNG.to_vec();
    big.resize(MAX_STICKER_IMAGE, 0);
    assert!(Engine::seal_sticker(&KEY, "s", ID, "big", &big, "me").is_ok(), "exactly the cap");
    big.push(0);
    assert!(Engine::seal_sticker(&KEY, "s", ID, "big", &big, "me").is_err(), "one byte more");
    assert_eq!(clean_sticker_name(&"é".repeat(40)).chars().count(), MAX_STICKER_NAME);

    // A member with Manage Server seals what the app would not: not a picture, too large, a
    // name with control characters, a label that lies about the bytes. Readers do not take it.
    let reader = member("you", "y1");
    let forge = |s: StickerV1| B64.encode(skwod_crypto::aead::seal(&KEY, &sticker_aad("s", ID), &postcard::to_stdvec(&s).unwrap()));
    assert!(reader.open_sticker("s", ID, &forge(StickerV1 { name: "x".into(), mime: "image/png".into(), by: "eve".into(), image: b"<html>".to_vec() })).is_none());
    assert!(reader.open_sticker("s", ID, &forge(StickerV1 { name: "x".into(), mime: "image/png".into(), by: "eve".into(), image: big.clone() })).is_none());
    assert!(reader.open_sticker("s", ID, &forge(StickerV1 { name: "x".into(), mime: "image/png".into(), by: "eve".into(), image: vec![] })).is_none());
    let lied = reader.open_sticker("s", ID, &forge(StickerV1 { name: "a\u{202e}\u{7}b\n".into(), mime: "text/html".into(), by: "e".repeat(500), image: b"GIF89a....".to_vec() })).unwrap();
    assert_eq!(lied.mime, "image/gif", "the kind is what the bytes are");
    assert!(!lied.name.chars().any(|c| c.is_control() && c != '\u{202e}'));
    assert_eq!(lied.by.len(), 64);
}

#[tokio::test]
async fn ids_are_fresh_uuids_and_nothing_is_asked_of_the_host_for_what_cannot_be_opened() {
    // No space key for the skwod, or an id that is not one: answered here, no request made
    // (the engine's host is unreachable in this test, so a request would be an error).
    let stranger = engine("eve", "e1");
    assert_eq!(stranger.sticker("s", ID).await.unwrap(), None);
    let reader = member("you", "y1");
    assert_eq!(reader.sticker("s", "../../auth/me").await.unwrap(), None);
    assert!(reader.remove_sticker("s", "not-an-id").await.is_err());
    assert!(stranger.add_sticker("s", "x", PNG).await.is_err(), "no space key: nothing is sealed");
}
