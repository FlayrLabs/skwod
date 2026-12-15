//! The invisible trailer at the end of a message's text (0.57, `docs/THREADS-PINS-REPLIES.md` →
//! "The trailer key registry").
//!
//! Both apps have appended mentions this way since build 44: the visible text, then U+2063
//! (invisible separator), then `M1` + compact JSON with every ASCII character c written as the
//! Unicode TAG character U+E0000 + c. It renders as nothing, and an app strips a trailer it
//! recognizes and ignores the keys it does not know. It is inside the end-to-end encrypted text,
//! so the host can neither read nor change it.
//!
//! Every value in it is the SENDER's and is treated as hostile: each key is optional and bounded,
//! anything malformed reads as absent, and nothing here panics on any input.
//!
//! | Key | Meaning | Since |
//! |---|---|---|
//! | `m` | mentions `[[user id, start, length], …]` (UTF-16 offsets into the visible text) | build 44 |
//! | `e` | mentions everyone | build 44 |
//! | `s` | story reference `{ "sid": <story message id>, "srv": <skwod id> }` (direct messages) | 0.57 |
//! | `t` | thread root message id (channels) | 0.58 |
//!
//! Mentions are read here only for their shape (an id and two in-range integers). Whether a range
//! may replace text on screen is the apps' mention-token rule (`MentionCodec.valid` on Apple,
//! `Mentions.valid` on Android), applied to what this returns.

use serde_json::{Map, Value};

/// The separator before the payload.
const SEPARATOR: char = '\u{2063}';
/// TAG characters encode printable ASCII only.
const TAG_BASE: u32 = 0xE0000;
/// The most TAG characters a trailer may have (separator included), as both apps already enforce.
pub const MAX_TRAILER: usize = 4096;
/// The most mentions one message carries.
pub const MAX_MENTIONS: usize = 50;
/// The longest mentioned user id, in bytes.
pub const MAX_MENTION_ID: usize = 128;
/// The longest id in a story reference, in bytes.
pub const MAX_REF_ID: usize = 64;

/// One mention as the sender wrote it (shape-checked only; see the module notes).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TrailerMention {
    pub user_id: String,
    /// UTF-16 offset into the visible text.
    pub start: u32,
    /// UTF-16 length.
    pub length: u32,
}

/// A direct message that replies to a story (`s`). The recipient checks it against its OWN copy
/// of that skwod's feed; it never shows anything the sender attaches.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StoryRef {
    /// The story's channel message id (`sid`).
    pub story_id: String,
    /// The skwod (server) id the story was posted in (`srv`).
    pub server_id: String,
}

/// What a message text's trailer says.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct MessageTrailer {
    /// The text without the trailer (the whole text when there is none, or it is not ours).
    pub visible: String,
    pub mentions: Vec<TrailerMention>,
    pub everyone: bool,
    pub story_ref: Option<StoryRef>,
    /// 0.58 (`t`): the root message of the thread this channel message is a reply in, as the
    /// sender wrote it (shape-checked only: whether it counts is decided against what this device
    /// holds, `Message.thread_root`).
    #[uniffi(default = None)]
    pub thread_root: Option<String>,
}

fn is_tag(c: char) -> bool {
    (TAG_BASE + 0x20..=TAG_BASE + 0x7E).contains(&(c as u32))
}

/// An id inside a reference: 1 to `MAX_REF_ID` bytes of `[A-Za-z0-9._:-]`.
fn ref_id(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?;
    let ok = !s.is_empty() && s.len() <= MAX_REF_ID && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    ok.then(|| s.to_string())
}

/// A non-negative JSON integer that fits a `u32` (never a float, never a wrapped value).
fn offset(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok())
}

/// Split a received text into its visible part and its trailer. Never fails: a text that has no
/// trailer, or one that is not ours, comes back whole; an oversized or unreadable trailer of ours
/// is stripped and nothing in it is read.
pub fn decode(text: &str) -> MessageTrailer {
    let whole = || MessageTrailer { visible: text.to_string(), ..Default::default() };
    let Some(sep) = text.rfind(SEPARATOR) else { return whole() };
    let tail = &text[sep + SEPARATOR.len_utf8()..];
    if tail.is_empty() || !tail.chars().all(is_tag) {
        return whole();
    }
    let mut out = MessageTrailer { visible: text[..sep].to_string(), ..Default::default() };
    // The payload's TAG characters, as both apps count them when reading.
    if tail.chars().count() > MAX_TRAILER {
        return out;
    }
    let ascii: String = tail.chars().filter_map(|c| char::from_u32(c as u32 - TAG_BASE)).collect();
    let Some(json) = ascii.strip_prefix("M1") else { return out };
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(json) else { return out };
    out.everyone = obj.get("e").and_then(Value::as_bool).unwrap_or(false);
    // A list longer than the cap is refused whole, as the apps do.
    if let Some(Value::Array(list)) = obj.get("m") {
        if list.len() <= MAX_MENTIONS {
            for item in list {
                let Some([uid, start, length]) = item.as_array().map(Vec::as_slice) else { continue };
                let (Some(uid), Some(start), Some(length)) = (uid.as_str(), offset(start), offset(length)) else { continue };
                if uid.is_empty() || uid.len() > MAX_MENTION_ID {
                    continue;
                }
                out.mentions.push(TrailerMention { user_id: uid.to_string(), start, length });
            }
        }
    }
    out.thread_root = ref_id(obj.get("t"));
    if let Some(Value::Object(s)) = obj.get("s") {
        if let (Some(story_id), Some(server_id)) = (ref_id(s.get("sid")), ref_id(s.get("srv"))) {
            out.story_ref = Some(StoryRef { story_id, server_id });
        }
    }
    out
}

/// The text to send: `visible` plus a trailer carrying what `trailer` says (its own `visible` is
/// not used). Nothing is added when there is nothing to say, and a trailer that would pass
/// `MAX_TRAILER` is left off whole (the visible text still goes). Keys are written sorted, as the
/// apps write them; a story reference whose ids break the rules is left out.
pub fn encode(visible: &str, trailer: &MessageTrailer) -> String {
    let mut obj = Map::new();
    if trailer.everyone {
        obj.insert("e".into(), Value::Bool(true));
    }
    let mentions: Vec<Value> = trailer
        .mentions
        .iter()
        .filter(|m| !m.user_id.is_empty() && m.user_id.len() <= MAX_MENTION_ID)
        .take(MAX_MENTIONS)
        .map(|m| Value::Array(vec![Value::String(m.user_id.clone()), m.start.into(), m.length.into()]))
        .collect();
    if !mentions.is_empty() {
        obj.insert("m".into(), Value::Array(mentions));
    }
    if let Some(r) = &trailer.story_ref {
        let (sid, srv) = (Value::String(r.story_id.clone()), Value::String(r.server_id.clone()));
        if ref_id(Some(&sid)).is_some() && ref_id(Some(&srv)).is_some() {
            let mut s = Map::new();
            s.insert("sid".into(), sid);
            s.insert("srv".into(), srv);
            obj.insert("s".into(), Value::Object(s));
        }
    }
    if let Some(root) = trailer.thread_root.as_ref().map(|r| Value::String(r.clone())).filter(|r| ref_id(Some(r)).is_some()) {
        obj.insert("t".into(), root);
    }
    if obj.is_empty() {
        return visible.to_string();
    }
    // `serde_json::Map` keeps keys sorted. Anything outside printable ASCII can only be inside a
    // string: escape it, so every byte of the payload has a TAG character.
    let json = Value::Object(obj).to_string();
    let mut ascii = String::from("M1");
    for c in json.chars() {
        if (' '..='~').contains(&c) {
            ascii.push(c);
        } else {
            let mut buf = [0u16; 2];
            for unit in c.encode_utf16(&mut buf) {
                ascii.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    // Separator included, as both apps count it when writing.
    if ascii.chars().count() + 1 > MAX_TRAILER {
        return visible.to_string();
    }
    let mut out = String::with_capacity(visible.len() + 4 * (ascii.len() + 1));
    out.push_str(visible);
    out.push(SEPARATOR);
    out.extend(ascii.chars().filter_map(|c| char::from_u32(TAG_BASE + c as u32)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tagged(ascii: &str) -> String {
        ascii.chars().map(|c| char::from_u32(TAG_BASE + c as u32).unwrap()).collect()
    }
    fn with(visible: &str, payload: &str) -> String {
        format!("{visible}{SEPARATOR}{}", tagged(payload))
    }
    fn story(sid: &str, srv: &str) -> MessageTrailer {
        MessageTrailer { story_ref: Some(StoryRef { story_id: sid.into(), server_id: srv.into() }), ..Default::default() }
    }

    #[test]
    fn no_trailer_is_the_whole_text() {
        for t in ["", "hello", "a\u{2063}b", "x\u{2063}", "\u{2063}\u{E0041}z"] {
            let d = decode(t);
            assert_eq!(d.visible, t, "{t:?}");
            assert!(d.mentions.is_empty() && !d.everyone && d.story_ref.is_none());
        }
    }

    #[test]
    fn mentions_and_everyone_as_the_apps_write_them() {
        let d = decode(&with("hi @Sam", r#"M1{"e":true,"m":[["u-sam",3,4]]}"#));
        assert_eq!(d.visible, "hi @Sam");
        assert!(d.everyone);
        assert_eq!(d.mentions, vec![TrailerMention { user_id: "u-sam".into(), start: 3, length: 4 }]);
        // The byte form both apps produce today round-trips exactly.
        let again = encode(&d.visible, &d);
        assert_eq!(again, with("hi @Sam", r#"M1{"e":true,"m":[["u-sam",3,4]]}"#));
    }

    #[test]
    fn hostile_mentions_read_as_nothing() {
        for payload in [
            r#"M1{"m":[["u",9223372036854775807,2]]}"#,
            r#"M1{"m":[["u",-1,2]]}"#,
            r#"M1{"m":[["u",0,1e300]]}"#,
            r#"M1{"m":[["u",0,2.5]]}"#,
            r#"M1{"m":[["u",0,99999999999999999999999]]}"#,
            r#"M1{"m":[["",0,2]]}"#,
            r#"M1{"m":[[7,0,2]]}"#,
            r#"M1{"m":[["u",0]]}"#,
            r#"M1{"m":"nope"}"#,
            r#"M1{"m":[["u",0,4294967296]]}"#,
        ] {
            let d = decode(&with("@ab", payload));
            assert_eq!(d.visible, "@ab", "{payload}");
            assert!(d.mentions.is_empty(), "{payload}");
        }
        let long = format!("M1{{\"m\":[{}]}}", vec![r#"["u",0,3]"#; MAX_MENTIONS + 1].join(","));
        assert!(decode(&with("@ab", &long)).mentions.is_empty(), "a list past the cap is refused whole");
        let id = "x".repeat(MAX_MENTION_ID + 1);
        assert!(decode(&with("@ab", &format!(r#"M1{{"m":[["{id}",0,3]]}}"#))).mentions.is_empty());
        // `e` only as a real boolean.
        assert!(!decode(&with("x", r#"M1{"e":1}"#)).everyone);
        assert!(!decode(&with("x", r#"M1{"e":"true"}"#)).everyone);
    }

    #[test]
    fn ours_but_unreadable_is_stripped() {
        for payload in ["M1", "M1{", "M2{}", "M1[]", "M1null", "hello"] {
            let d = decode(&with("hi", payload));
            assert_eq!(d.visible, "hi", "{payload}");
            assert_eq!(d, MessageTrailer { visible: "hi".into(), ..Default::default() });
        }
        // Oversized: stripped, nothing read.
        let big = format!(r#"M1{{"e":true,"x":"{}"}}"#, "a".repeat(MAX_TRAILER));
        let d = decode(&with("hi", &big));
        assert_eq!(d.visible, "hi");
        assert!(!d.everyone);
    }

    #[test]
    fn story_reference_round_trips() {
        let t = encode("so good", &story("m-1234", "srv_9"));
        assert_eq!(t, with("so good", r#"M1{"s":{"sid":"m-1234","srv":"srv_9"}}"#));
        let d = decode(&t);
        assert_eq!(d.visible, "so good");
        assert_eq!(d.story_ref, story("m-1234", "srv_9").story_ref);
        // Unknown keys beside it are ignored; mentions and the reference live together.
        let d = decode(&with("@ab hi", r#"M1{"m":[["u",0,3]],"s":{"sid":"a","srv":"b","x":1},"t":"r","z":[1]}"#));
        assert_eq!(d.mentions.len(), 1);
        assert_eq!(d.story_ref.unwrap().story_id, "a");
    }

    #[test]
    fn hostile_story_references_read_as_absent() {
        let long = "a".repeat(MAX_REF_ID + 1);
        for s in [
            r#""s":"m-1""#.to_string(),
            r#""s":{"sid":"m-1"}"#.into(),
            r#""s":{"srv":"x"}"#.into(),
            r#""s":{"sid":"","srv":"x"}"#.into(),
            r#""s":{"sid":7,"srv":"x"}"#.into(),
            r#""s":{"sid":"a b","srv":"x"}"#.into(),
            r#""s":{"sid":"a/../b","srv":"x"}"#.into(),
            r#""s":{"sid":"\u00e9","srv":"x"}"#.into(),
            r#""s":{"sid":"\u202ex","srv":"x"}"#.into(),
            format!(r#""s":{{"sid":"{long}","srv":"x"}}"#),
            r#""s":[["a","b"]]"#.into(),
        ] {
            let d = decode(&with("hi", &format!("M1{{{s}}}")));
            assert_eq!(d.visible, "hi", "{s}");
            assert!(d.story_ref.is_none(), "{s}");
        }
        // And the encoder never writes one that the decoder would refuse.
        assert_eq!(encode("hi", &story("a b", "x")), "hi");
        assert_eq!(encode("hi", &story(&long, "x")), "hi");
    }

    #[test]
    fn encode_writes_nothing_when_there_is_nothing_to_say_and_escapes_the_rest() {
        assert_eq!(encode("plain", &MessageTrailer::default()), "plain");
        let t = MessageTrailer { mentions: vec![TrailerMention { user_id: "üser".into(), start: 0, length: 3 }], ..Default::default() };
        let out = encode("@ab", &t);
        assert!(out.chars().skip(4).all(is_tag), "every payload character is a TAG character");
        assert_eq!(decode(&out).mentions[0].user_id, "üser", "escaped, and read back");
        // Too many mentions to fit: the trailer is left off whole.
        let many = MessageTrailer {
            mentions: (0..MAX_MENTIONS).map(|i| TrailerMention { user_id: format!("{i}{}", "u".repeat(120)), start: 0, length: 2 }).collect(),
            ..Default::default()
        };
        assert_eq!(encode("@a", &many), "@a");
    }

    #[test]
    fn thread_root_round_trips_beside_mentions_and_hostile_ones_read_as_absent() {
        let root = "3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b";
        let t = MessageTrailer { thread_root: Some(root.into()), ..Default::default() };
        let out = encode("in the thread", &t);
        assert_eq!(out, with("in the thread", &format!(r#"M1{{"t":"{root}"}}"#)));
        assert_eq!(decode(&out).thread_root.as_deref(), Some(root));
        let both = MessageTrailer { mentions: vec![TrailerMention { user_id: "u".into(), start: 0, length: 3 }], ..t.clone() };
        let d = decode(&encode("@ab hi", &both));
        assert_eq!((d.mentions.len(), d.thread_root.as_deref()), (1, Some(root)));
        let long = "a".repeat(MAX_REF_ID + 1);
        for bad in [r#""t":7"#.to_string(), r#""t":"""#.into(), r#""t":"a b""#.into(), r#""t":{"id":"x"}"#.into(), r#""t":"\u202ex""#.into(), format!(r#""t":"{long}""#)] {
            assert!(decode(&with("hi", &format!("M1{{{bad}}}"))).thread_root.is_none(), "{bad}");
        }
        assert_eq!(encode("hi", &MessageTrailer { thread_root: Some("a b".into()), ..Default::default() }), "hi");
    }

    #[test]
    fn never_panics_on_arbitrary_input() {
        let seeds = ["\u{2063}", "\u{E0020}", "\u{E007E}", "M1", "{", "}", "\"", "\u{E004D}\u{E0031}", "é", "\u{10FFFF}", "\u{E0000}", "\u{E007F}"];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..5000 {
            let mut t = String::new();
            for _ in 0..(x % 12) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                t.push_str(seeds[(x % seeds.len() as u64) as usize]);
            }
            let d = decode(&t);
            assert!(t.starts_with(&d.visible));
            let _ = encode(&d.visible, &d);
        }
    }
}
