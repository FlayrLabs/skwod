//! What the bot's program learns about files and other app message kinds, least privilege.
//!
//! A file in a channel travels as `\u{2}skwod/attach|{json}`, and that JSON holds the file's
//! decryption key, its digest and its blob id. Before build 78 the program got that body as
//! the message's `text`. Now it gets the file's metadata only (`attachment`: name, type, size,
//! kind, caption) and asks `skwod-bot` to fetch and decrypt the file (`download`), which checks
//! the request and writes the plaintext where the program asked. Any other app kind
//! (`\u{2}skwod/<kind>|…`) is named (`kind`), never passed on.
//!
//! A maker who runs a program that reads the raw bodies itself opts in, for that bot, with
//! `skwod-bot run --attachment-keys`: the raw body is then passed on as before (as well).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use skwod_core::cards::clean_text;

/// The tag of a message that carries one file.
pub const ATTACH_TAG: &str = "\u{2}skwod/attach|";
/// The largest file a bot downloads (as large as one it may upload).
pub const MAX_DOWNLOAD: u64 = 25 * 1024 * 1024;
/// Key length of an attachment (AES-256 key ‖ HMAC-SHA256 key).
const KEY_LEN: usize = 64;

/// A file's descriptor as the message carries it (key material included: never to the program).
#[derive(Debug, Clone, PartialEq)]
pub struct Descriptor {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub kind: String,
    pub caption: Option<String>,
    pub blob_id: String,
    /// `None` when the descriptor's key or digest is missing or not the current scheme (a
    /// build ≤ 40 file): its metadata is shown, it cannot be downloaded here.
    pub secret: Option<(Vec<u8>, Vec<u8>)>,
}

impl Descriptor {
    /// What the program may know: no key, digest, blob id, download token or preview.
    pub fn public(&self) -> Value {
        let mut v = json!({ "name": self.name, "mime": self.mime, "size": self.size, "kind": self.kind });
        if let Some(c) = &self.caption {
            v["caption"] = json!(c);
        }
        v
    }

    /// The exact ciphertext length the blob must have (IV ‖ AES-CBC over the padded file with
    /// PKCS#7 ‖ HMAC), so the download never reads more.
    pub fn ciphertext_len(&self) -> Option<u64> {
        let plain = usize::try_from(self.size).ok()?;
        let padded = skwod_crypto::attachment::padded_size(plain);
        Some((16 + (padded / 16 + 1) * 16 + 32) as u64)
    }
}

/// A message body as the program sees it: its words, and what the app kinds in it are.
#[derive(Debug, PartialEq)]
pub struct Shown {
    pub text: String,
    pub attachment: Option<Value>,
    /// The app kind of a `\u{2}skwod/<kind>|…` body that is not a file (`music`, …).
    pub kind: Option<String>,
}

/// Parse a file's descriptor out of a raw body (after its invisible trailers are removed).
pub fn descriptor(raw: &str) -> Option<Descriptor> {
    let body = clean_text(raw);
    let json: Value = serde_json::from_str(body.strip_prefix(ATTACH_TAG)?).ok()?;
    let s = |k: &str| json.get(k).and_then(Value::as_str).map(str::to_string);
    let blob_id = s("blobId").filter(|b| !b.is_empty() && b.len() <= 128)?;
    let key = s("keyB64").and_then(|k| B64.decode(k).ok()).filter(|k| k.len() == KEY_LEN);
    let digest = s("digestB64").and_then(|d| B64.decode(d).ok()).filter(|d| d.len() == 32);
    Some(Descriptor {
        name: s("name").map(|n| clean_text(&n).replace('\u{2}', "")).filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "file".into()),
        mime: s("mime").filter(|m| m.len() <= 200).unwrap_or_else(|| "application/octet-stream".into()),
        size: json.get("size").and_then(Value::as_u64).unwrap_or(0),
        kind: s("kind").filter(|k| matches!(k.as_str(), "image" | "video" | "audio" | "file")).unwrap_or_else(|| "file".into()),
        caption: s("caption").map(|c| clean_text(&c)).filter(|c| !c.trim().is_empty()),
        blob_id,
        secret: key.zip(digest),
    })
}

/// What the program gets for a raw body. `keys`: the maker opted in to raw bodies.
pub fn shown(raw: &str, keys: bool) -> Shown {
    let clean = clean_text(raw);
    if let Some(d) = descriptor(raw) {
        let text = if keys { clean } else { d.caption.clone().unwrap_or_default() };
        return Shown { text, attachment: Some(d.public()), kind: None };
    }
    if let Some(rest) = clean.strip_prefix("\u{2}skwod/") {
        let kind: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(32).collect();
        let text = if keys { clean.clone() } else { String::new() };
        return Shown { text, attachment: None, kind: Some(if kind.is_empty() { "unknown".into() } else { kind }) };
    }
    Shown { text: clean, attachment: None, kind: None }
}

/// The file name to save as: the descriptor's, with nothing that names another directory.
pub fn safe_name(name: &str) -> String {
    let n: String = name.chars().map(|c| if c == '/' || c == '\\' || c == '\0' || c.is_control() { '_' } else { c }).take(200).collect();
    let n = n.trim().trim_start_matches('.').to_string();
    if n.is_empty() {
        "file".into()
    } else {
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(extra: &str) -> String {
        let key = B64.encode([7u8; 64]);
        let digest = B64.encode([9u8; 32]);
        format!("{ATTACH_TAG}{{\"name\":\"report.pdf\",\"mime\":\"application/pdf\",\"size\":1234,\"kind\":\"file\",\"blobId\":\"6f1c0e1e-3a3b-4f0e-9b1a-1b2c3d4e5f60\",\"keyB64\":\"{key}\",\"digestB64\":\"{digest}\",\"thumbB64\":\"AAAA\",\"token\":\"tok\"{extra}}}")
    }

    /// The program gets the file's metadata only: never its key, digest, blob id, download
    /// token or preview, in `text` or anywhere else.
    #[test]
    fn a_file_reaches_the_program_as_metadata_without_its_key() {
        let raw = body(",\"caption\":\"Q3 numbers\"");
        let s = shown(&raw, false);
        assert_eq!(s.text, "Q3 numbers");
        assert_eq!(s.attachment, Some(json!({ "name": "report.pdf", "mime": "application/pdf", "size": 1234, "kind": "file", "caption": "Q3 numbers" })));
        let all = serde_json::to_string(&json!({ "text": s.text, "attachment": s.attachment })).unwrap();
        for secret in [B64.encode([7u8; 64]), B64.encode([9u8; 32]), "6f1c0e1e".into(), "tok".into(), "AAAA".into(), "keyB64".into()] {
            assert!(!all.contains(&secret), "{secret} reached the program");
        }
        // No caption: no words.
        assert_eq!(shown(&body(""), false).text, "");
    }

    #[test]
    fn a_maker_who_opts_in_gets_the_raw_body_as_before() {
        let raw = body("");
        let s = shown(&raw, true);
        assert!(s.text.starts_with(ATTACH_TAG) && s.text.contains("keyB64"));
        assert!(s.attachment.is_some());
    }

    #[test]
    fn other_app_kinds_are_named_never_passed_on() {
        let s = shown("\u{2}skwod/music|{\"id\":\"1\"}", false);
        assert_eq!((s.text.as_str(), s.kind.as_deref(), s.attachment), ("", Some("music"), None));
        assert_eq!(shown("\u{2}skwod/|x", false).kind.as_deref(), Some("unknown"));
        assert_eq!(shown("\u{2}skwod/attach|not json", false).kind.as_deref(), Some("attach"));
        assert_eq!(shown("\u{2}skwod/attach|not json", false).text, "");
        // Plain words are untouched.
        assert_eq!(shown("hello /ping", false), Shown { text: "hello /ping".into(), attachment: None, kind: None });
    }

    #[test]
    fn descriptors_are_parsed_strictly() {
        let d = descriptor(&body("")).unwrap();
        assert_eq!(d.secret.as_ref().map(|(k, g)| (k.len(), g.len())), Some((64, 32)));
        assert_eq!(d.ciphertext_len(), Some(16 + (skwod_crypto::attachment::padded_size(1234) as u64 / 16 + 1) * 16 + 32));
        // A build ≤ 40 file (bare 32-byte key, no digest): metadata, no download.
        let old = format!("{ATTACH_TAG}{{\"name\":\"a\",\"size\":3,\"blobId\":\"b\",\"keyB64\":\"{}\"}}", B64.encode([1u8; 32]));
        assert_eq!(descriptor(&old).unwrap().secret, None);
        assert!(descriptor("\u{2}skwod/attach|{}").is_none(), "no blob id");
        assert!(descriptor("x\u{2}skwod/attach|{\"blobId\":\"b\"}").is_none());
    }

    #[test]
    fn a_saved_file_name_never_leaves_the_chosen_directory() {
        assert_eq!(safe_name("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(safe_name(".hidden"), "hidden");
        assert_eq!(safe_name("a\\b\nc"), "a_b_c");
        assert_eq!(safe_name(""), "file");
        assert_eq!(safe_name("photo.jpg"), "photo.jpg");
    }
}
