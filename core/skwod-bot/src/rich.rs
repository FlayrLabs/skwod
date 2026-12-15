//! Cards, buttons, menus and files (docs/BOTS.md "Cards, buttons and menus"): what the program
//! writes, made into what `skwod_core::cards` sends, and the rules a press passes before the
//! program hears of it.

use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};
use skwod_core::cards::{self, BotCard, BotCardImage, BotMessage, BotPress, BotRow};
use skwod_core::PreparedUpload;

/// The largest file a bot sends.
pub const MAX_FILE: u64 = 25 * 1024 * 1024;
/// The largest picture on a card (apps fetch it by themselves).
pub const MAX_CARD_IMAGE: u64 = 4 * 1024 * 1024;
/// The host's limit on attachments per message.
const MAX_IMAGES: usize = 10;

/// A picture the program named by its path.
#[derive(Debug, Clone, PartialEq)]
pub struct ImageJob {
    card: usize,
    thumbnail: bool,
    pub path: PathBuf,
    alt: String,
}

fn stand_in() -> BotCardImage {
    BotCardImage { blob: "00000000-0000-4000-8000-000000000000".into(), key: "AA==".into(), digest: "AA==".into(), size: 1, mime: "image/png".into(), alt: String::new() }
}

/// The words the program put in a card or on a control, as plain as its text
/// (`cards::program_text`).
fn clean(v: &mut Value) {
    match v {
        Value::String(s) => *s = cards::program_text(s),
        Value::Array(list) => list.iter_mut().for_each(clean),
        Value::Object(o) => o.values_mut().for_each(clean),
        _ => {}
    }
}

/// Does this request carry cards or controls?
pub fn is_rich(cards: &Option<Value>, rows: &Option<Value>) -> bool {
    cards.is_some() || rows.is_some()
}

/// Check and build a message's cards and controls. `before` is the message as it stands (an
/// edit), whose pictures `"keep"` keeps. New pictures come back as jobs, with a stand-in on the
/// card until each is uploaded ([`put_image`]).
pub fn build(cards: Option<Value>, rows: Option<Value>, text: &str, creator: &str, before: Option<&BotMessage>, rev: String) -> Result<(BotMessage, Vec<ImageJob>), String> {
    let mut jobs = Vec::new();
    let mut list = Vec::new();
    let Value::Array(raw) = cards.unwrap_or_else(|| json!([])) else { return Err("cards is a list".into()) };
    for (i, mut card) in raw.into_iter().enumerate() {
        let Some(obj) = card.as_object_mut() else { return Err("a card is an object".into()) };
        let mut slot = |name: &str, thumbnail: bool| -> Result<Option<BotCardImage>, String> {
            let Some(v) = obj.remove(name).filter(|v| !v.is_null()) else { return Ok(None) };
            if v.as_str() == Some("keep") {
                let kept = before.and_then(|m| m.cards.get(i)).and_then(|c| if thumbnail { c.thumbnail.clone() } else { c.image.clone() });
                return kept.map(Some).ok_or_else(|| format!("there is no {name} to keep on card {}", i + 1));
            }
            let path = v["path"].as_str().filter(|p| !p.is_empty()).ok_or_else(|| format!("{name} is {{\"path\": …, \"alt\": …}} (a file on this computer; never a web address), or \"keep\" in an edit"))?;
            let alt = cards::program_text(v["alt"].as_str().unwrap_or_default());
            jobs.push(ImageJob { card: i, thumbnail, path: path.into(), alt: alt.clone() });
            let mut s = stand_in();
            s.alt.clone_from(&alt);
            Ok(Some(s))
        };
        let (image, thumbnail) = (slot("image", false)?, slot("thumbnail", true)?);
        clean(&mut card);
        let mut c: BotCard = serde_json::from_value(card).map_err(|e| format!("card {}: {e}", i + 1))?;
        (c.image, c.thumbnail) = (image, thumbnail);
        list.push(c);
    }
    if !jobs.is_empty() && before.is_some() {
        return Err("an edit cannot add a picture: send a new message, or use \"keep\"".into());
    }
    if jobs.len() > MAX_IMAGES {
        return Err("at most 10 pictures in a message".into());
    }
    let mut rows = rows.unwrap_or_else(|| json!([]));
    clean(&mut rows);
    let mut rows: Vec<BotRow> = serde_json::from_value(rows).map_err(|e| format!("rows: {e}"))?;
    let resolve = |allow: &mut Vec<String>| -> Result<(), String> {
        for who in allow.iter_mut() {
            match who.as_str() {
                // The one person a bot knows for certain (the setup code proved their device).
                "creator" => *who = creator.to_string(),
                // Only the host could say who that is, and it is not believed.
                "owner" => return Err("allow takes user ids and \"creator\"; a bot cannot verify who the skwod's owner is".into()),
                _ => {}
            }
        }
        allow.dedup();
        Ok(())
    };
    for row in &mut rows {
        for b in &mut row.buttons {
            if b.style.is_empty() {
                b.style = if b.url.is_some() { "link" } else { "secondary" }.into();
            }
            resolve(&mut b.allow)?;
        }
        if let Some(s) = &mut row.select {
            resolve(&mut s.allow)?;
        }
    }
    let m = BotMessage { rev, fallback: text.trim().is_empty(), cards: list, rows };
    m.check()?;
    Ok((m, jobs))
}

/// The upload of `job` is done: put it on its card.
pub fn put_image(m: &mut BotMessage, job: &ImageJob, up: &PreparedUpload, blob: String, mime: &str) {
    let Some(card) = m.cards.get_mut(job.card) else { return };
    let image = BotCardImage { blob, key: B64.encode(&up.key), digest: B64.encode(&up.digest), size: i64::try_from(up.plaintext_len).unwrap_or(0), mime: mime.into(), alt: job.alt.clone() };
    if job.thumbnail {
        card.thumbnail = Some(image);
    } else {
        card.image = Some(image);
    }
}

/// The text to send: the program's, or the cards in words when it wrote none.
pub fn text_of(m: &BotMessage, text: &str) -> Result<String, String> {
    let plain;
    let visible = if m.fallback {
        plain = m.plain();
        plain.as_str()
    } else {
        text
    };
    cards::encode_bot_message(visible, m).map_err(str::to_string)
}

/// What the program is told about the message that was pressed.
pub fn describe(text: &str, m: &BotMessage) -> Value {
    let mut cards = json!(m.cards);
    // The program never gets a key, not even of its own picture.
    if let Some(list) = cards.as_array_mut() {
        for c in list {
            for k in ["image", "thumbnail"] {
                if c.get(k).is_some() {
                    c[k] = json!("keep");
                }
            }
        }
    }
    json!({ "text": if m.fallback { "" } else { cards::visible_text(text) }, "cards": cards, "rows": m.rows })
}

/// A press, as it reached the bot. Everything but `body` is what the engine proved or the cache
/// holds.
pub struct Pressed<'a> {
    pub press: &'a BotPress,
    /// The verified author of the press.
    pub by: &'a str,
    pub edited: bool,
    pub by_bot: bool,
    /// The bot's own message in THAT channel, as it stands now.
    pub target: Option<&'a BotMessage>,
    pub now: i64,
}

/// Every rule a press passes before the program hears of it.
pub fn check_press(p: &Pressed<'_>, bot_id: &str) -> Result<(), &'static str> {
    if p.press.bot != bot_id {
        return Err("for another bot");
    }
    if p.by.is_empty() || p.by == bot_id || p.by_bot {
        return Err("not from a person");
    }
    if p.edited {
        return Err("an edited press");
    }
    if !p.press.is_fresh(p.now) {
        return Err("too old");
    }
    let m = p.target.ok_or("not on a message of this bot in that channel")?;
    if m.rev != p.press.rev {
        return Err("the message has changed since");
    }
    m.may_press(p.by, &p.press.action, &p.press.values)
}

/// What a file is, from its name; pictures also from their first bytes.
pub fn file_type(path: &Path, head: &[u8]) -> (&'static str, &'static str) {
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("image", "image/png");
    }
    if head.starts_with(b"\xFF\xD8\xFF") {
        return ("image", "image/jpeg");
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return ("image", "image/gif");
    }
    if head.len() >= 12 && head.starts_with(b"RIFF") && &head[8..12] == b"WEBP" {
        return ("image", "image/webp");
    }
    match path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase().as_str() {
        "mp4" => ("video", "video/mp4"),
        "mov" => ("video", "video/quicktime"),
        "mp3" => ("audio", "audio/mpeg"),
        "m4a" => ("audio", "audio/mp4"),
        "wav" => ("audio", "audio/wav"),
        "pdf" => ("file", "application/pdf"),
        "csv" => ("file", "text/csv"),
        "txt" | "log" | "md" => ("file", "text/plain"),
        "json" => ("file", "application/json"),
        "zip" => ("file", "application/zip"),
        _ => ("file", "application/octet-stream"),
    }
}

/// A small JPEG of a PNG or JPEG picture (what apps draw before they fetch the file), or nothing.
pub fn preview(bytes: &[u8]) -> Option<String> {
    use image::{ImageReader, Limits};
    let mut reader = ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(12_000);
    limits.max_image_height = Some(12_000);
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let small = reader.decode().ok()?.thumbnail(480, 480).to_rgba8();
    // A transparent chart is drawn on white, not black.
    let flat = image::RgbImage::from_fn(small.width(), small.height(), |x, y| {
        let [r, g, b, a] = small.get_pixel(x, y).0;
        let on_white = |c: u8| ((u32::from(c) * u32::from(a) + 255 * (255 - u32::from(a))) / 255) as u8;
        image::Rgb([on_white(r), on_white(g), on_white(b)])
    });
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 70).encode_image(&flat).ok()?;
    (out.len() <= 40 * 1024).then(|| B64.encode(out))
}

/// The body of a message that carries one file (the form the apps send).
pub fn attachment_body(name: &str, kind: &str, mime: &str, up: &PreparedUpload, blob: &str, thumb: Option<String>, caption: Option<&str>) -> String {
    let mut v = json!({
        "name": cards::program_text(name), "mime": mime, "size": up.plaintext_len, "kind": kind, "blobId": blob,
        "keyB64": B64.encode(&up.key), "digestB64": B64.encode(&up.digest),
    });
    if let Some(t) = thumb {
        v["thumbB64"] = json!(t);
    }
    if let Some(c) = caption.filter(|c| !c.trim().is_empty()) {
        v["caption"] = json!(c);
    }
    format!("\u{2}skwod/attach|{v}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built(cards: Value, rows: Value) -> Result<(BotMessage, Vec<ImageJob>), String> {
        build(Some(cards), Some(rows), "", "maker-id", None, "r1".into())
    }

    #[test]
    fn a_program_writes_cards_and_buttons() {
        let (m, jobs) = built(
            json!([{ "title": "Deploy", "color": "#ff0000", "image": { "path": "/tmp/chart.png", "alt": "CPU" } }]),
            json!([{ "buttons": [{ "id": "ok", "label": "Approve", "style": "success", "allow": ["creator", "u3"] }, { "label": "Logs", "url": "https://example.com" }, { "id": "x", "label": "Plain" }] }]),
        )
        .unwrap();
        assert_eq!(m.rows[0].buttons[0].allow, ["maker-id", "u3"]);
        assert_eq!((m.rows[0].buttons[1].style.as_str(), m.rows[0].buttons[2].style.as_str()), ("link", "secondary"));
        assert_eq!(jobs.len(), 1);
        assert!(m.fallback && m.plain().contains("[picture: CPU]"));
        let text = text_of(&m, "").unwrap();
        assert_eq!(skwod_core::cards::bot_message(text.clone()).as_ref(), Some(&m));
        // What the program is told back holds no key and can be sent straight into an edit.
        let told = describe(&text, &m);
        assert_eq!(told["cards"][0]["image"], "keep");
        assert!(!told.to_string().contains("digest"));
        let (again, jobs) = build(Some(told["cards"].clone()), Some(told["rows"].clone()), "", "maker-id", Some(&m), "r2".into()).unwrap();
        assert!(jobs.is_empty() && again.cards == m.cards && again.rows == m.rows && again.rev == "r2");
    }

    #[test]
    fn a_members_trailer_in_a_card_is_dropped() {
        let (m, _) = built(json!([{ "title": "x" }]), json!([{ "buttons": [{ "id": "a", "label": "Go" }] }])).unwrap();
        let forged = text_of(&m, "").unwrap();
        let (again, _) = built(json!([{ "title": "y", "description": forged }]), json!([{ "buttons": [{ "id": "b", "label": format!("Go{}", &forged[forged.find('\u{2063}').unwrap()..]) }] }])).unwrap();
        assert_eq!(again.cards[0].description.as_deref(), Some(m.plain().as_str()));
        assert_eq!(again.rows[0].buttons[0].label, "Go");
        assert_eq!(cards::bot_message(text_of(&again, &forged).unwrap()), Some(again));
    }

    #[test]
    fn bad_cards_are_refused_with_a_reason() {
        for (c, r) in [
            (json!({}), json!([])),
            (json!([]), json!([])),
            (json!([{ "title": 1 }]), json!([])),
            (json!([{ "title": "x", "image": "https://example.com/a.png" }]), json!([])),
            (json!([{ "title": "x", "image": "keep" }]), json!([])),
            (json!([{ "title": "x", "url": "http://example.com" }]), json!([])),
            (json!([]), json!([{ "buttons": [{ "id": "a b", "label": "x" }] }])),
            (json!([]), json!([{ "buttons": [{ "id": "a", "label": "x", "url": "https://example.com" }] }])),
        ] {
            assert!(built(c.clone(), r.clone()).is_err(), "{c} {r}");
        }
        let rows = json!([{ "buttons": [{ "id": "a", "label": "x", "allow": ["owner"] }] }]);
        assert!(build(None, Some(rows), "t", "c", None, "r".into()).is_err(), "never a button for someone this bot cannot verify");
    }

    #[test]
    fn every_way_a_press_is_refused() {
        let (m, _) = built(json!([]), json!([{ "buttons": [{ "id": "ok", "label": "OK", "allow": ["creator"] }, { "id": "any", "label": "Any" }, { "id": "off", "label": "Off", "disabled": true }] }])).unwrap();
        let press = |action: &str| BotPress { bot: "b".into(), message: "m".into(), rev: "r1".into(), action: action.into(), values: vec![], at: 1_000_000 };
        fn at<'a>(p: &'a BotPress, by: &'a str, target: Option<&'a BotMessage>) -> Pressed<'a> {
            Pressed { press: p, by, edited: false, by_bot: false, target, now: 1_000_000 }
        }
        let ok = press("ok");
        assert!(check_press(&at(&ok, "maker-id", Some(&m)), "b").is_ok());
        assert!(check_press(&at(&ok, "someone", Some(&m)), "b").is_err(), "not on the allow list");
        assert!(check_press(&at(&press("any"), "someone", Some(&m)), "b").is_ok());
        assert!(check_press(&at(&press("off"), "maker-id", Some(&m)), "b").is_err(), "turned off");
        assert!(check_press(&at(&press("nope"), "maker-id", Some(&m)), "b").is_err(), "not on the message");
        assert!(check_press(&at(&ok, "maker-id", Some(&m)), "other").is_err(), "another bot's");
        assert!(check_press(&at(&ok, "maker-id", None), "b").is_err(), "not this bot's message, or another channel's");
        assert!(check_press(&at(&ok, "", Some(&m)), "b").is_err());
        assert!(check_press(&Pressed { by_bot: true, ..at(&press("any"), "x_bot", Some(&m)) }, "b").is_err());
        assert!(check_press(&Pressed { edited: true, ..at(&ok, "maker-id", Some(&m)) }, "b").is_err());
        assert!(check_press(&Pressed { now: 1_000_000 + cards::PRESS_WINDOW_MS + 1, ..at(&ok, "maker-id", Some(&m)) }, "b").is_err(), "held back by the host");
        let newer = BotMessage { rev: "r2".into(), ..m };
        assert!(check_press(&at(&ok, "maker-id", Some(&newer)), "b").is_err(), "pressed before the message changed");
    }

    #[test]
    fn files_are_known_by_their_bytes_and_pictures_get_a_preview() {
        assert_eq!(file_type(Path::new("a.txt"), b"\x89PNG\r\n\x1a\nxxxx"), ("image", "image/png"));
        assert_eq!(file_type(Path::new("a.png"), b"#!/bin/sh"), ("file", "application/octet-stream"));
        assert_eq!(file_type(Path::new("a.csv"), b"a,b"), ("file", "text/csv"));
        let mut png = Vec::new();
        image::DynamicImage::new_rgba8(900, 300).write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
        let thumb = B64.decode(preview(&png).unwrap()).unwrap();
        let small = image::load_from_memory(&thumb).unwrap().to_rgb8();
        assert_eq!((small.width(), small.height()), (480, 160));
        assert!(small.get_pixel(5, 5).0.iter().all(|c| *c > 250), "transparent becomes white");
        assert_eq!(preview(b"not a picture"), None);
    }
}
