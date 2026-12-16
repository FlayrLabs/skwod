//! 0.58: bot cards, buttons and menus (docs/BOTS.md "Cards, buttons and menus"). The FFI surface
//! added here is documented in `docs/FFI-CHANGES.md`.
//!
//! **A card** is an ordinary encrypted message whose text ends in an invisible trailer: U+2063,
//! then `C1` + compact JSON in Unicode TAG characters (the form the mentions trailer already
//! uses, `trailer.rs`). The text in front of it is what every app that does not know cards shows,
//! quotes, searches and announces; those apps strip the trailer. So nothing about it is new on
//! the wire or to the host, which sees one opaque message.
//!
//! **A press** is an encrypted channel message too: `U+0002 skwod/press|` + JSON, a kind no app
//! draws, announces or counts. Who pressed is the sender the sealed message itself proves; it can
//! be neither forged nor replayed (a sender-key message opens once, under its own id, in its own
//! channel). It names the bot, the message and that message's revision, so it counts for exactly
//! the buttons the presser saw.
//!
//! Everything decoded here is the sender's and is hostile until checked: the limits below are
//! enforced on every read, a card that breaks any of them is no card (its text still shows), and
//! nothing panics on any input. Apps draw a card ONLY for an author that is a verified bot.

use serde::{Deserialize, Serialize};

use crate::{now_ms, CoreError, SkwodClient};

const SEPARATOR: char = '\u{2063}';
const TAG_BASE: u32 = 0xE0000;
const CARD_PREFIX: &str = "C1";
/// The body tag of a press.
pub const PRESS_TAG: &str = "\u{2}skwod/press|";

/// The longest card trailer, in TAG characters (what every app accepts for the link preview's).
pub const MAX_CARD_TRAILER: usize = 16 * 1024;
pub const MAX_CARDS: usize = 5;
pub const MAX_FIELDS: usize = 15;
pub const MAX_ROWS: usize = 5;
pub const MAX_BUTTONS: usize = 5;
pub const MAX_OPTIONS: usize = 25;
pub const MAX_ALLOW: usize = 20;
const MAX_TITLE: usize = 256;
const MAX_DESCRIPTION: usize = 3000;
const MAX_VALUE: usize = 1024;
const MAX_FOOTER: usize = 300;
const MAX_NAME: usize = 120;
const MAX_LABEL: usize = 80;
const MAX_ID: usize = 64;
const MAX_URL: usize = 2048;
/// The longest press body, in bytes (25 chosen values and the ids fit well inside).
const MAX_PRESS: usize = 4096;
/// How far a press's time may be from the bot's clock, either way. A host that held a press back
/// longer than this cannot have it counted later.
pub const PRESS_WINDOW_MS: i64 = 15 * 60 * 1000;

const STYLES: &[&str] = &["primary", "secondary", "success", "danger", "link"];
const IMAGE_TYPES: &[&str] = &["image/png", "image/jpeg", "image/gif", "image/webp"];

/// A picture on a card: an encrypted attachment of this message (never a web address).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct BotCardImage {
    /// The blob, linked to the message when it was sent.
    pub blob: String,
    /// The 64-byte attachment key and the SHA-256 of the ciphertext, base64.
    pub key: String,
    pub digest: String,
    /// Plaintext bytes.
    pub size: i64,
    /// `image/png`, `image/jpeg`, `image/gif` or `image/webp`.
    pub mime: String,
    /// What the picture shows, for people who cannot see it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub alt: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct BotCardField {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub inline: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(default)]
pub struct BotCard {
    /// `#rrggbb`: the bar down the left edge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Where the title leads (https only; show the host and ask before opening).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The same markdown a message has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<BotCardField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<BotCardImage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<BotCardImage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer: Option<String>,
    /// Milliseconds since 1970.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
}

/// Ask before the press is sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct BotConfirm {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(default)]
pub struct BotButton {
    /// What the bot calls it (empty for a link).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub label: String,
    /// `primary`, `secondary`, `success`, `danger` or `link`.
    pub style: String,
    /// A link's address (https only). A link sends the bot nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub disabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm: Option<BotConfirm>,
    /// User ids that may press it; empty: anyone in the channel. `skwod-bot` enforces it; an app
    /// draws it disabled for everyone else.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct BotOption {
    pub value: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(default)]
pub struct BotSelect {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub placeholder: String,
    pub options: Vec<BotOption>,
    /// How many may be chosen (1 to 1 unless it says otherwise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    #[serde(skip_serializing_if = "is_false")]
    pub disabled: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

/// A line of controls: up to five buttons, or one menu.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(default)]
pub struct BotRow {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub buttons: Vec<BotButton>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub select: Option<BotSelect>,
}

/// The cards and controls of a bot's message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(default)]
pub struct BotMessage {
    /// This version of the message's controls: a press names it, so a press of buttons that have
    /// since been replaced does not count.
    pub rev: String,
    /// The message's text only repeats the cards, for apps that cannot draw them: do not show it
    /// beside them.
    #[serde(skip_serializing_if = "is_false")]
    pub fallback: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cards: Vec<BotCard>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<BotRow>,
}

/// A press as its presser sealed it. Who pressed is the MESSAGE's sender, never in here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotPress {
    pub bot: String,
    pub message: String,
    pub rev: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// The presser's clock.
    pub at: i64,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_tag(c: char) -> bool {
    (TAG_BASE + 0x20..=TAG_BASE + 0x7E).contains(&(c as u32))
}

/// An action or option id: 1 to `MAX_ID` bytes of `[A-Za-z0-9._:-]`.
fn id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Text that may be drawn: in bounds, and nothing that hides or reorders what is around it.
fn text_ok(s: &str, max: usize, lines: bool) -> bool {
    s.chars().count() <= max
        && clean_text(s) == s
        && !s.chars().any(|c| {
            (c.is_control() && !(lines && c == '\n'))
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
        })
}

fn filled(s: &str, max: usize, lines: bool) -> bool {
    !s.trim().is_empty() && text_ok(s, max, lines)
}

/// An https address with a plain host name: no user part, no port tricks, printable ASCII.
fn https_ok(u: &str) -> bool {
    if u.len() > MAX_URL || !u.bytes().all(|b| (0x21..=0x7E).contains(&b)) || u.contains('\\') {
        return false;
    }
    let Some(rest) = u.strip_prefix("https://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = authority.split_once(':').unwrap_or((authority, "443"));
    host.contains('.')
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && port.parse::<u16>().is_ok()
}

fn image_ok(i: &BotCardImage) -> bool {
    let b64 = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    skwod_sync::valid_blob_id(&i.blob) && b64(&i.key, 88) && b64(&i.digest, 44) && i.size > 0 && IMAGE_TYPES.contains(&i.mime.as_str()) && text_ok(&i.alt, MAX_TITLE, false)
}

fn allow_ok(list: &[String]) -> bool {
    list.len() <= MAX_ALLOW && list.iter().all(|u| id_ok(u))
}

impl BotCard {
    fn check(&self) -> Result<(), &'static str> {
        let opt = |s: &Option<String>, max, lines| s.as_deref().is_none_or(|s| filled(s, max, lines));
        if !self.color.as_deref().is_none_or(|c| c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err("a card's color is #rrggbb");
        }
        if !opt(&self.author, MAX_NAME, false) || !opt(&self.title, MAX_TITLE, false) || !opt(&self.footer, MAX_FOOTER, false) {
            return Err("a card's author, title or footer is empty, too long, or has characters that cannot be shown");
        }
        if !opt(&self.description, MAX_DESCRIPTION, true) {
            return Err("a card's description is empty, too long (3000), or has characters that cannot be shown");
        }
        if !self.url.as_deref().is_none_or(https_ok) || (self.url.is_some() && self.title.is_none()) {
            return Err("a card's url is an https address, with a title to put it on");
        }
        if self.fields.len() > MAX_FIELDS || !self.fields.iter().all(|f| filled(&f.name, MAX_TITLE, false) && filled(&f.value, MAX_VALUE, true)) {
            return Err("a card has at most 15 fields, each with a name (256) and a value (1024)");
        }
        if ![&self.image, &self.thumbnail].into_iter().flatten().all(image_ok) {
            return Err("a card's image is not one this version can show");
        }
        if !self.timestamp.is_none_or(|t| (0..=253_402_300_799_000).contains(&t)) {
            return Err("a card's timestamp is milliseconds since 1970");
        }
        let empty = self.title.is_none() && self.description.is_none() && self.author.is_none() && self.fields.is_empty() && self.image.is_none() && self.thumbnail.is_none();
        if empty {
            return Err("a card needs a title, an author, a description, a field or an image");
        }
        Ok(())
    }
}

impl BotButton {
    pub fn is_link(&self) -> bool {
        self.style == "link"
    }

    fn check(&self) -> Result<(), &'static str> {
        if !filled(&self.label, MAX_LABEL, false) {
            return Err("a button's label is 1 to 80 characters");
        }
        if !STYLES.contains(&self.style.as_str()) {
            return Err("a button's style is primary, secondary, success, danger or link");
        }
        if self.is_link() {
            return if self.id.is_empty() && self.allow.is_empty() && self.confirm.is_none() && self.url.as_deref().is_some_and(https_ok) {
                Ok(())
            } else {
                Err("a link button has an https url and no id, allow or confirm")
            };
        }
        if !id_ok(&self.id) || self.url.is_some() {
            return Err("a button's id is 1 to 64 of A-Z, a-z, 0-9 and . _ : -, and only a link has a url");
        }
        if !allow_ok(&self.allow) {
            return Err("allow lists at most 20 user ids");
        }
        if !self.confirm.as_ref().is_none_or(|c| filled(&c.title, MAX_LABEL, false) && c.text.as_deref().is_none_or(|t| filled(t, MAX_FOOTER, true))) {
            return Err("a confirm has a title (80) and maybe a text (300)");
        }
        Ok(())
    }
}

impl BotSelect {
    /// How many options may be chosen.
    pub fn range(&self) -> (usize, usize) {
        let min = self.min.unwrap_or(1) as usize;
        (min, self.max.map_or(min.max(1), |m| m as usize))
    }

    fn check(&self) -> Result<(), &'static str> {
        if !id_ok(&self.id) || !text_ok(&self.placeholder, MAX_LABEL, false) || !allow_ok(&self.allow) {
            return Err("a menu's id, placeholder or allow list is wrong");
        }
        if self.options.is_empty() || self.options.len() > MAX_OPTIONS {
            return Err("a menu has 1 to 25 options");
        }
        for (i, o) in self.options.iter().enumerate() {
            if !id_ok(&o.value) || !filled(&o.label, MAX_LABEL, false) || !o.description.as_deref().is_none_or(|d| filled(d, MAX_NAME, false)) {
                return Err("an option has a value (an id), a label (80) and maybe a description (120)");
            }
            if self.options[..i].iter().any(|p| p.value == o.value) {
                return Err("two options of a menu have the same value");
            }
        }
        let (min, max) = self.range();
        if min < 1 || max < min || max > self.options.len() {
            return Err("a menu's min and max do not fit its options");
        }
        Ok(())
    }
}

/// What an action id stands for in a message.
pub enum BotControl<'a> {
    Button(&'a BotButton),
    Select(&'a BotSelect),
}

impl BotMessage {
    /// Everything a message's cards and controls must be, on the way out and on the way in.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.cards.is_empty() && self.rows.is_empty() {
            return Err("nothing to show");
        }
        if !id_ok(&self.rev) {
            return Err("no revision");
        }
        if self.cards.len() > MAX_CARDS {
            return Err("at most 5 cards");
        }
        if self.rows.len() > MAX_ROWS {
            return Err("at most 5 rows of buttons and menus");
        }
        self.cards.iter().try_for_each(BotCard::check)?;
        let mut ids: Vec<&str> = Vec::new();
        for row in &self.rows {
            match (&row.select, row.buttons.len()) {
                (Some(s), 0) => {
                    s.check()?;
                    ids.push(&s.id);
                }
                (None, 1..=MAX_BUTTONS) => {
                    row.buttons.iter().try_for_each(BotButton::check)?;
                    ids.extend(row.buttons.iter().filter(|b| !b.is_link()).map(|b| b.id.as_str()));
                }
                _ => return Err("a row is 1 to 5 buttons, or one menu"),
            }
        }
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != count {
            return Err("two controls of a message have the same id");
        }
        Ok(())
    }

    pub fn control(&self, action: &str) -> Option<BotControl<'_>> {
        self.rows.iter().find_map(|r| {
            let b = r.buttons.iter().find(|b| !b.is_link() && b.id == action).map(BotControl::Button);
            b.or_else(|| r.select.as_ref().filter(|s| s.id == action).map(BotControl::Select))
        })
    }

    /// May `user` use `action` with `values` as this message stands now? The one rule, asked by
    /// the presser's app before it sends and by `skwod-bot` before it tells the program.
    pub fn may_press(&self, user: &str, action: &str, values: &[String]) -> Result<(), &'static str> {
        let (disabled, allow) = match self.control(action).ok_or("that button is not on this message")? {
            BotControl::Button(b) => {
                if !values.is_empty() {
                    return Err("a button carries no values");
                }
                (b.disabled, &b.allow)
            }
            BotControl::Select(s) => {
                let (min, max) = s.range();
                let distinct = values.iter().enumerate().all(|(i, v)| !values[..i].contains(v));
                if values.len() < min || values.len() > max || !distinct || !values.iter().all(|v| s.options.iter().any(|o| &o.value == v)) {
                    return Err("those choices are not on this menu");
                }
                (s.disabled, &s.allow)
            }
        };
        if disabled {
            return Err("that button is turned off");
        }
        if !allow.is_empty() && !allow.iter().any(|u| u == user) {
            return Err("you can't use that button");
        }
        Ok(())
    }

    /// Every picture on the cards.
    pub fn images(&self) -> impl Iterator<Item = &BotCardImage> {
        self.cards.iter().flat_map(|c| [&c.image, &c.thumbnail].into_iter().flatten())
    }

    /// The cards in words, for apps that cannot draw them, notifications, quotes and search.
    pub fn plain(&self) -> String {
        let mut out: Vec<String> = Vec::new();
        for c in &self.cards {
            let mut lines: Vec<String> = Vec::new();
            lines.extend(c.author.clone());
            if let Some(t) = &c.title {
                lines.push(format!("**{t}**"));
            }
            lines.extend(c.url.clone());
            lines.extend(c.description.clone());
            lines.extend(c.fields.iter().map(|f| format!("{}: {}", f.name, f.value)));
            lines.extend(c.images().map(|i| if i.alt.is_empty() { "[picture]".to_string() } else { format!("[picture: {}]", i.alt) }));
            lines.extend(c.footer.clone());
            out.push(lines.join("\n"));
        }
        let links: Vec<String> = self.rows.iter().flat_map(|r| &r.buttons).filter(|b| b.is_link()).map(|b| format!("{}: {}", b.label, b.url.as_deref().unwrap_or_default())).collect();
        if !links.is_empty() {
            out.push(links.join("\n"));
        }
        let labels: Vec<&str> = self
            .rows
            .iter()
            .flat_map(|r| r.buttons.iter().filter(|b| !b.is_link() && !b.disabled).map(|b| b.label.as_str()).chain(r.select.iter().filter(|s| !s.disabled).map(|s| s.placeholder.as_str())))
            .filter(|l| !l.is_empty())
            .collect();
        if !labels.is_empty() {
            out.push(format!("[{}] (update Skwod to use these)", labels.join("] [")));
        }
        out.join("\n\n")
    }
}

impl BotCard {
    fn images(&self) -> impl Iterator<Item = &BotCardImage> {
        [&self.image, &self.thumbnail].into_iter().flatten()
    }
}

/// `json` with every character outside printable ASCII as a `\u` escape (TAG characters only
/// spell printable ASCII).
fn ascii_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// The text to send: `visible` and the cards behind it. `Err` is a sentence for the bot's maker.
pub fn encode_bot_message(visible: &str, message: &BotMessage) -> Result<String, &'static str> {
    message.check()?;
    let visible = clean_text(visible);
    let visible = visible.trim_end();
    if visible.is_empty() {
        return Err("no text");
    }
    let ascii = format!("{CARD_PREFIX}{}", ascii_json(&serde_json::to_string(message).map_err(|_| "not a card")?));
    if ascii.len() > MAX_CARD_TRAILER {
        return Err("the cards and buttons are too long together (16,000 characters, fewer with emoji or other alphabets)");
    }
    let mut out = String::with_capacity(visible.len() + 3 + ascii.len() * 4);
    out.push_str(visible);
    out.push(SEPARATOR);
    out.extend(ascii.bytes().filter_map(|b| char::from_u32(TAG_BASE + u32::from(b))));
    Ok(out)
}

/// The cards and controls a message text carries, if they are ones this version can show. Draw
/// them ONLY when the message's author is a verified bot (`verified_bot_ids`): anyone can write
/// this trailer, and from anyone else the message is its text. Never fails, never panics.
#[uniffi::export]
pub fn bot_message(text: String) -> Option<BotMessage> {
    let mut end = text.len();
    // The card trailer, or the one just before a mentions trailer (a thread's `t` joins last).
    for _ in 0..3 {
        let sep = text[..end].rfind(SEPARATOR)?;
        let tail = &text[sep + SEPARATOR.len_utf8()..end];
        // Four bytes a character: bounded before it is walked.
        if tail.is_empty() || tail.len() > MAX_CARD_TRAILER * 4 || !tail.chars().all(is_tag) {
            return None;
        }
        let ascii: String = tail.chars().filter_map(|c| char::from_u32(c as u32 - TAG_BASE)).collect();
        if let Some(json) = ascii.strip_prefix(CARD_PREFIX) {
            let m: BotMessage = serde_json::from_str(json).ok()?;
            return m.check().is_ok().then_some(m);
        }
        end = sep;
    }
    None
}

/// `text` without its trailers: what an app that cannot draw cards shows.
pub fn visible_text(text: &str) -> &str {
    let mut out = text;
    while let Some(sep) = out.rfind(SEPARATOR) {
        let tail = &out[sep + SEPARATOR.len_utf8()..];
        if tail.is_empty() || !tail.chars().all(is_tag) {
            break;
        }
        out = &out[..sep];
    }
    out
}

/// Text with nothing invisible in it that an app would read as data: no trailer, and no
/// separator or TAG character anywhere, except a flag emoji's own (England, Scotland, Wales:
/// 🏴, a few tags, the cancel tag). Both ways between a bot's program and its channels pass
/// through this: a member's trailer never reaches the program, and a program that repeats what
/// a member wrote can never be made to post that member's cards and buttons as the bot's own.
/// Only [`encode_bot_message`] adds a trailer to what a bot sends.
pub fn clean_text(text: &str) -> String {
    let text: Vec<char> = visible_text(text).chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        i += 1;
        if c == '\u{1F3F4}' {
            out.push(c);
            let tags = text[i..].iter().take(7).take_while(|c| matches!(**c, '\u{E0030}'..='\u{E0039}' | '\u{E0061}'..='\u{E007A}')).count();
            if (1..=6).contains(&tags) && text.get(i + tags) == Some(&'\u{E007F}') {
                out.extend(&text[i..=i + tags]);
                i += tags + 1;
            }
        } else if c != SEPARATOR && !('\u{E0000}'..='\u{E007F}').contains(&c) {
            out.push(c);
        }
    }
    out
}

/// [`clean_text`] for what a bot's program sends as words: also never one of the app's own
/// message kinds (`U+0002 skwod/…`: files, presses, control messages).
pub fn program_text(text: &str) -> String {
    clean_text(text).replace('\u{2}', "")
}

pub fn encode_press(p: &BotPress) -> Option<String> {
    let body = format!("{PRESS_TAG}{}", serde_json::to_string(p).ok()?);
    (body.len() <= MAX_PRESS).then_some(body)
}

/// Is this body a press at all (readable or not)? Such a message is never shown to a program.
pub fn is_press(text: &str) -> bool {
    text.starts_with(PRESS_TAG)
}

pub fn decode_press(text: &str) -> Option<BotPress> {
    let json = text.strip_prefix(PRESS_TAG).filter(|j| j.len() <= MAX_PRESS)?;
    let p: BotPress = serde_json::from_str(json).ok()?;
    let ok = [&p.bot, &p.message, &p.rev, &p.action].into_iter().all(|s| id_ok(s)) && p.values.len() <= MAX_OPTIONS && p.values.iter().all(|v| id_ok(v));
    ok.then_some(p)
}

impl BotPress {
    /// Was it made about now (on this device's own clock, never the host's)?
    pub fn is_fresh(&self, now: i64) -> bool {
        now.checked_sub(self.at).and_then(i64::checked_abs).is_some_and(|d| d <= PRESS_WINDOW_MS)
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// Press a button (`values` empty) or choose from a menu of a bot's message. Sends now or
    /// fails (`Invalid` with a sentence to show, or the network's error): a press is never queued
    /// for later. Checked here against the message as this device holds it: its author must be a
    /// verified bot of `server_id`, the control must be on it, on, and for this account.
    /// The bot answers by editing its message; returns the press's own message id.
    pub async fn press_bot_button(&self, server_id: String, channel_id: String, message_id: String, action: String, values: Vec<String>) -> Result<String, CoreError> {
        let refuse = |detail: &str| CoreError::Invalid { detail: detail.into() };
        let me = self.me().ok_or_else(|| refuse("You are not signed in."))?;
        let row = self.with_cache(|c| c.message(&format!("channel:{channel_id}"), &message_id).ok().flatten()).flatten();
        let row = row.filter(|r| r.deleted_at.is_none() && r.kind == skwod_sync::cache::KIND_PLAIN).ok_or_else(|| refuse("That message isn't here any more."))?;
        let (Some(bot), Some(text)) = (row.author_id, row.content) else { return Err(refuse("That message isn't here any more.")) };
        if !self.engine.lock().await.verified_bots(&server_id).contains(&bot) {
            return Err(refuse("That message isn't from a bot of this skwod."));
        }
        let card = bot_message(text).ok_or_else(|| refuse("That message has no buttons."))?;
        card.may_press(&me, &action, &values).map_err(refuse)?;
        let body = encode_press(&BotPress { bot, message: message_id, rev: card.rev, action, values, at: now_ms() }).ok_or_else(|| refuse("That is too much to send."))?;
        self.send_channel_message(channel_id, body).await
    }
}

/// For `skwod-bot` only (not exported to the apps).
impl SkwodClient {
    /// The bot's OWN message in that channel, as this device holds it (no network). Nobody
    /// else's, and not one in another channel.
    pub fn bot_cached_text(&self, bot_id: &str, channel_id: &str, message_id: &str) -> Option<String> {
        let row = self.with_cache(|c| c.message(&format!("channel:{channel_id}"), message_id).ok().flatten()).flatten()?;
        own_text(bot_id, row.author_id.as_deref(), row.deleted_at.is_some(), row.content)
    }
}

fn own_text(bot_id: &str, author: Option<&str>, deleted: bool, content: Option<String>) -> Option<String> {
    content.filter(|_| !deleted && author.is_some_and(|a| a == bot_id || a == crate::SELF_AUTHOR))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A member writes a card trailer; a bot repeats it. It is words again, whatever was put
    /// around it, in text and in a card's own text.
    #[test]
    fn a_member_cannot_make_a_bot_repeat_their_buttons() {
        let forged = encode_bot_message("hi", &sample()).unwrap();
        assert!(bot_message(forged.clone()).is_some());
        let trailer = forged.strip_prefix("hi").unwrap();
        let sep = SEPARATOR;
        for text in [forged.clone(), format!("echo: {forged}"), format!("{forged} "), format!("{forged}x{trailer}"), format!("{forged}{trailer}"), format!("{forged}\u{E007F}"), format!("{sep}{forged}{sep}"), format!("\u{2}skwod/press|{forged}")] {
            let sent = program_text(&text);
            assert_eq!(bot_message(sent.clone()), None);
            assert!(sent.contains("hi") && !sent.contains(sep) && !sent.contains('\u{2}') && !sent.chars().any(is_tag), "{sent:?}");
            // With cards of the bot's own, only those are read.
            let own = BotMessage { rows: vec![], ..sample() };
            assert_eq!(bot_message(encode_bot_message(&text, &own).unwrap()), Some(own));
        }
        assert_eq!(clean_text(&forged), "hi");
        let scotland = "go \u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}!";
        assert_eq!(clean_text(scotland), scotland, "a flag is not a trailer");
        assert_eq!(clean_text("\u{1F3F4}\u{E0043}\u{E0031}"), "\u{1F3F4}");
        let mut m = sample();
        m.cards[0].title = Some(forged);
        assert!(m.check().is_err());
    }

    #[test]
    fn only_the_bots_own_message_carries_its_buttons() {
        let t = || Some("x".to_string());
        assert_eq!(own_text("bot", Some("bot"), false, t()), t());
        assert_eq!(own_text("bot", Some(crate::SELF_AUTHOR), false, t()), t());
        assert_eq!(own_text("bot", Some("alice"), false, t()), None);
        assert_eq!(own_text("bot", None, false, t()), None);
        assert_eq!(own_text("bot", Some("bot"), true, t()), None);
    }

    fn button(id: &str) -> BotButton {
        BotButton { id: id.into(), label: "Approve ✅".into(), style: "success".into(), ..Default::default() }
    }

    fn sample() -> BotMessage {
        BotMessage {
            rev: "r1".into(),
            fallback: true,
            cards: vec![BotCard {
                color: Some("#22cc88".into()),
                title: Some("Deploy 汉字 🚀".into()),
                url: Some("https://example.com/run/1".into()),
                description: Some("**bold**\nline two".into()),
                fields: vec![BotCardField { name: "Env".into(), value: "prod".into(), inline: true }],
                ..Default::default()
            }],
            rows: vec![
                BotRow { buttons: vec![button("ok"), BotButton { label: "Logs".into(), style: "link".into(), url: Some("https://example.com/".into()), ..Default::default() }], select: None },
                BotRow {
                    buttons: vec![],
                    select: Some(BotSelect { id: "env".into(), options: ["a", "b", "c"].map(|v| BotOption { value: v.into(), label: v.into(), description: None }).to_vec(), max: Some(2), ..Default::default() }),
                },
            ],
        }
    }

    #[test]
    fn cards_round_trip_and_older_apps_see_only_the_text() {
        let m = sample();
        let text = encode_bot_message(&m.plain(), &m).unwrap();
        assert_eq!(bot_message(text.clone()), Some(m.clone()));
        // What every app since build 44 does with a trailer it does not know.
        let old = crate::trailer::decode(&text);
        assert_eq!(old.visible, m.plain());
        assert!(old.mentions.is_empty() && !old.everyone && old.thread_root.is_none());
        assert_eq!(visible_text(&text), m.plain());
        assert!(m.plain().contains("Deploy 汉字 🚀") && m.plain().contains("Env: prod") && m.plain().contains("https://example.com/run/1"));
        // An edit that keeps the message in its thread puts the mentions trailer last.
        let root = crate::trailer::encode("x", &crate::MessageTrailer { thread_root: Some("root".into()), ..Default::default() });
        let threaded = crate::threads::keep_thread_root(Some(&root), text);
        assert_eq!(bot_message(threaded.clone()), Some(m.clone()));
        assert_eq!(visible_text(&threaded), m.plain());
        assert!(skwod_sync::Traffic::notifies(&threaded));
    }

    #[test]
    fn malformed_cards_are_no_cards() {
        let tagged = |json: &str| {
            let mut s = "hi\u{2063}".to_string();
            s.extend(format!("C1{json}").bytes().filter_map(|b| char::from_u32(TAG_BASE + u32::from(b))));
            s
        };
        for json in ["", "{", "[]", "{}", "null", r#"{"rev":"r"}"#, r#"{"rev":"r","cards":[{}]}"#, r#"{"cards":[{"title":"x"}]}"#, r#"{"rev":"r","cards":[{"title":7}]}"#,
            r#"{"rev":"r","cards":[{"title":"x","url":"http://example.com"}]}"#, r#"{"rev":"r","cards":[{"title":"x","url":"https://a@evil.com"}]}"#,
            r#"{"rev":"r","cards":[{"title":"x","url":"javascript:1"}]}"#, r#"{"rev":"r","cards":[{"title":"x\u202ey"}]}"#,
            r#"{"rev":"r","cards":[{"title":"x","color":"red"}]}"#, r#"{"rev":"r","cards":[{"title":"x","color":"\u00e9\u00e9\u00e9"}]}"#,
            r#"{"rev":"r","cards":[{"title":"x","image":{"blob":"https://evil/x.png","key":"a","digest":"a","size":1,"mime":"image/png"}}]}"#,
            r#"{"rev":"r","rows":[{}]}"#, r#"{"rev":"r","rows":[{"buttons":[{"id":"a","label":"x","style":"neon"}]}]}"#,
            r#"{"rev":"r","rows":[{"buttons":[{"id":"a","label":"x","style":"danger"},{"id":"a","label":"y","style":"danger"}]}]}"#,
            r#"{"rev":"r","rows":[{"select":{"id":"s","options":[{"value":"a","label":"a"}],"max":9}}]}"#,
            r#"{"rev":"r","rows":[{"select":{"id":"s","options":[{"value":"a","label":"a"}],"min":0}}]}"#] {
            assert_eq!(bot_message(tagged(json)), None, "{json}");
        }
        assert!(bot_message(tagged(r#"{"rev":"r","cards":[{"title":"x"}],"later":1}"#)).is_some(), "an unknown key is ignored");
        assert_eq!(bot_message("plain".into()), None);
        assert_eq!(bot_message("\u{2063}".into()), None);
        let deep = format!(r#"{{"rev":"r","cards":{}"#, "[".repeat(10_000));
        assert_eq!(bot_message(tagged(&deep)), None);
        let mut big = sample();
        big.cards[0].description = Some("a".repeat(2900));
        big.cards = vec![big.cards[0].clone(); 5];
        assert!(encode_bot_message("x", &big).is_ok(), "five full cards of plain English fit");
        big.cards.push(big.cards[0].clone());
        assert!(encode_bot_message("x", &big).is_err());
        big.cards.pop();
        big.cards.iter_mut().for_each(|c| c.description = Some("🚀".repeat(1000)));
        assert!(encode_bot_message("x", &big).is_err(), "too long once escaped");
    }

    #[test]
    fn presses_follow_the_message() {
        let mut m = sample();
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(m.may_press("u", "ok", &[]).is_ok());
        assert!(m.may_press("u", "nope", &[]).is_err());
        assert!(m.may_press("u", "", &[]).is_err(), "a link is not pressed");
        assert!(m.may_press("u", "ok", &v(&["a"])).is_err());
        assert!(m.may_press("u", "env", &v(&["a", "b"])).is_ok());
        for bad in [&[][..], &["z"], &["a", "a"], &["a", "b", "c"]] {
            assert!(m.may_press("u", "env", &v(bad)).is_err(), "{bad:?}");
        }
        m.rows[0].buttons[0].allow = v(&["owner"]);
        assert!(m.may_press("owner", "ok", &[]).is_ok());
        assert!(m.may_press("u", "ok", &[]).is_err());
        m.rows[0].buttons[0].disabled = true;
        assert!(m.may_press("owner", "ok", &[]).is_err());
    }

    #[test]
    fn presses_decode_strictly_and_stay_quiet() {
        let p = BotPress { bot: "b".into(), message: "m".into(), rev: "r".into(), action: "ok".into(), values: vec![], at: 1_000 };
        let body = encode_press(&p).unwrap();
        assert_eq!(decode_press(&body), Some(p.clone()));
        assert_eq!(skwod_sync::BodyKind::of(&body), skwod_sync::BodyKind::Hidden("press"));
        assert_eq!(skwod_sync::Traffic::of(&body), skwod_sync::Traffic { hidden: false, quiet: true });
        for bad in ["", "{}", "[]", r#"{"bot":"","message":"m","rev":"r","action":"a","at":1}"#, r#"{"bot":"b","message":"m","rev":"r","action":"a b","at":1}"#, r#"{"bot":"b","message":"m","rev":"r","action":"a","at":"x"}"#] {
            assert_eq!(decode_press(&format!("{PRESS_TAG}{bad}")), None, "{bad}");
            assert!(is_press(&format!("{PRESS_TAG}{bad}")));
        }
        assert!(decode_press("hello").is_none() && !is_press("hello"));
        assert!(p.is_fresh(1_000 + PRESS_WINDOW_MS) && !p.is_fresh(1_001 + PRESS_WINDOW_MS) && !p.is_fresh(1_000 - PRESS_WINDOW_MS - 1));
        assert!(!BotPress { at: i64::MIN, ..p }.is_fresh(i64::MAX));
    }
}
